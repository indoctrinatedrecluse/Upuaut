using System.Text.RegularExpressions;

namespace Upuaut.Core.AI;

/// <summary>Configurable outbound privacy redaction rules applied before prompts leave this machine.</summary>
public sealed record AiRedactionOptions(
    bool RedactSecrets = true,
    bool RedactEmails = true,
    bool RedactUserPaths = true,
    bool RedactPrivateIps = false)
{
    public bool AnyEnabled => RedactSecrets || RedactEmails || RedactUserPaths || RedactPrivateIps;

    public static AiRedactionOptions Default { get; } = new();
    public static AiRedactionOptions Disabled { get; } = new(false, false, false, false);
}

/// <summary>Result of redacting an outbound prompt, including per-category replacement counts.</summary>
public sealed record AiRedactionResult(
    string Text,
    int TotalReplacements,
    IReadOnlyDictionary<string, int> CountsByCategory)
{
    public string Summarize()
    {
        if (TotalReplacements == 0) return "No sensitive patterns detected";
        return string.Join(", ", CountsByCategory
            .Where(kv => kv.Value > 0)
            .Select(kv => $"{kv.Value} {kv.Key}"));
    }
}

/// <summary>
/// Deterministic secret and PII redactor applied to outbound AI prompts before transmission.
/// Leaves diagnostic structure (timestamps, event IDs, error codes, stack traces) intact.
/// </summary>
public static partial class AiPayloadRedactor
{
    public static AiRedactionResult Redact(string? input, AiRedactionOptions? options = null)
    {
        var opts = options ?? AiRedactionOptions.Default;
        if (string.IsNullOrEmpty(input) || !opts.AnyEnabled)
            return new AiRedactionResult(input ?? string.Empty, 0, new Dictionary<string, int>());

        var text = input;
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);

        if (opts.RedactSecrets)
        {
            var secrets = 0;
            text = ReplaceAndCount(text, PrivateKeyBlockRegex(), "-----BEGIN [KEY_REDACTED]-----\n[PRIVATE_KEY_REDACTED]\n-----END [KEY_REDACTED]-----", ref secrets);
            text = ReplaceAndCount(text, JwtRegex(), "[JWT_REDACTED]", ref secrets);
            text = ReplaceAndCount(text, AuthorizationBearerRegex(), "$1[TOKEN_REDACTED]", ref secrets);
            text = ReplaceAndCount(text, SensitiveHeaderRegex(), "$1[SECRET_REDACTED]", ref secrets);
            text = ReplaceAndCount(text, ConnectionPasswordRegex(), "$1[PASSWORD_REDACTED]", ref secrets);
            text = ReplaceAndCount(text, ProviderApiKeyRegex(), "[API_KEY_REDACTED]", ref secrets);
            if (secrets > 0) counts["secret(s)"] = secrets;
        }

        if (opts.RedactEmails)
        {
            var emails = 0;
            text = ReplaceAndCount(text, EmailRegex(), "[EMAIL_REDACTED]", ref emails);
            if (emails > 0) counts["email(s)"] = emails;
        }

        if (opts.RedactUserPaths)
        {
            var paths = 0;
            text = ReplaceAndCount(text, WindowsUserPathRegex(), "$1[USER]$3", ref paths);
            text = ReplaceAndCount(text, PosixUserPathRegex(), "$1[USER]$3", ref paths);
            if (paths > 0) counts["user path(s)"] = paths;
        }

        if (opts.RedactPrivateIps)
        {
            var ips = 0;
            text = ReplaceAndCount(text, PrivateIpv4Regex(), "[PRIVATE_IP]", ref ips);
            if (ips > 0) counts["private IP(s)"] = ips;
        }

        var total = counts.Values.Sum();
        return new AiRedactionResult(text, total, counts);
    }

    public static AiInvestigationRequest RedactRequest(AiInvestigationRequest request, AiRedactionOptions? options, out AiRedactionResult summary)
    {
        ArgumentNullException.ThrowIfNull(request);
        summary = Redact(request.UserPrompt, options);
        return summary.TotalReplacements == 0
            ? request
            : request with { UserPrompt = summary.Text };
    }

    private static string ReplaceAndCount(string input, Regex regex, string replacement, ref int counter)
    {
        var local = 0;
        var result = regex.Replace(input, m =>
        {
            local++;
            return m.Result(replacement);
        });
        counter += local;
        return result;
    }

    [GeneratedRegex(@"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----", RegexOptions.IgnoreCase)]
    private static partial Regex PrivateKeyBlockRegex();

    [GeneratedRegex(@"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")]
    private static partial Regex JwtRegex();

    [GeneratedRegex(@"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")]
    private static partial Regex AuthorizationBearerRegex();

    [GeneratedRegex(@"(?im)(^\s*(?:x-api-key|x-goog-api-key|api-key|cookie|set-cookie|proxy-authorization)\s*:\s*)(?!\[)(.+$)")]
    private static partial Regex SensitiveHeaderRegex();

    [GeneratedRegex(@"(?i)((?:password|passwd|pwd|client_secret|api_secret|access_token|refresh_token)\s*[=:]\s*[""']?)(?!\[)[^\s;""',&]+")]
    private static partial Regex ConnectionPasswordRegex();

    [GeneratedRegex(@"\b(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-or-v1-[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[A-Za-z0-9_-]{30,}|AKIA[0-9A-Z]{16})\b")]
    private static partial Regex ProviderApiKeyRegex();

    [GeneratedRegex(@"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")]
    private static partial Regex EmailRegex();

    [GeneratedRegex(@"(?i)([A-Za-z]:\\Users\\)([^\\/:*?""<>|\r\n]+)(\\)")]
    private static partial Regex WindowsUserPathRegex();

    [GeneratedRegex(@"(/home/)([^/\s]+)(/)")]
    private static partial Regex PosixUserPathRegex();

    [GeneratedRegex(@"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b")]
    private static partial Regex PrivateIpv4Regex();
}
