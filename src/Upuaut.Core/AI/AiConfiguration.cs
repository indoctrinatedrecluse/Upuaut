namespace Upuaut.Core.AI;

/// <summary>Supported BYOK and local AI provider backends.</summary>
public enum AiProvider
{
    DeepSeek,
    Gemini,
    OpenAiCompatible,
    OpenAi,
    OpenRouter,
    Anthropic,
    Ollama
}

/// <summary>Backward-compatible summary of the active AI profile.</summary>
public sealed record AiConfiguration(
    AiProvider Provider,
    string EndpointUrl,
    string Model,
    bool HasApiKey,
    bool RequiresApiKey = true,
    string? ProfileId = null,
    string? ProfileName = null)
{
    /// <summary>True when this profile has everything required to send requests (including keyless local providers).</summary>
    public bool IsReady => !RequiresApiKey || HasApiKey;
}

/// <summary>Public representation of a saved BYOK or local AI profile (never exposes plaintext API keys).</summary>
public sealed record AiProfile(
    string Id,
    string Name,
    AiProvider Provider,
    string EndpointUrl,
    string Model,
    bool HasApiKey,
    bool RequiresApiKey,
    int MaxOutputTokens = 3000,
    double Temperature = 0.2,
    int? ContextWindowHint = null)
{
    /// <summary>True when the profile can execute requests without additional credentials.</summary>
    public bool IsReady => !RequiresApiKey || HasApiKey;

    public AiConfiguration ToConfiguration() =>
        new(Provider, EndpointUrl, Model, HasApiKey, RequiresApiKey, Id, Name);
}

/// <summary>Editable profile fields submitted when creating, updating, testing, or discovering models.</summary>
public sealed record AiProfileDraft(
    string? Id,
    string Name,
    AiProvider Provider,
    string EndpointUrl,
    string Model,
    int MaxOutputTokens = 3000,
    double Temperature = 0.2,
    int? ContextWindowHint = null);

/// <summary>Snapshot of all configured profiles, routing rules, fallback, and redaction defaults.</summary>
public sealed record AiVaultSnapshot(
    string? ActiveProfileId,
    IReadOnlyList<AiProfile> Profiles,
    IReadOnlyDictionary<AiAnalysisDomain, string>? DomainRoutes = null,
    string? FallbackProfileId = null,
    AiRedactionOptions? Redaction = null)
{
    public IReadOnlyDictionary<AiAnalysisDomain, string> Routes =>
        DomainRoutes ?? new Dictionary<AiAnalysisDomain, string>();

    public AiRedactionOptions EffectiveRedaction =>
        Redaction ?? AiRedactionOptions.Default;

    public AiProfile? ActiveProfile =>
        Profiles.FirstOrDefault(p => string.Equals(p.Id, ActiveProfileId, StringComparison.Ordinal))
        ?? Profiles.FirstOrDefault();

    public AiProfile? ResolveForDomain(AiAnalysisDomain domain)
    {
        if (Routes.TryGetValue(domain, out var routedId) && !string.IsNullOrWhiteSpace(routedId))
        {
            var routed = Profiles.FirstOrDefault(p => string.Equals(p.Id, routedId, StringComparison.Ordinal));
            if (routed is not null) return routed;
        }
        return ActiveProfile;
    }

    public bool IsRouted(AiAnalysisDomain domain) =>
        Routes.TryGetValue(domain, out var routedId)
        && !string.IsNullOrWhiteSpace(routedId)
        && Profiles.Any(p => string.Equals(p.Id, routedId, StringComparison.Ordinal));
}

/// <summary>A model discovered live from a provider endpoint.</summary>
public sealed record AiModelInfo(string Id, string? DisplayName = null);

/// <summary>Result of a live connection test against a provider profile.</summary>
public sealed record AiConnectionTestResult(
    bool Success,
    string Message,
    long LatencyMs,
    string? ResolvedModel = null);

/// <summary>Local credential/configuration contract compatible with existing workspace components.</summary>
public interface IAiConfigurationService
{
    AiConfiguration LoadConfiguration();
    void SaveConfiguration(AiConfiguration configuration, string? apiKey);
    void ClearApiKey();
    /// <summary>Returns the decrypted key for an explicit in-process provider request; callers must never log or persist it.</summary>
    string GetApiKeyForRequest();
}

/// <summary>Multi-profile BYOK vault managing named DPAPI-encrypted provider profiles, routing, and privacy defaults.</summary>
public interface IAiProfileVaultService
{
    AiVaultSnapshot LoadVault();
    AiProfile? GetActiveProfile();
    AiProfile? GetProfile(string profileId);
    AiProfile? ResolveProfileForDomain(AiAnalysisDomain domain) => LoadVault().ResolveForDomain(domain);
    AiProfile SaveProfile(AiProfileDraft draft, string? apiKey, bool setActive = true);
    void SetActiveProfile(string profileId);
    void DeleteProfile(string profileId);
    void ClearProfileApiKey(string profileId);
    void SetDomainRoute(AiAnalysisDomain domain, string? profileId) { }
    void SetFallbackProfile(string? profileId) { }
    void SetRedactionOptions(AiRedactionOptions options) { }
    /// <summary>Returns the decrypted API key for a profile, or null for keyless local profiles.</summary>
    string? GetApiKeyForProfile(string profileId);
}

/// <summary>Live model discovery and connectivity testing for any BYOK or local profile.</summary>
public interface IAiProviderDiscoveryService
{
    Task<IReadOnlyList<AiModelInfo>> FetchModelsAsync(
        AiProfileDraft draft,
        string? apiKeyOverride = null,
        CancellationToken cancellationToken = default);

    Task<AiConnectionTestResult> TestConnectionAsync(
        AiProfileDraft draft,
        string? apiKeyOverride = null,
        CancellationToken cancellationToken = default);
}
