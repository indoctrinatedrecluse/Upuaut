using System.Net;
using System.Runtime.CompilerServices;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Upuaut.Core.AI;
using Upuaut.UI.Components;

namespace Upuaut.Tests;

public sealed class AiPhase2Tests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "upuaut-ai-p2-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); }
        catch { }
    }

    // --- Outbound Redaction Engine ---

    [Fact]
    public void Redactor_masks_secrets_emails_and_user_paths_while_preserving_diagnostics()
    {
        const string input = """
            2026-12-25T10:00:00Z Event 4688 Error 0xC0000005
            Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456
            Key: sk-ant-api03-abcdefghijklmnop123456
            User: alice@example.com
            Path: C:\Users\alice\AppData\Local\Temp\crash.dmp
            Home: /home/bob/logs/app.log
            Peer: 192.168.1.42
            """;

        var result = AiPayloadRedactor.Redact(input, AiRedactionOptions.Default);

        // Diagnostics preserved
        Assert.Contains("2026-12-25T10:00:00Z", result.Text);
        Assert.Contains("Event 4688", result.Text);
        Assert.Contains("0xC0000005", result.Text);
        // Defaults redacted
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiIs", result.Text);
        Assert.DoesNotContain("sk-ant-api03-", result.Text);
        Assert.DoesNotContain("alice@example.com", result.Text);
        Assert.DoesNotContain(@"\alice\", result.Text);
        Assert.DoesNotContain("/home/bob/", result.Text);
        // Private IP stays by default (opt-in)
        Assert.Contains("192.168.1.42", result.Text);
        Assert.True(result.TotalReplacements >= 5);

        // Opt-in private IP redaction
        var strict = AiPayloadRedactor.Redact(input, new AiRedactionOptions(RedactPrivateIps: true));
        Assert.DoesNotContain("192.168.1.42", strict.Text);
        Assert.Contains("[PRIVATE_IP]", strict.Text);
    }

    [Fact]
    public void Redactor_handles_disabled_options_and_private_key_blocks()
    {
        const string input = "email@example.com\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";

        var untouched = AiPayloadRedactor.Redact(input, AiRedactionOptions.Disabled);
        Assert.Equal(input, untouched.Text);
        Assert.Equal(0, untouched.TotalReplacements);

        var masked = AiPayloadRedactor.Redact(input, AiRedactionOptions.Default);
        Assert.DoesNotContain("MIIEpAIBAAKCAQEA", masked.Text);
        Assert.Contains("[PRIVATE_KEY_REDACTED]", masked.Text);
    }

    // --- Vault Routing, Fallback & Cleanup ---

    [Fact]
    public void Vault_persists_domain_routes_fallback_and_redaction_and_cleans_up_on_delete()
    {
        var path = Path.Combine(_tempDir, "profiles.json");
        var protector = new FakeProtector();
        var vault = new AiProfileVaultService(path, null, protector);

        var cloud = vault.SaveProfile(
            new AiProfileDraft(null, "DeepSeek Cloud", AiProvider.DeepSeek, "https://api.deepseek.com", "deepseek-chat"),
            "sk-cloud-1");
        var local = vault.SaveProfile(
            new AiProfileDraft(null, "Ollama Local", AiProvider.Ollama, "http://localhost:11434", "llama3.2"),
            null,
            setActive: false);

        vault.SetDomainRoute(AiAnalysisDomain.CrashForensics, local.Id);
        vault.SetFallbackProfile(local.Id);
        vault.SetRedactionOptions(new AiRedactionOptions(RedactSecrets: true, RedactEmails: true, RedactUserPaths: true, RedactPrivateIps: true));

        // Reload from disk and verify persistence.
        var reloaded = new AiProfileVaultService(path, null, protector);
        var snap = reloaded.LoadVault();
        Assert.Equal(cloud.Id, snap.ResolveForDomain(AiAnalysisDomain.Scout)?.Id);
        Assert.Equal(local.Id, snap.ResolveForDomain(AiAnalysisDomain.CrashForensics)?.Id);
        Assert.True(snap.IsRouted(AiAnalysisDomain.CrashForensics));
        Assert.False(snap.IsRouted(AiAnalysisDomain.Scout));
        Assert.Equal(local.Id, snap.FallbackProfileId);
        Assert.True(snap.EffectiveRedaction.RedactPrivateIps);

        // Deleting local profile clears both route and fallback cleanly.
        reloaded.DeleteProfile(local.Id);
        var afterDelete = reloaded.LoadVault();
        Assert.Null(afterDelete.FallbackProfileId);
        Assert.False(afterDelete.IsRouted(AiAnalysisDomain.CrashForensics));
        Assert.Equal(cloud.Id, afterDelete.ResolveForDomain(AiAnalysisDomain.CrashForensics)?.Id);
    }

    // --- Streaming & Fallback Pipeline ---

    [Fact]
    public async Task SdkAssistant_streams_deltas_and_falls_back_on_transient_429()
    {
        var vault = new AiProfileVaultService(Path.Combine(_tempDir, "profiles.json"), null, new FakeProtector());
        var primary = vault.SaveProfile(
            new AiProfileDraft(null, "Primary Cloud", AiProvider.OpenRouter, "https://openrouter.ai/api/v1", "openai/gpt-4.1-mini"),
            "sk-primary-key");
        var fallback = vault.SaveProfile(
            new AiProfileDraft(null, "Backup Ollama", AiProvider.Ollama, "http://localhost:11434", "llama3.2"),
            null,
            setActive: false);
        vault.SetFallbackProfile(fallback.Id);

        var factory = new RoutingFakeFactory(profile =>
        {
            if (profile.Id == primary.Id)
            {
                return new FakeStreamingClient(_ => throw new HttpRequestException("Too Many Requests", null, HttpStatusCode.TooManyRequests));
            }
            return new FakeStreamingClient(async ct =>
            {
                var list = new List<ChatResponseUpdate>
                {
                    new(ChatRole.Assistant, "### Fallback "),
                    new(ChatRole.Assistant, "Analysis")
                };
                return list;
            });
        });

        var service = new SdkLlmAssistantService(vault, factory);
        var req = new AiInvestigationRequest(AiAnalysisDomain.Scout, "Frame 1", "Packet details", "Analyze.");

        var deltas = new List<string>();
        var notices = new List<string>();
        AiInvestigationResult? done = null;

        await foreach (var chunk in service.StreamInvestigationAsync(req))
        {
            if (!string.IsNullOrEmpty(chunk.Notice)) notices.Add(chunk.Notice);
            if (!string.IsNullOrEmpty(chunk.DeltaText)) deltas.Add(chunk.DeltaText);
            if (chunk.CompletedResult is not null) done = chunk.CompletedResult;
        }

        Assert.Single(notices);
        Assert.Contains("429", notices[0]);
        Assert.Equal(["### Fallback ", "Analysis"], deltas);
        Assert.NotNull(done);
        Assert.True(done.UsedFallback);
        Assert.Equal("Backup Ollama", done.ProfileName);
    }

    [Fact]
    public async Task SdkAssistant_respects_operator_cancellation_and_does_not_fallback_on_401()
    {
        var vault = new AiProfileVaultService(Path.Combine(_tempDir, "profiles.json"), null, new FakeProtector());
        var primary = vault.SaveProfile(
            new AiProfileDraft(null, "Primary", AiProvider.DeepSeek, "https://api.deepseek.com", "deepseek-chat"),
            "sk-auth-fail");
        var fallback = vault.SaveProfile(
            new AiProfileDraft(null, "Backup", AiProvider.Ollama, "http://localhost:11434", "llama3.2"),
            null,
            setActive: false);
        vault.SetFallbackProfile(fallback.Id);

        // 401 is non-transient -> must NOT fallback.
        var authFactory = new RoutingFakeFactory(_ =>
            new FakeStreamingClient(_ => throw new HttpRequestException("Unauthorized", null, HttpStatusCode.Unauthorized)));
        var authService = new SdkLlmAssistantService(vault, authFactory);

        await Assert.ThrowsAsync<HttpRequestException>(async () =>
        {
            await foreach (var _ in authService.StreamInvestigationAsync(new AiInvestigationRequest(AiAnalysisDomain.LogLab, "L1", "text", "sys")))
            {
            }
        });

        // Pre-cancelled token -> throws OperationCanceledException immediately.
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var cancelFactory = new RoutingFakeFactory(_ =>
            new FakeStreamingClient(_ => Task.FromResult<IReadOnlyList<ChatResponseUpdate>>([new(ChatRole.Assistant, "Should not emit")])));
        var cancelService = new SdkLlmAssistantService(vault, cancelFactory);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var _ in cancelService.StreamInvestigationAsync(
                new AiInvestigationRequest(AiAnalysisDomain.LogLab, "L1", "text", "sys"),
                cancellationToken: cts.Token))
            {
            }
        });
    }

    // --- UI Component Render Guard ---

    [Fact]
    public async Task CrashForensics_panel_warns_when_routed_to_remote_cloud_and_shows_inspect_button()
    {
        var vault = new AiProfileVaultService(Path.Combine(_tempDir, "profiles.json"), null, new FakeProtector());
        vault.SaveProfile(
            new AiProfileDraft(null, "DeepSeek Cloud", AiProvider.DeepSeek, "https://api.deepseek.com", "deepseek-chat"),
            "sk-secret");

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IAiProfileVaultService>(vault);
        services.AddSingleton<IAiConfigurationService>(vault);
        services.AddSingleton<ILlmAssistantService>(new StubLlm());
        services.AddSingleton<AiSettingsDialogCoordinator>();

        using var provider = services.BuildServiceProvider();
        using var renderer = new HtmlRenderer(provider, provider.GetRequiredService<ILoggerFactory>());

        var html = await renderer.Dispatcher.InvokeAsync(async () =>
        {
            var parameters = ParameterView.FromDictionary(new Dictionary<string, object?>
            {
                [nameof(AiReviewPanel.Title)] = "AI ARTIFACT REVIEW",
                [nameof(AiReviewPanel.Domain)] = AiAnalysisDomain.CrashForensics,
                [nameof(AiReviewPanel.SelectionKey)] = "dump.dmp",
                [nameof(AiReviewPanel.RequestFactory)] = (Func<AiInvestigationRequest?>)(() =>
                    new AiInvestigationRequest(AiAnalysisDomain.CrashForensics, "Dump", "Exception 0xC0000005", "Analyze."))
            });
            var output = await renderer.RenderComponentAsync<AiReviewPanel>(parameters);
            return output.ToHtmlString();
        });

        Assert.Contains("CLOUD PRIVACY NOTICE", html);
        Assert.Contains("INSPECT &amp; REDACT", html);
    }

    // --- Test Doubles ---

    private sealed class FakeProtector : ISecretProtector
    {
        public string Protect(string plaintext) => "ENC:" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(plaintext));
        public string Unprotect(string protectedValue) =>
            System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(protectedValue[4..]));
    }

    private sealed class RoutingFakeFactory(Func<AiProfile, IChatClient> selector) : IAiChatClientFactory
    {
        public IChatClient CreateChatClient(AiProfile profile, string? apiKey) => selector(profile);
    }

    private sealed class FakeStreamingClient(Func<CancellationToken, Task<IReadOnlyList<ChatResponseUpdate>>> streamFactory) : IChatClient
    {
        public Task<ChatResponse> GetResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(
            IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var updates = await streamFactory(cancellationToken);
            foreach (var update in updates)
            {
                cancellationToken.ThrowIfCancellationRequested();
                yield return update;
            }
        }

        public object? GetService(Type serviceType, object? serviceKey = null) => null;
        public void Dispose() { }
    }

    private sealed class StubLlm : ILlmAssistantService
    {
        public Task<string> AnalyzeAsync(string selectedLogEntry, CancellationToken cancellationToken = default) => Task.FromResult(string.Empty);
        public Task<string> AnalyzeInvestigationAsync(AiInvestigationRequest request, CancellationToken cancellationToken = default) => Task.FromResult(string.Empty);
    }
}
