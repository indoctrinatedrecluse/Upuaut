using System.Runtime.CompilerServices;
using System.Text.Json;
using Microsoft.Extensions.AI;
using Upuaut.Core.AI;

namespace Upuaut.Tests;

public sealed class AiSdkAndVaultTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "upuaut-ai-tests-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); }
        catch { }
    }

    // --- Provider Catalog & Endpoint Rules ---

    [Fact]
    public void Catalog_includes_all_required_providers_including_deepseek_and_openrouter()
    {
        var providers = AiProviderCatalog.All.Select(p => p.Provider).ToHashSet();
        Assert.Contains(AiProvider.DeepSeek, providers);
        Assert.Contains(AiProvider.OpenRouter, providers);
        Assert.Contains(AiProvider.OpenAi, providers);
        Assert.Contains(AiProvider.Anthropic, providers);
        Assert.Contains(AiProvider.Gemini, providers);
        Assert.Contains(AiProvider.Ollama, providers);
        Assert.Contains(AiProvider.OpenAiCompatible, providers);
    }

    [Theory]
    [InlineData(AiProvider.Ollama, "http://localhost:11434", false)]
    [InlineData(AiProvider.Ollama, "https://ollama.example.com", false)]
    [InlineData(AiProvider.OpenAiCompatible, "http://127.0.0.1:1234/v1", false)]
    [InlineData(AiProvider.OpenAiCompatible, "http://localhost:8080/v1", false)]
    [InlineData(AiProvider.OpenAiCompatible, "https://gateway.example.com/v1", true)]
    [InlineData(AiProvider.DeepSeek, "https://api.deepseek.com", true)]
    [InlineData(AiProvider.OpenRouter, "https://openrouter.ai/api/v1", true)]
    [InlineData(AiProvider.OpenAi, "https://api.openai.com/v1", true)]
    [InlineData(AiProvider.Anthropic, "https://api.anthropic.com", true)]
    [InlineData(AiProvider.Gemini, "https://generativelanguage.googleapis.com", true)]
    public void RequiresApiKey_respects_provider_and_loopback_policy(AiProvider provider, string endpoint, bool expected)
    {
        Assert.Equal(expected, AiProviderCatalog.RequiresApiKey(provider, endpoint));
    }

    [Fact]
    public void ValidateEndpoint_rejects_remote_http_and_normalizes_legacy_suffixes()
    {
        Assert.Throws<InvalidOperationException>(() =>
            AiProviderCatalog.ValidateEndpoint(AiProvider.OpenAi, "http://api.openai.com/v1"));

        Assert.Equal(
            "https://api.deepseek.com",
            AiProviderCatalog.ValidateEndpoint(AiProvider.DeepSeek, "https://api.deepseek.com/chat/completions"));

        Assert.Equal(
            "https://openrouter.ai/api/v1",
            AiProviderCatalog.ValidateEndpoint(AiProvider.OpenRouter, "https://openrouter.ai/api/v1/chat/completions"));

        Assert.Equal(
            "https://generativelanguage.googleapis.com",
            AiProviderCatalog.ValidateEndpoint(AiProvider.Gemini, "https://generativelanguage.googleapis.com/v1beta"));

        Assert.Equal(
            "https://api.anthropic.com",
            AiProviderCatalog.ValidateEndpoint(AiProvider.Anthropic, "https://api.anthropic.com/v1/messages"));

        Assert.Equal(
            "http://localhost:11434",
            AiProviderCatalog.ValidateEndpoint(AiProvider.Ollama, "http://localhost:11434/"));
    }

    [Fact]
    public void BuildOpenAiSdkBaseUri_appends_expected_version_path_when_root_only()
    {
        Assert.Equal(
            new Uri("https://openrouter.ai/api/v1"),
            AiProviderCatalog.BuildOpenAiSdkBaseUri(AiProvider.OpenRouter, "https://openrouter.ai"));
        Assert.Equal(
            new Uri("https://api.openai.com/v1"),
            AiProviderCatalog.BuildOpenAiSdkBaseUri(AiProvider.OpenAi, "https://api.openai.com"));
        Assert.Equal(
            new Uri("https://api.deepseek.com"),
            AiProviderCatalog.BuildOpenAiSdkBaseUri(AiProvider.DeepSeek, "https://api.deepseek.com"));
    }

    // --- Multi-Profile BYOK Vault ---

    [Fact]
    public void Vault_supports_multiple_profiles_including_keyless_ollama_and_active_switching()
    {
        var vaultPath = Path.Combine(_tempDir, "llm-profiles.json");
        var protector = new FakeProtector();
        var vault = new AiProfileVaultService(vaultPath, null, protector);

        var deepseek = vault.SaveProfile(
            new AiProfileDraft(null, "DeepSeek Main", AiProvider.DeepSeek, "https://api.deepseek.com/chat/completions", "deepseek-chat"),
            apiKey: "sk-deepseek-secret");

        var openRouter = vault.SaveProfile(
            new AiProfileDraft(null, "OpenRouter Claude", AiProvider.OpenRouter, "https://openrouter.ai/api/v1", "anthropic/claude-sonnet-4"),
            apiKey: "sk-or-secret");

        var ollama = vault.SaveProfile(
            new AiProfileDraft(null, "Local Ollama", AiProvider.Ollama, "http://localhost:11434", "llama3.2"),
            apiKey: null);

        var snapshot = vault.LoadVault();
        Assert.Equal(3, snapshot.Profiles.Count);
        Assert.Equal(ollama.Id, snapshot.ActiveProfileId);
        Assert.True(ollama.IsReady);
        Assert.False(ollama.HasApiKey);
        Assert.False(ollama.RequiresApiKey);

        Assert.Equal("sk-deepseek-secret", vault.GetApiKeyForProfile(deepseek.Id));
        Assert.Equal("sk-or-secret", vault.GetApiKeyForProfile(openRouter.Id));
        Assert.Null(vault.GetApiKeyForProfile(ollama.Id));

        // Update DeepSeek without re-entering key -> preserves existing secret.
        var edited = vault.SaveProfile(
            new AiProfileDraft(deepseek.Id, "DeepSeek Reasoner", AiProvider.DeepSeek, "https://api.deepseek.com", "deepseek-reasoner", MaxOutputTokens: 4096),
            apiKey: null,
            setActive: false);
        Assert.Equal("sk-deepseek-secret", vault.GetApiKeyForProfile(edited.Id));
        Assert.Equal(ollama.Id, vault.LoadVault().ActiveProfileId);

        // Switch active profile and confirm persistence across reload.
        vault.SetActiveProfile(openRouter.Id);
        var reloaded = new AiProfileVaultService(vaultPath, null, protector);
        Assert.Equal(openRouter.Id, reloaded.LoadVault().ActiveProfileId);
        Assert.Equal(3, reloaded.LoadVault().Profiles.Count);

        // Deleting active profile advances active selection cleanly.
        reloaded.DeleteProfile(openRouter.Id);
        Assert.Equal(2, reloaded.LoadVault().Profiles.Count);
        Assert.NotEqual(openRouter.Id, reloaded.LoadVault().ActiveProfileId);
    }

    [Fact]
    public void Vault_rejects_cloud_profile_without_api_key()
    {
        var vault = new AiProfileVaultService(Path.Combine(_tempDir, "profiles.json"), null, new FakeProtector());
        Assert.Throws<InvalidOperationException>(() =>
            vault.SaveProfile(
                new AiProfileDraft(null, "Missing Key", AiProvider.OpenRouter, "https://openrouter.ai/api/v1", "openai/gpt-4.1-mini"),
                apiKey: null));
    }

    [Fact]
    public void Vault_migrates_legacy_single_profile_preserving_protected_key()
    {
        Directory.CreateDirectory(_tempDir);
        var legacyPath = Path.Combine(_tempDir, "llm-assistant.json");
        var vaultPath = Path.Combine(_tempDir, "llm-profiles.json");
        var protector = new FakeProtector();

        var legacyPayload = JsonSerializer.Serialize(new
        {
            provider = 0, // DeepSeek
            endpointUrl = "https://api.deepseek.com/chat/completions",
            model = "deepseek-chat",
            protectedApiKey = protector.Protect("sk-legacy-123")
        });
        File.WriteAllText(legacyPath, legacyPayload);

        var vault = new AiProfileVaultService(vaultPath, legacyPath, protector);
        var active = vault.GetActiveProfile();

        Assert.NotNull(active);
        Assert.Equal(AiProvider.DeepSeek, active.Provider);
        Assert.Equal("https://api.deepseek.com", active.EndpointUrl);
        Assert.Equal("sk-legacy-123", vault.GetApiKeyForProfile(active.Id));
        Assert.True(File.Exists(vaultPath));
    }

    // --- Unified SDK Assistant Service ---

    [Fact]
    public async Task SdkAssistant_executes_via_IChatClient_returns_usage_and_unwraps_markdown_fence()
    {
        var vault = new AiProfileVaultService(Path.Combine(_tempDir, "profiles.json"), null, new FakeProtector());
        vault.SaveProfile(
            new AiProfileDraft(null, "OpenRouter Test", AiProvider.OpenRouter, "https://openrouter.ai/api/v1", "anthropic/claude-sonnet-4"),
            apiKey: "sk-or-test");

        var fakeClient = new FakeChatClient((messages, options) =>
        {
            Assert.Contains(messages, m => m.Role == ChatRole.System);
            Assert.Contains(messages, m => m.Role == ChatRole.User && m.Text.Contains("Event 4688"));
            return new ChatResponse(new ChatMessage(ChatRole.Assistant, "```markdown\n### Summary\n- Observed process spawn\n```"))
            {
                ModelId = "anthropic/claude-sonnet-4",
                FinishReason = ChatFinishReason.Stop,
                Usage = new UsageDetails { InputTokenCount = 412, OutputTokenCount = 89 }
            };
        });

        var service = new SdkLlmAssistantService(vault, new FakeFactory(fakeClient));
        var req = new AiInvestigationRequest(AiAnalysisDomain.Chronicles, "Event 4688", "Event 4688 details", "Be concise.");
        var result = await service.AnalyzeInvestigationDetailedAsync(req);

        Assert.Equal("### Summary\n- Observed process spawn", result.Text);
        Assert.Equal("OpenRouter Test", result.ProfileName);
        Assert.Equal(AiProvider.OpenRouter, result.Provider);
        Assert.Equal(412, result.InputTokens);
        Assert.Equal(89, result.OutputTokens);
    }

    [Fact]
    public async Task SdkAssistant_falls_back_to_reasoning_content_and_scrubs_secrets_on_error()
    {
        var vault = new AiProfileVaultService(Path.Combine(_tempDir, "profiles.json"), null, new FakeProtector());
        vault.SaveProfile(
            new AiProfileDraft(null, "DeepSeek R1", AiProvider.DeepSeek, "https://api.deepseek.com", "deepseek-reasoner"),
            apiKey: "sk-super-secret-xyz");

        var reasoningClient = new FakeChatClient((_, _) =>
            new ChatResponse(new ChatMessage(ChatRole.Assistant, [new TextReasoningContent("Step 1: analyze code 0xC0000005")]))
            {
                ModelId = "deepseek-reasoner"
            });

        var service = new SdkLlmAssistantService(vault, new FakeFactory(reasoningClient));
        var reasoningResult = await service.AnalyzeInvestigationAsync(
            new AiInvestigationRequest(AiAnalysisDomain.CrashForensics, "Crash", "Dump summary", "Analyze."));
        Assert.Contains("0xC0000005", reasoningResult);

        var throwingClient = new FakeChatClient((_, _) =>
            throw new InvalidOperationException("Upstream rejected key sk-super-secret-xyz"));
        var failingService = new SdkLlmAssistantService(vault, new FakeFactory(throwingClient));
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            failingService.AnalyzeInvestigationAsync(
                new AiInvestigationRequest(AiAnalysisDomain.CrashForensics, "Crash", "Dump summary", "Analyze.")));
        Assert.DoesNotContain("sk-super-secret-xyz", ex.Message);
        Assert.Contains("[redacted]", ex.Message);

        var httpThrowingClient = new FakeChatClient((_, _) =>
            throw new HttpRequestException("Bad key sk-super-secret-xyz", null, System.Net.HttpStatusCode.Unauthorized));
        var httpFailingService = new SdkLlmAssistantService(vault, new FakeFactory(httpThrowingClient));
        var scrubbedEx = await Assert.ThrowsAsync<HttpRequestException>(() =>
            httpFailingService.AnalyzeInvestigationAsync(
                new AiInvestigationRequest(AiAnalysisDomain.CrashForensics, "Crash", "Dump summary", "Analyze.")));
        Assert.DoesNotContain("sk-super-secret-xyz", scrubbedEx.Message);
        Assert.Contains("[redacted]", scrubbedEx.Message);
    }

    [Fact]
    public async Task SdkAssistant_allows_keyless_local_ollama_execution()
    {
        var vault = new AiProfileVaultService(Path.Combine(_tempDir, "profiles.json"), null, new FakeProtector());
        vault.SaveProfile(
            new AiProfileDraft(null, "Local Ollama", AiProvider.Ollama, "http://localhost:11434", "llama3.2"),
            apiKey: null);

        var fakeClient = new FakeChatClient((_, _) =>
            new ChatResponse(new ChatMessage(ChatRole.Assistant, "### Local Review\nClean.")));

        var service = new SdkLlmAssistantService(vault, new FakeFactory(fakeClient));
        var result = await service.AnalyzeInvestigationAsync(
            new AiInvestigationRequest(AiAnalysisDomain.LogLab, "Log", "Error line", "Review."));

        Assert.Contains("Local Review", result);
    }

    // --- Model Discovery Parser ---

    [Fact]
    public void Discovery_parses_openai_compatible_and_gemini_model_lists()
    {
        const string openAiJson = """
            {"data":[{"id":"deepseek-reasoner","name":"DeepSeek Reasoner"},{"id":"deepseek-chat"}]}
            """;
        var openAiModels = AiProviderDiscoveryService.ParseModels(AiProvider.DeepSeek, openAiJson);
        Assert.Equal(2, openAiModels.Count);
        Assert.Equal("deepseek-chat", openAiModels[0].Id);
        Assert.Equal("deepseek-reasoner", openAiModels[1].Id);

        const string geminiJson = """
            {"models":[
              {"name":"models/gemini-2.5-flash","displayName":"Gemini 2.5 Flash","supportedGenerationMethods":["generateContent"]},
              {"name":"models/text-embedding-004","displayName":"Embedding","supportedGenerationMethods":["embedContent"]}
            ]}
            """;
        var geminiModels = AiProviderDiscoveryService.ParseModels(AiProvider.Gemini, geminiJson);
        Assert.Single(geminiModels);
        Assert.Equal("gemini-2.5-flash", geminiModels[0].Id);
    }

    [Fact]
    public async Task Discovery_TestConnectionAsync_reports_success_and_latency()
    {
        var vault = new AiProfileVaultService(Path.Combine(_tempDir, "profiles.json"), null, new FakeProtector());
        var fakeClient = new FakeChatClient((_, _) =>
            new ChatResponse(new ChatMessage(ChatRole.Assistant, "OK")) { ModelId = "llama3.2" });

        using var discovery = new AiProviderDiscoveryService(vault, new FakeFactory(fakeClient));
        var result = await discovery.TestConnectionAsync(
            new AiProfileDraft(null, "Local", AiProvider.Ollama, "http://localhost:11434", "llama3.2"));

        Assert.True(result.Success);
        Assert.Equal("llama3.2", result.ResolvedModel);
        Assert.Contains("OK", result.Message);
    }

    // --- Test Doubles ---

    private sealed class FakeProtector : ISecretProtector
    {
        public string Protect(string plaintext) => "ENC:" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(plaintext));
        public string Unprotect(string protectedValue) =>
            protectedValue.StartsWith("ENC:", StringComparison.Ordinal)
                ? System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(protectedValue[4..]))
                : throw new InvalidOperationException("Bad ciphertext");
    }

    private sealed class FakeFactory(IChatClient client) : IAiChatClientFactory
    {
        public IChatClient CreateChatClient(AiProfile profile, string? apiKey) => client;
    }

    private sealed class FakeChatClient(Func<IEnumerable<ChatMessage>, ChatOptions?, ChatResponse> handler) : IChatClient
    {
        public Task<ChatResponse> GetResponseAsync(
            IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
            CancellationToken cancellationToken = default) => Task.FromResult(handler(messages, options));

        public async IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(
            IEnumerable<ChatMessage> messages,
            ChatOptions? options = null,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            var response = handler(messages, options);
            foreach (var update in response.ToChatResponseUpdates())
            {
                yield return update;
            }
            await Task.CompletedTask;
        }

        public object? GetService(Type serviceType, object? serviceKey = null) => null;
        public void Dispose() { }
    }
}
