namespace Upuaut.Core.AI;

/// <summary>Metadata describing a supported AI provider backend.</summary>
public sealed record AiProviderDescriptor(
    AiProvider Provider,
    string DisplayName,
    string ShortBadge,
    string DefaultEndpointUrl,
    string DefaultModel,
    bool RequiresApiKeyByDefault,
    bool AllowsKeylessLoopback,
    string EndpointHint,
    string ApiKeyHint,
    string Description);

/// <summary>Single source of truth for supported BYOK and local AI provider metadata.</summary>
public static class AiProviderCatalog
{
    public static readonly IReadOnlyList<AiProviderDescriptor> All =
    [
        new(
            AiProvider.DeepSeek,
            "DeepSeek",
            "DEEPSEEK",
            "https://api.deepseek.com",
            "deepseek-chat",
            RequiresApiKeyByDefault: true,
            AllowsKeylessLoopback: true,
            EndpointHint: "https://api.deepseek.com (or compatible proxy)",
            ApiKeyHint: "DeepSeek API key (sk-…)",
            Description: "DeepSeek BYOK via OpenAI-compatible SDK (supports deepseek-chat, deepseek-reasoner, and proxies)."),
        new(
            AiProvider.OpenRouter,
            "OpenRouter",
            "OPENROUTER",
            "https://openrouter.ai/api/v1",
            "anthropic/claude-sonnet-4",
            RequiresApiKeyByDefault: true,
            AllowsKeylessLoopback: true,
            EndpointHint: "https://openrouter.ai/api/v1 (or OpenRouter-compatible gateway)",
            ApiKeyHint: "OpenRouter API key (sk-or-…)",
            Description: "Unified multi-model routing via OpenRouter or any OpenRouter-compatible gateway."),
        new(
            AiProvider.OpenAi,
            "OpenAI",
            "OPENAI",
            "https://api.openai.com/v1",
            "gpt-4.1-mini",
            RequiresApiKeyByDefault: true,
            AllowsKeylessLoopback: true,
            EndpointHint: "https://api.openai.com/v1",
            ApiKeyHint: "OpenAI API key (sk-…)",
            Description: "Official OpenAI chat models via Microsoft.Extensions.AI.OpenAI."),
        new(
            AiProvider.Anthropic,
            "Anthropic (Claude)",
            "CLAUDE",
            "https://api.anthropic.com",
            "claude-sonnet-4-20250514",
            RequiresApiKeyByDefault: true,
            AllowsKeylessLoopback: true,
            EndpointHint: "https://api.anthropic.com",
            ApiKeyHint: "Anthropic API key (sk-ant-…)",
            Description: "Claude models via the official Anthropic .NET SDK."),
        new(
            AiProvider.Gemini,
            "Google Gemini",
            "GEMINI",
            "https://generativelanguage.googleapis.com",
            "gemini-2.5-flash",
            RequiresApiKeyByDefault: true,
            AllowsKeylessLoopback: false,
            EndpointHint: "https://generativelanguage.googleapis.com",
            ApiKeyHint: "Google AI Studio API key",
            Description: "Google Gemini models via Microsoft.Extensions.AI adapter."),
        new(
            AiProvider.Ollama,
            "Ollama (Local)",
            "OLLAMA",
            "http://localhost:11434",
            "llama3.2",
            RequiresApiKeyByDefault: false,
            AllowsKeylessLoopback: true,
            EndpointHint: "http://localhost:11434 (local Ollama server)",
            ApiKeyHint: "Not required for local Ollama (optional bearer token for remote)",
            Description: "Private, keyless local inference using OllamaSharp — nothing leaves this machine."),
        new(
            AiProvider.OpenAiCompatible,
            "OpenAI-Compatible",
            "COMPAT",
            "http://localhost:1234/v1",
            "",
            RequiresApiKeyByDefault: true,
            AllowsKeylessLoopback: true,
            EndpointHint: "https://gateway.example/v1 or http://localhost:1234/v1 (LM Studio, vLLM, Groq, LiteLLM)",
            ApiKeyHint: "Optional for localhost; required if your remote gateway enforces auth",
            Description: "Any OpenAI-compatible server or gateway (LM Studio, vLLM, Groq, Together, LiteLLM, etc.).")
    ];

    public static AiProviderDescriptor Get(AiProvider provider) =>
        All.FirstOrDefault(p => p.Provider == provider) ?? All[^1];

    public static bool IsLoopbackEndpoint(string? endpointUrl)
    {
        if (string.IsNullOrWhiteSpace(endpointUrl) || !Uri.TryCreate(endpointUrl.Trim(), UriKind.Absolute, out var uri))
            return false;
        return uri.IsLoopback || uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Returns true when the supplied provider and endpoint combination must have an API key.
    /// Local Ollama and loopback OpenAI-compatible endpoints work completely keyless.
    /// </summary>
    public static bool RequiresApiKey(AiProvider provider, string? endpointUrl)
    {
        if (provider == AiProvider.Ollama)
            return false;
        if (provider == AiProvider.OpenAiCompatible && IsLoopbackEndpoint(endpointUrl))
            return false;

        var descriptor = Get(provider);
        if (descriptor.AllowsKeylessLoopback && IsLoopbackEndpoint(endpointUrl))
            return false;

        return descriptor.RequiresApiKeyByDefault;
    }

    /// <summary>Validates and normalizes an AI provider endpoint URL.</summary>
    public static string ValidateEndpoint(AiProvider provider, string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint) || endpoint.Length > 2048 || !Uri.TryCreate(endpoint.Trim(), UriKind.Absolute, out var uri))
            throw new InvalidOperationException("Enter a valid absolute provider endpoint URL.");

        var isLoopback = uri.IsLoopback || uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase);
        var allowHttp = uri.Scheme == Uri.UriSchemeHttp && isLoopback;
        if (uri.Scheme != Uri.UriSchemeHttps && !allowHttp)
            throw new InvalidOperationException("Provider endpoints must use HTTPS. HTTP is permitted only for localhost / loopback endpoints.");

        if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.Query))
            throw new InvalidOperationException("Do not place credentials, query parameters, or fragments in the endpoint URL.");

        return NormalizeEndpoint(provider, uri.ToString().TrimEnd('/'));
    }

    /// <summary>
    /// Strips legacy path suffixes (like /chat/completions or /v1beta) so the official SDKs receive clean base URLs.
    /// </summary>
    public static string NormalizeEndpoint(AiProvider provider, string endpoint)
    {
        var trimmed = endpoint.Trim().TrimEnd('/');

        if (provider is AiProvider.DeepSeek or AiProvider.OpenAi or AiProvider.OpenRouter or AiProvider.OpenAiCompatible)
        {
            if (trimmed.EndsWith("/chat/completions", StringComparison.OrdinalIgnoreCase))
                trimmed = trimmed[..^"/chat/completions".Length].TrimEnd('/');
        }

        if (provider == AiProvider.Gemini)
        {
            if (trimmed.EndsWith("/v1beta", StringComparison.OrdinalIgnoreCase))
                trimmed = trimmed[..^"/v1beta".Length].TrimEnd('/');
            else if (trimmed.EndsWith("/v1", StringComparison.OrdinalIgnoreCase))
                trimmed = trimmed[..^"/v1".Length].TrimEnd('/');
        }

        if (provider == AiProvider.Anthropic)
        {
            if (trimmed.EndsWith("/v1/messages", StringComparison.OrdinalIgnoreCase))
                trimmed = trimmed[..^"/v1/messages".Length].TrimEnd('/');
            else if (trimmed.EndsWith("/v1", StringComparison.OrdinalIgnoreCase))
                trimmed = trimmed[..^"/v1".Length].TrimEnd('/');
        }

        return trimmed;
    }

    /// <summary>
    /// Ensures OpenAI-SDK base URLs include a version path where expected (e.g., OpenRouter /v1).
    /// </summary>
    public static Uri BuildOpenAiSdkBaseUri(AiProvider provider, string normalizedEndpoint)
    {
        var uri = new Uri(normalizedEndpoint.TrimEnd('/'), UriKind.Absolute);
        var path = uri.AbsolutePath.TrimEnd('/');

        if (provider == AiProvider.OpenRouter && string.IsNullOrEmpty(path))
            return new Uri(uri.ToString().TrimEnd('/') + "/api/v1", UriKind.Absolute);

        if (provider is AiProvider.OpenAi && string.IsNullOrEmpty(path))
            return new Uri(uri.ToString().TrimEnd('/') + "/v1", UriKind.Absolute);

        return uri;
    }
}
