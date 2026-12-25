using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.AI;
using OllamaSharp;

namespace Upuaut.Core.AI;

/// <summary>
/// Performs live model discovery (GET /models, /api/tags, etc.) and real SDK connection tests
/// for all supported BYOK and local AI providers.
/// </summary>
public sealed class AiProviderDiscoveryService : IAiProviderDiscoveryService, IDisposable
{
    private const int MaximumDiscoveryBytes = 4_000_000;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web) { MaxDepth = 32 };

    private readonly IAiProfileVaultService _vault;
    private readonly IAiChatClientFactory _clientFactory;
    private readonly HttpClient _http;

    public AiProviderDiscoveryService(IAiProfileVaultService vault, IAiChatClientFactory clientFactory)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ArgumentNullException.ThrowIfNull(clientFactory);
        _vault = vault;
        _clientFactory = clientFactory;
        _http = new HttpClient(new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5)
        })
        { Timeout = TimeSpan.FromSeconds(25) };
    }

    public async Task<IReadOnlyList<AiModelInfo>> FetchModelsAsync(
        AiProfileDraft draft,
        string? apiKeyOverride = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(draft);
        var endpoint = AiProviderCatalog.ValidateEndpoint(draft.Provider, draft.EndpointUrl);
        var key = ResolveEffectiveKey(draft, apiKeyOverride);
        var requiresKey = AiProviderCatalog.RequiresApiKey(draft.Provider, endpoint);

        if (requiresKey && string.IsNullOrWhiteSpace(key))
            throw new InvalidOperationException($"Enter an API key for {AiProviderCatalog.Get(draft.Provider).DisplayName} before fetching models.");

        if (draft.Provider == AiProvider.Ollama)
            return await FetchOllamaModelsAsync(endpoint, key, cancellationToken).ConfigureAwait(false);

        var (requestUri, configureHeaders) = BuildModelsRequest(draft.Provider, endpoint, key);
        using var request = new HttpRequestMessage(HttpMethod.Get, requestUri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true, NoStore = true };
        configureHeaders(request);

        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        var body = await ReadBoundedAsync(response.Content, MaximumDiscoveryBytes, cancellationToken).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            var detail = ScrubSecret(ExtractShortError(body), key);
            throw new HttpRequestException(
                $"Model discovery returned {(int)response.StatusCode} ({response.StatusCode})." +
                (string.IsNullOrWhiteSpace(detail) ? string.Empty : $" {detail}"));
        }

        return ParseModels(draft.Provider, body);
    }

    public async Task<AiConnectionTestResult> TestConnectionAsync(
        AiProfileDraft draft,
        string? apiKeyOverride = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(draft);
        var timer = Stopwatch.StartNew();
        string? key = null;

        try
        {
            var endpoint = AiProviderCatalog.ValidateEndpoint(draft.Provider, draft.EndpointUrl);
            key = ResolveEffectiveKey(draft, apiKeyOverride);
            var descriptor = AiProviderCatalog.Get(draft.Provider);

            var profile = new AiProfile(
                Id: draft.Id ?? "test",
                Name: string.IsNullOrWhiteSpace(draft.Name) ? descriptor.DisplayName : draft.Name.Trim(),
                Provider: draft.Provider,
                EndpointUrl: endpoint,
                Model: draft.Model?.Trim() ?? string.Empty,
                HasApiKey: !string.IsNullOrWhiteSpace(key),
                RequiresApiKey: AiProviderCatalog.RequiresApiKey(draft.Provider, endpoint),
                MaxOutputTokens: 32,
                Temperature: 0.0);

            using var chatClient = _clientFactory.CreateChatClient(profile, key);
            var messages = new[]
            {
                new ChatMessage(ChatRole.User, "Reply with the single word: OK.")
            };
            var options = new ChatOptions
            {
                ModelId = profile.Model,
                MaxOutputTokens = 32,
                Temperature = 0.0f
            };

            var response = await chatClient.GetResponseAsync(messages, options, cancellationToken).ConfigureAwait(false);
            timer.Stop();

            var resolvedModel = string.IsNullOrWhiteSpace(response.ModelId) ? profile.Model : response.ModelId;
            var reply = (response.Text ?? string.Empty).Trim();
            var preview = reply.Length > 48 ? reply[..45] + "..." : reply;
            var summary = string.IsNullOrWhiteSpace(preview)
                ? $"Connected to {descriptor.DisplayName} ({resolvedModel}) in {timer.ElapsedMilliseconds} ms."
                : $"Connected to {descriptor.DisplayName} ({resolvedModel}) in {timer.ElapsedMilliseconds} ms — reply: \"{preview}\"";

            return new AiConnectionTestResult(true, summary, timer.ElapsedMilliseconds, resolvedModel);
        }
        catch (OperationCanceledException)
        {
            timer.Stop();
            return new AiConnectionTestResult(false, $"Connection test timed out after {timer.ElapsedMilliseconds} ms.", timer.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            timer.Stop();
            var clean = ScrubSecret(ex.Message, key);
            return new AiConnectionTestResult(false, $"Connection failed: {clean}", timer.ElapsedMilliseconds);
        }
    }

    public void Dispose() => _http.Dispose();

    private string? ResolveEffectiveKey(AiProfileDraft draft, string? apiKeyOverride)
    {
        if (!string.IsNullOrWhiteSpace(apiKeyOverride))
            return apiKeyOverride.Trim();

        if (!string.IsNullOrWhiteSpace(draft.Id))
            return _vault.GetApiKeyForProfile(draft.Id);

        return null;
    }

    private static async Task<IReadOnlyList<AiModelInfo>> FetchOllamaModelsAsync(
        string normalizedEndpoint,
        string? apiKey,
        CancellationToken cancellationToken)
    {
        using var http = AiChatClientFactory.CreateHttpClient(extraHeaders: null, stripAuthorization: apiKey is null, bearerToken: apiKey);
        http.BaseAddress = new Uri(normalizedEndpoint.TrimEnd('/') + "/", UriKind.Absolute);
        http.Timeout = TimeSpan.FromSeconds(15);

        using var ollama = new OllamaApiClient(http);
        var models = await ollama.ListLocalModelsAsync(cancellationToken).ConfigureAwait(false);
        return models
            .Where(m => !string.IsNullOrWhiteSpace(m.Name))
            .Select(m => new AiModelInfo(m.Name, m.Name))
            .DistinctBy(m => m.Id, StringComparer.OrdinalIgnoreCase)
            .OrderBy(m => m.Id, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static (Uri Uri, Action<HttpRequestMessage> ConfigureHeaders) BuildModelsRequest(
        AiProvider provider,
        string normalizedEndpoint,
        string? apiKey)
    {
        switch (provider)
        {
            case AiProvider.Anthropic:
            {
                var uri = new Uri(normalizedEndpoint.TrimEnd('/') + "/v1/models", UriKind.Absolute);
                return (uri, req =>
                {
                    if (!string.IsNullOrWhiteSpace(apiKey))
                        req.Headers.TryAddWithoutValidation("x-api-key", apiKey);
                    req.Headers.TryAddWithoutValidation("anthropic-version", "2023-06-01");
                });
            }
            case AiProvider.Gemini:
            {
                var uri = new Uri(normalizedEndpoint.TrimEnd('/') + "/v1beta/models?pageSize=200", UriKind.Absolute);
                return (uri, req =>
                {
                    if (!string.IsNullOrWhiteSpace(apiKey))
                        req.Headers.TryAddWithoutValidation("x-goog-api-key", apiKey);
                });
            }
            default:
            {
                var baseUri = AiProviderCatalog.BuildOpenAiSdkBaseUri(provider, normalizedEndpoint);
                var uri = new Uri(baseUri.ToString().TrimEnd('/') + "/models", UriKind.Absolute);
                return (uri, req =>
                {
                    if (!string.IsNullOrWhiteSpace(apiKey))
                        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
                    if (provider == AiProvider.OpenRouter)
                    {
                        req.Headers.TryAddWithoutValidation("HTTP-Referer", "https://github.com/indoctrinatedrecluse/Upuaut");
                        req.Headers.TryAddWithoutValidation("X-Title", "Upuaut");
                    }
                });
            }
        }
    }

    public static IReadOnlyList<AiModelInfo> ParseModels(AiProvider provider, string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];

        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
        var root = doc.RootElement;
        var results = new List<AiModelInfo>();

        if (provider == AiProvider.Gemini && root.TryGetProperty("models", out var geminiModels) && geminiModels.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in geminiModels.EnumerateArray())
            {
                if (!item.TryGetProperty("name", out var nameProp) || nameProp.ValueKind != JsonValueKind.String) continue;
                var raw = nameProp.GetString() ?? string.Empty;
                var id = raw.StartsWith("models/", StringComparison.OrdinalIgnoreCase) ? raw["models/".Length..] : raw;
                if (string.IsNullOrWhiteSpace(id)) continue;

                // Filter out models that don't support generateContent when metadata is present.
                if (item.TryGetProperty("supportedGenerationMethods", out var methods) && methods.ValueKind == JsonValueKind.Array)
                {
                    var supportsGenerate = methods.EnumerateArray()
                        .Any(m => m.ValueKind == JsonValueKind.String && string.Equals(m.GetString(), "generateContent", StringComparison.OrdinalIgnoreCase));
                    if (!supportsGenerate) continue;
                }

                var display = item.TryGetProperty("displayName", out var disp) && disp.ValueKind == JsonValueKind.String
                    ? disp.GetString()
                    : id;
                results.Add(new AiModelInfo(id, display));
            }
        }
        else if (root.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in data.EnumerateArray())
            {
                if (!item.TryGetProperty("id", out var idProp) || idProp.ValueKind != JsonValueKind.String) continue;
                var id = idProp.GetString();
                if (string.IsNullOrWhiteSpace(id)) continue;
                var display = item.TryGetProperty("display_name", out var disp) && disp.ValueKind == JsonValueKind.String
                    ? disp.GetString()
                    : item.TryGetProperty("name", out var name) && name.ValueKind == JsonValueKind.String
                        ? name.GetString()
                        : id;
                results.Add(new AiModelInfo(id, display));
            }
        }

        return results
            .DistinctBy(m => m.Id, StringComparer.OrdinalIgnoreCase)
            .OrderBy(m => m.Id, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static async Task<string> ReadBoundedAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            var read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read == 0) break;
            if (ms.Length + read > maxBytes)
                throw new InvalidDataException("Model list response exceeded size limit.");
            ms.Write(buffer, 0, read);
        }
        return System.Text.Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private static string ExtractShortError(string body)
    {
        if (string.IsNullOrWhiteSpace(body)) return string.Empty;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("error", out var error))
            {
                if (error.ValueKind == JsonValueKind.String) return error.GetString() ?? string.Empty;
                if (error.ValueKind == JsonValueKind.Object && error.TryGetProperty("message", out var msg) && msg.ValueKind == JsonValueKind.String)
                    return msg.GetString() ?? string.Empty;
            }
            if (doc.RootElement.TryGetProperty("message", out var message) && message.ValueKind == JsonValueKind.String)
                return message.GetString() ?? string.Empty;
        }
        catch (JsonException) { }
        return string.Empty;
    }

    private static string ScrubSecret(string text, string? secret)
    {
        if (string.IsNullOrWhiteSpace(text)) return string.Empty;
        var clean = string.IsNullOrWhiteSpace(secret) ? text : text.Replace(secret, "[redacted]", StringComparison.Ordinal);
        return clean.Length <= 400 ? clean : clean[..397] + "...";
    }
}
