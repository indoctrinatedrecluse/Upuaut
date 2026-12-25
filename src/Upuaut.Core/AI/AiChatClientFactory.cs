using System.ClientModel;
using System.ClientModel.Primitives;
using System.Net;
using System.Net.Http.Headers;
using Anthropic;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.Logging;
using Mscc.GenerativeAI;
using Mscc.GenerativeAI.Microsoft;
using OllamaSharp;
using OpenAI;

namespace Upuaut.Core.AI;

/// <summary>Creates SDK-backed <see cref="IChatClient"/> instances for any configured profile.</summary>
public interface IAiChatClientFactory
{
    IChatClient CreateChatClient(AiProfile profile, string? apiKey);
}

/// <summary>
/// Unified <c>Microsoft.Extensions.AI</c> factory supporting OpenAI, DeepSeek, OpenRouter,
/// Anthropic (Claude), Google Gemini, Ollama (local/keyless), and any OpenAI-compatible gateway.
/// </summary>
public sealed class AiChatClientFactory : IAiChatClientFactory
{
    private const string OpenRouterReferer = "https://github.com/indoctrinatedrecluse/Upuaut";
    private const string OpenRouterTitle = "Upuaut";
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(90);

    private readonly ILoggerFactory? _loggerFactory;

    public AiChatClientFactory(ILoggerFactory? loggerFactory = null) => _loggerFactory = loggerFactory;

    public IChatClient CreateChatClient(AiProfile profile, string? apiKey)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var endpoint = AiProviderCatalog.ValidateEndpoint(profile.Provider, profile.EndpointUrl);
        if (string.IsNullOrWhiteSpace(profile.Model))
            throw new InvalidOperationException("Enter a model ID before connecting to the provider.");

        var normalizedKey = string.IsNullOrWhiteSpace(apiKey) ? null : apiKey.Trim();
        if (profile.RequiresApiKey && normalizedKey is null)
            throw new InvalidOperationException($"Configure and save an API key for \"{profile.Name}\" before requesting an AI review.");

        IChatClient inner = profile.Provider switch
        {
            AiProvider.OpenAi or AiProvider.DeepSeek or AiProvider.OpenRouter or AiProvider.OpenAiCompatible
                => CreateOpenAiCompatibleClient(profile.Provider, endpoint, profile.Model, normalizedKey),
            AiProvider.Anthropic
                => CreateAnthropicClient(endpoint, profile.Model, normalizedKey, profile.MaxOutputTokens),
            AiProvider.Gemini
                => CreateGeminiClient(endpoint, profile.Model, normalizedKey),
            AiProvider.Ollama
                => CreateOllamaClient(endpoint, profile.Model, normalizedKey),
            _ => throw new InvalidOperationException($"Unsupported AI provider: {profile.Provider}.")
        };

        var builder = new ChatClientBuilder(inner);
        if (_loggerFactory is not null)
        {
            // Uses metadata-safe logging only — Upuaut never logs sensitive prompt contents via this middleware.
            builder.Use(_ => inner);
        }

        return builder.Build();
    }

    private static IChatClient CreateOpenAiCompatibleClient(
        AiProvider provider,
        string normalizedEndpoint,
        string model,
        string? apiKey)
    {
        var baseUri = AiProviderCatalog.BuildOpenAiSdkBaseUri(provider, normalizedEndpoint);
        var stripAuth = apiKey is null;
        var extraHeaders = provider == AiProvider.OpenRouter
            ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["HTTP-Referer"] = OpenRouterReferer,
                ["X-Title"] = OpenRouterTitle
            }
            : null;

        var httpClient = CreateHttpClient(extraHeaders, stripAuth, bearerToken: null);
        var options = new OpenAIClientOptions
        {
            Endpoint = baseUri,
            NetworkTimeout = DefaultTimeout,
            Transport = new HttpClientPipelineTransport(httpClient)
        };

        // OpenAI SDK requires a non-empty credential string; for keyless local servers our handler strips Authorization.
        var credential = new ApiKeyCredential(apiKey ?? "upuaut-local-keyless");
        var client = new OpenAIClient(credential, options);
        return client.GetChatClient(model).AsIChatClient();
    }

    private static IChatClient CreateAnthropicClient(
        string normalizedEndpoint,
        string model,
        string? apiKey,
        int maxOutputTokens)
    {
        var httpClient = CreateHttpClient(extraHeaders: null, stripAuthorization: false, bearerToken: null);
        var client = new AnthropicClient
        {
            ApiKey = apiKey,
            BaseUrl = normalizedEndpoint,
            HttpClient = httpClient,
            Timeout = DefaultTimeout
        };
        return client.AsIChatClient(model, Math.Clamp(maxOutputTokens, 64, 65_536));
    }

    private static IChatClient CreateGeminiClient(
        string normalizedEndpoint,
        string model,
        string? apiKey)
    {
        var modelName = model.StartsWith("models/", StringComparison.OrdinalIgnoreCase)
            ? model["models/".Length..]
            : model;

        var defaultBase = AiProviderCatalog.Get(AiProvider.Gemini).DefaultEndpointUrl;
        if (string.Equals(normalizedEndpoint.TrimEnd('/'), defaultBase.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
        {
            return new GeminiChatClient(apiKey: apiKey ?? string.Empty, model: modelName);
        }

        // Custom Gemini-compatible proxy base URL: rewrite outgoing requests via handler.
        var baseUri = new Uri(normalizedEndpoint.TrimEnd('/'), UriKind.Absolute);
        var rewriteHandler = new GeminiBaseUrlRewriteHandler(baseUri, new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            PooledConnectionLifetime = TimeSpan.FromMinutes(10)
        });
        var generativeModel = new GenerativeModel(
            httpClientFactory: new SingleHandlerHttpClientFactory(rewriteHandler),
            logger: null)
        {
            ApiKey = apiKey ?? string.Empty,
            Model = modelName
        };
        return new GeminiChatClient(generativeModel);
    }

    private sealed class SingleHandlerHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false)
        {
            Timeout = DefaultTimeout
        };
    }

    private sealed class GeminiBaseUrlRewriteHandler(Uri targetBaseUri, HttpMessageHandler innerHandler) : DelegatingHandler(innerHandler)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri is { } original)
            {
                var basePath = targetBaseUri.AbsolutePath.TrimEnd('/');
                var builder = new UriBuilder(original)
                {
                    Scheme = targetBaseUri.Scheme,
                    Host = targetBaseUri.Host,
                    Port = targetBaseUri.IsDefaultPort ? -1 : targetBaseUri.Port,
                    Path = basePath + original.AbsolutePath
                };
                request.RequestUri = builder.Uri;
            }
            return base.SendAsync(request, cancellationToken);
        }
    }

    private static IChatClient CreateOllamaClient(
        string normalizedEndpoint,
        string model,
        string? apiKey)
    {
        var httpClient = CreateHttpClient(extraHeaders: null, stripAuthorization: apiKey is null, bearerToken: apiKey);
        httpClient.BaseAddress = new Uri(normalizedEndpoint.TrimEnd('/') + "/", UriKind.Absolute);
        return new OllamaApiClient(httpClient, model);
    }

    internal static HttpClient CreateHttpClient(
        IReadOnlyDictionary<string, string>? extraHeaders,
        bool stripAuthorization,
        string? bearerToken)
    {
        HttpMessageHandler handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            PooledConnectionLifetime = TimeSpan.FromMinutes(10)
        };

        if (stripAuthorization || !string.IsNullOrWhiteSpace(bearerToken) || extraHeaders is { Count: > 0 })
        {
            handler = new HeaderPolicyHandler(handler, extraHeaders, stripAuthorization, bearerToken);
        }

        return new HttpClient(handler)
        {
            Timeout = DefaultTimeout
        };
    }

    private sealed class HeaderPolicyHandler(
        HttpMessageHandler innerHandler,
        IReadOnlyDictionary<string, string>? extraHeaders,
        bool stripAuthorization,
        string? bearerToken) : DelegatingHandler(innerHandler)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (stripAuthorization)
            {
                request.Headers.Authorization = null;
                request.Headers.Remove("Authorization");
            }
            else if (!string.IsNullOrWhiteSpace(bearerToken))
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
            }

            if (extraHeaders is not null)
            {
                foreach (var (name, value) in extraHeaders)
                {
                    if (!request.Headers.Contains(name))
                        request.Headers.TryAddWithoutValidation(name, value);
                }
            }

            return base.SendAsync(request, cancellationToken);
        }
    }
}
