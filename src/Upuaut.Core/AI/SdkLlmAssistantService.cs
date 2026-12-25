using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using Microsoft.Extensions.AI;

namespace Upuaut.Core.AI;

/// <summary>
/// Unified <c>Microsoft.Extensions.AI</c> assistant service powering all Upuaut workspaces.
/// Supports token-by-token streaming, cancellation, per-workspace profile routing,
/// transient fallback chains, usage telemetry, and strict secret scrubbing.
/// </summary>
public sealed class SdkLlmAssistantService : ILlmAssistantService
{
    public const int MaximumAssistantCharacters = 200_000;

    private readonly IAiProfileVaultService _vault;
    private readonly IAiChatClientFactory _clientFactory;

    public SdkLlmAssistantService(IAiProfileVaultService vault, IAiChatClientFactory clientFactory)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ArgumentNullException.ThrowIfNull(clientFactory);
        _vault = vault;
        _clientFactory = clientFactory;
    }

    public Task<string> AnalyzeAsync(string selectedLogEntry, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(selectedLogEntry))
            throw new InvalidOperationException("Select an item before requesting an AI review.");

        return AnalyzeInvestigationAsync(AiPromptEngine.BuildLegacyEntryRequest(selectedLogEntry), cancellationToken);
    }

    public async Task<string> AnalyzeInvestigationAsync(AiInvestigationRequest request, CancellationToken cancellationToken = default)
    {
        var result = await AnalyzeInvestigationDetailedAsync(request, profileId: null, cancellationToken).ConfigureAwait(false);
        return result.Text;
    }

    public async Task<AiInvestigationResult> AnalyzeInvestigationDetailedAsync(
        AiInvestigationRequest request,
        string? profileId = null,
        CancellationToken cancellationToken = default)
    {
        AiInvestigationResult? completed = null;
        await foreach (var chunk in StreamInvestigationAsync(request, profileId, cancellationToken).ConfigureAwait(false))
        {
            if (chunk.CompletedResult is not null)
                completed = chunk.CompletedResult;
        }

        if (completed is not null) return completed;
        throw new InvalidDataException("The provider returned no readable assistant text.");
    }

    public async IAsyncEnumerable<AiStreamChunk> StreamInvestigationAsync(
        AiInvestigationRequest request,
        string? profileId = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.UserPrompt))
            throw new InvalidOperationException("Select an item before requesting an AI review.");

        if (request.UserPrompt.Length > AiPromptEngine.MaximumAcceptedCharacters)
            throw new InvalidOperationException(
                $"The request exceeds the {AiPromptEngine.MaximumAcceptedCharacters:N0}-character AI review limit. Select a shorter unit or use local analysis only.");

        request = AiPromptEngine.EnforceBudget(request);

        var snapshot = _vault.LoadVault();
        var primary = ResolvePrimaryProfile(snapshot, request.Domain, profileId);
        if (primary is null)
            throw new InvalidOperationException("Configure an AI profile before requesting an AI review.");

        var fallback = ResolveFallbackProfile(snapshot, primary.Id);

        // Execute primary; if it fails with a transient error *before* emitting visible text,
        // automatically retry once against the configured fallback profile.
        var emittedVisible = false;
        Exception? transientFailure = null;
        var primaryNotice = (string?)null;

        await using (var enumerator = StreamSingleProfileAsync(primary, request, usedFallback: false, cancellationToken).GetAsyncEnumerator(cancellationToken))
        {
            while (true)
            {
                AiStreamChunk current;
                try
                {
                    if (!await enumerator.MoveNextAsync().ConfigureAwait(false))
                        break;
                    current = enumerator.Current;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (!emittedVisible && fallback is not null && IsTransientFailure(ex))
                {
                    transientFailure = ex;
                    primaryNotice = $"Primary profile \"{primary.Name}\" hit a transient error ({ShortErrorLabel(ex)}). Retrying via fallback \"{fallback.Name}\"…";
                    break;
                }

                if (!string.IsNullOrEmpty(current.DeltaText))
                    emittedVisible = true;
                yield return current;
            }
        }

        if (transientFailure is not null && fallback is not null)
        {
            yield return new AiStreamChunk(Notice: primaryNotice);
            await foreach (var chunk in StreamSingleProfileAsync(fallback, request, usedFallback: true, cancellationToken).ConfigureAwait(false))
            {
                yield return chunk;
            }
        }
    }

    private async IAsyncEnumerable<AiStreamChunk> StreamSingleProfileAsync(
        AiProfile profile,
        AiInvestigationRequest request,
        bool usedFallback,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var apiKey = _vault.GetApiKeyForProfile(profile.Id);
        if (profile.RequiresApiKey && string.IsNullOrWhiteSpace(apiKey))
            throw new InvalidOperationException($"Configure and save an API key for \"{profile.Name}\" before requesting an AI review.");

        var messages = new List<ChatMessage>(2);
        if (!string.IsNullOrWhiteSpace(request.SystemInstruction))
            messages.Add(new ChatMessage(ChatRole.System, request.SystemInstruction));
        messages.Add(new ChatMessage(ChatRole.User, request.UserPrompt));

        var options = new ChatOptions
        {
            ModelId = profile.Model,
            Temperature = (float)Math.Clamp(profile.Temperature, 0.0, 2.0),
            MaxOutputTokens = Math.Clamp(profile.MaxOutputTokens, 64, 65_536)
        };

        var visible = new StringBuilder();
        var reasoning = new StringBuilder();
        long? inputTokens = null;
        long? outputTokens = null;
        string? resolvedModel = null;
        string? finishReason = null;
        var truncated = false;

        var stopwatch = Stopwatch.StartNew();
        IChatClient? chatClient = null;
        IAsyncEnumerator<ChatResponseUpdate>? streamEnum = null;
        try
        {
            chatClient = _clientFactory.CreateChatClient(profile, apiKey);
            streamEnum = chatClient.GetStreamingResponseAsync(messages, options, cancellationToken).GetAsyncEnumerator(cancellationToken);

            while (true)
            {
                ChatResponseUpdate update;
                try
                {
                    if (!await streamEnum.MoveNextAsync().ConfigureAwait(false))
                        break;
                    update = streamEnum.Current;
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (InvalidDataException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    throw WrapAndScrubException(ex, profile, apiKey);
                }

                if (!string.IsNullOrWhiteSpace(update.ModelId))
                    resolvedModel = update.ModelId;
                if (update.FinishReason is not null)
                    finishReason = update.FinishReason.ToString();

                var deltaText = update.Text;
                var reasoningDelta = new StringBuilder();
                foreach (var content in update.Contents)
                {
                    if (content is UsageContent usage && usage.Details is not null)
                    {
                        if (usage.Details.InputTokenCount is not null) inputTokens = usage.Details.InputTokenCount;
                        if (usage.Details.OutputTokenCount is not null) outputTokens = usage.Details.OutputTokenCount;
                    }
                    else if (content is TextReasoningContent reasoningContent && !string.IsNullOrEmpty(reasoningContent.Text))
                    {
                        reasoningDelta.Append(reasoningContent.Text);
                    }
                }

                if (reasoningDelta.Length > 0 && reasoning.Length < MaximumAssistantCharacters)
                    reasoning.Append(reasoningDelta);

                if (!string.IsNullOrEmpty(deltaText) && !truncated)
                {
                    var remaining = MaximumAssistantCharacters - visible.Length;
                    if (remaining <= 0)
                    {
                        truncated = true;
                        const string marker = "\n\n[... AI response truncated at the display limit ...]";
                        yield return new AiStreamChunk(DeltaText: marker);
                    }
                    else
                    {
                        var slice = deltaText.Length <= remaining ? deltaText : deltaText[..remaining];
                        visible.Append(slice);
                        yield return new AiStreamChunk(DeltaText: slice);
                        if (slice.Length < deltaText.Length)
                        {
                            truncated = true;
                            const string marker = "\n\n[... AI response truncated at the display limit ...]";
                            yield return new AiStreamChunk(DeltaText: marker);
                        }
                    }
                }
            }
        }
        finally
        {
            if (streamEnum is not null)
                await streamEnum.DisposeAsync().ConfigureAwait(false);
            chatClient?.Dispose();
        }

        stopwatch.Stop();

        var finalRaw = visible.Length > 0 ? visible.ToString().Trim() : reasoning.ToString().Trim();
        if (string.IsNullOrWhiteSpace(finalRaw))
        {
            var label = AiProviderCatalog.Get(profile.Provider).DisplayName;
            if (!string.IsNullOrWhiteSpace(finishReason) && finishReason.Equals("Length", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(
                    $"{label} stopped at the output token limit before writing an answer. Increase Max Output Tokens on profile \"{profile.Name}\" or select a shorter unit.");
            }

            throw new InvalidDataException(
                $"{label} returned a response with no readable assistant text" +
                (string.IsNullOrWhiteSpace(finishReason) ? "." : $" (finish reason: {finishReason})."));
        }

        var cleaned = UnwrapMarkdownFence(finalRaw);
        if (cleaned.Length > MaximumAssistantCharacters)
        {
            const string marker = "\n\n[... AI response truncated at the display limit ...]";
            cleaned = cleaned[..(MaximumAssistantCharacters - marker.Length)].TrimEnd() + marker;
        }

        yield return new AiStreamChunk(
            CompletedResult: new AiInvestigationResult(
                Text: cleaned,
                ProfileName: profile.Name,
                Provider: profile.Provider,
                ModelId: string.IsNullOrWhiteSpace(resolvedModel) ? profile.Model : resolvedModel,
                DurationMs: stopwatch.ElapsedMilliseconds,
                InputTokens: inputTokens,
                OutputTokens: outputTokens,
                FinishReason: finishReason,
                UsedFallback: usedFallback));
    }

    private static AiProfile? ResolvePrimaryProfile(AiVaultSnapshot snapshot, AiAnalysisDomain domain, string? explicitProfileId)
    {
        if (!string.IsNullOrWhiteSpace(explicitProfileId))
        {
            var explicitProfile = snapshot.Profiles.FirstOrDefault(p => string.Equals(p.Id, explicitProfileId, StringComparison.Ordinal));
            if (explicitProfile is not null) return explicitProfile;
        }
        return snapshot.ResolveForDomain(domain);
    }

    private static AiProfile? ResolveFallbackProfile(AiVaultSnapshot snapshot, string primaryId)
    {
        if (string.IsNullOrWhiteSpace(snapshot.FallbackProfileId)) return null;
        if (string.Equals(snapshot.FallbackProfileId, primaryId, StringComparison.Ordinal)) return null;
        var candidate = snapshot.Profiles.FirstOrDefault(p => string.Equals(p.Id, snapshot.FallbackProfileId, StringComparison.Ordinal));
        return candidate is { IsReady: true } ? candidate : null;
    }

    internal static bool IsTransientFailure(Exception ex)
    {
        if (ex is TimeoutException) return true;
        if (ex is HttpRequestException http)
        {
            if (http.StatusCode is null) return true;
            var code = (int)http.StatusCode.Value;
            return http.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.RequestTimeout or HttpStatusCode.GatewayTimeout
                || code >= 500;
        }
        if (ex.InnerException is HttpRequestException innerHttp)
            return IsTransientFailure(innerHttp);
        return false;
    }

    private static string ShortErrorLabel(Exception ex)
    {
        if (ex is HttpRequestException { StatusCode: { } code })
            return $"{(int)code} {code}";
        if (ex.InnerException is HttpRequestException { StatusCode: { } innerCode })
            return $"{(int)innerCode} {innerCode}";
        return ex.GetType().Name;
    }

    private static Exception WrapAndScrubException(Exception ex, AiProfile profile, string? apiKey)
    {
        if (ex is InvalidOperationException && !string.IsNullOrWhiteSpace(apiKey) && ex.Message.Contains(apiKey, StringComparison.Ordinal))
            return new InvalidOperationException(ScrubSecret(ex.Message, apiKey));
        if (ex is InvalidOperationException)
            return ex;

        var scrubbed = ScrubSecret(ex.Message, apiKey);
        var statusHint = TryMapStatusGuidance(ex);
        var statusCode = (ex as HttpRequestException)?.StatusCode ?? (ex.InnerException as HttpRequestException)?.StatusCode;
        return new HttpRequestException(
            $"{AiProviderCatalog.Get(profile.Provider).DisplayName} request failed. {statusHint}{scrubbed}".Trim(),
            ex,
            statusCode);
    }

    internal static string UnwrapMarkdownFence(string text)
    {
        if (!text.StartsWith("```", StringComparison.Ordinal) || !text.EndsWith("```", StringComparison.Ordinal) || text.Length < 7)
            return text;

        var firstLineEnd = text.IndexOf('\n');
        if (firstLineEnd < 0 || firstLineEnd > 24)
            return text;

        var language = text[3..firstLineEnd].Trim();
        if (language.Length > 0 && !language.Equals("markdown", StringComparison.OrdinalIgnoreCase) && !language.Equals("md", StringComparison.OrdinalIgnoreCase))
            return text;

        return text[(firstLineEnd + 1)..^3].Trim();
    }

    private static string ScrubSecret(string? message, string? secret)
    {
        if (string.IsNullOrWhiteSpace(message)) return string.Empty;
        var scrubbed = string.IsNullOrWhiteSpace(secret)
            ? message
            : message.Replace(secret, "[redacted]", StringComparison.Ordinal);
        return scrubbed.Length <= 500 ? scrubbed : scrubbed[..497] + "...";
    }

    private static string TryMapStatusGuidance(Exception ex)
    {
        var code = (ex as HttpRequestException)?.StatusCode ?? (ex.InnerException as HttpRequestException)?.StatusCode;
        if (code is null) return string.Empty;

        return code.Value switch
        {
            HttpStatusCode.Unauthorized => "Check the saved API key and selected provider. ",
            HttpStatusCode.Forbidden => "Check the key's permissions, region, and model access. ",
            HttpStatusCode.NotFound => "Check the endpoint URL and model ID. ",
            HttpStatusCode.TooManyRequests => "Rate or quota limit reached; wait before retrying. ",
            _ when (int)code.Value >= 500 => "Upstream server error. ",
            _ => string.Empty
        };
    }
}
