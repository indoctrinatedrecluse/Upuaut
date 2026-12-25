namespace Upuaut.Core.AI;

/// <summary>Subsystem domain requesting AI analysis.</summary>
public enum AiAnalysisDomain
{
    LogLab,
    Chronicles,
    Scout,
    CrashForensics,
    Weigher
}

/// <summary>Structured request for AI review with bounded tokens and domain-specific guardrails.</summary>
public sealed record AiInvestigationRequest(
    AiAnalysisDomain Domain,
    string Title,
    string UserPrompt,
    string SystemInstruction,
    string? UnitSummary = null,
    AiPromptBudget? Budget = null
);

/// <summary>Rich response returned by the unified Microsoft.Extensions.AI pipeline.</summary>
public sealed record AiInvestigationResult(
    string Text,
    string ProfileName,
    AiProvider Provider,
    string ModelId,
    long DurationMs,
    long? InputTokens = null,
    long? OutputTokens = null,
    string? FinishReason = null,
    bool UsedFallback = false);

/// <summary>Incremental chunk yielded while streaming an investigation response.</summary>
public sealed record AiStreamChunk(
    string? DeltaText = null,
    AiInvestigationResult? CompletedResult = null,
    string? Notice = null);

/// <summary>Contract for AI review services with support for structured investigation requests and streaming.</summary>
public interface ILlmAssistantService
{
    Task<string> AnalyzeAsync(string selectedLogEntry, CancellationToken cancellationToken = default);
    Task<string> AnalyzeInvestigationAsync(AiInvestigationRequest request, CancellationToken cancellationToken = default);

    async Task<AiInvestigationResult> AnalyzeInvestigationDetailedAsync(
        AiInvestigationRequest request,
        string? profileId = null,
        CancellationToken cancellationToken = default)
    {
        var started = System.Diagnostics.Stopwatch.StartNew();
        var text = await AnalyzeInvestigationAsync(request, cancellationToken).ConfigureAwait(false);
        started.Stop();
        return new AiInvestigationResult(
            text,
            "Active Profile",
            AiProvider.OpenAiCompatible,
            "unknown",
            started.ElapsedMilliseconds);
    }

    async IAsyncEnumerable<AiStreamChunk> StreamInvestigationAsync(
        AiInvestigationRequest request,
        string? profileId = null,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var result = await AnalyzeInvestigationDetailedAsync(request, profileId, cancellationToken).ConfigureAwait(false);
        yield return new AiStreamChunk(DeltaText: result.Text, CompletedResult: result);
    }
}
