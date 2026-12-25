using Upuaut.Core.Models;

namespace Upuaut.Core.AI;

/// <summary>
/// Immutable, read-only snapshot of cross-suite evidence submitted to the Unified Investigator.
/// Captured when the operator explicitly starts an incident analysis.
/// </summary>
public sealed record InvestigationEvidenceScope(
    string CaseTitle,
    string TimeWindowDescription,
    IReadOnlyList<TriageItem> TriageItems,
    IReadOnlyList<PacketFrame> Packets,
    IReadOnlyDictionary<string, string>? AnalystNotes = null,
    AiRedactionOptions? RedactionOptions = null)
{
    public IReadOnlyDictionary<string, string> Notes =>
        AnalystNotes ?? new Dictionary<string, string>();

    public AiRedactionOptions EffectiveRedaction =>
        RedactionOptions ?? AiRedactionOptions.Default;
}

/// <summary>Auditable record of a single read-only local tool call executed by the AI.</summary>
public sealed record AiToolInvocationRecord(
    int Sequence,
    string ToolName,
    string ArgumentsSummary,
    string ResultSummary,
    long DurationMs);

/// <summary>Structured hypothesis emitted by the Unified Investigator.</summary>
public sealed record RcaHypothesis(
    string Title,
    string Confidence,
    string Reasoning,
    IReadOnlyList<string>? SupportingEvidenceIds = null)
{
    public IReadOnlyList<string> EvidenceIds => SupportingEvidenceIds ?? [];
}

/// <summary>Typed citation linking an RCA claim back to a specific local evidence record.</summary>
public sealed record RcaEvidenceCitation(
    string Id,
    string Source,
    string Summary);

/// <summary>Safe, concrete next verification or escalation step.</summary>
public sealed record RcaRecommendedAction(
    string Action,
    string SafetyLevel,
    string Rationale);

/// <summary>Structured root-cause analysis report returned by the Unified Investigator.</summary>
public sealed record UnifiedRcaReport(
    string ExecutiveSummary,
    string SeverityAssessment,
    IReadOnlyList<RcaHypothesis>? Hypotheses = null,
    IReadOnlyList<RcaEvidenceCitation>? CitedEvidence = null,
    IReadOnlyList<RcaRecommendedAction>? RecommendedActions = null,
    IReadOnlyList<string>? UncertaintiesAndGaps = null,
    string? RawMarkdownFallback = null)
{
    public IReadOnlyList<RcaHypothesis> EffectiveHypotheses => Hypotheses ?? [];
    public IReadOnlyList<RcaEvidenceCitation> EffectiveCitations => CitedEvidence ?? [];
    public IReadOnlyList<RcaRecommendedAction> EffectiveActions => RecommendedActions ?? [];
    public IReadOnlyList<string> EffectiveGaps => UncertaintiesAndGaps ?? [];
}

/// <summary>Completed result from a unified cross-suite AI investigation.</summary>
public sealed record UnifiedInvestigationResult(
    UnifiedRcaReport Report,
    IReadOnlyList<AiToolInvocationRecord> ToolAuditTrail,
    string ProfileName,
    AiProvider Provider,
    string ModelId,
    long DurationMs,
    long? InputTokens = null,
    long? OutputTokens = null,
    bool UsedFallback = false,
    string? Notice = null);

/// <summary>Contract for the cross-suite tool-calling Unified Investigator.</summary>
public interface IUnifiedInvestigatorService
{
    Task<UnifiedInvestigationResult> InvestigateAsync(
        InvestigationEvidenceScope scope,
        Action<AiToolInvocationRecord>? onToolInvoked = null,
        Action<string>? onNotice = null,
        CancellationToken cancellationToken = default);
}
