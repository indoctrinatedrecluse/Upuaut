using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;
using Microsoft.Extensions.AI;
using Upuaut.Core.Diagnostics;
using Upuaut.Core.Models;

namespace Upuaut.Core.AI;

/// <summary>
/// Builds strictly read-only, bounded, redaction-aware <see cref="AIFunction"/> tools over an
/// <see cref="InvestigationEvidenceScope"/> snapshot so the Unified Investigator can query
/// Upuaut's own evidence buffers on demand while maintaining a complete local audit trail.
/// </summary>
public sealed class InvestigationToolSuite
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly InvestigationEvidenceScope _scope;
    private readonly Action<AiToolInvocationRecord>? _onToolInvoked;
    private readonly List<AiToolInvocationRecord> _auditTrail = [];
    private readonly object _gate = new();
    private int _sequence;

    public InvestigationToolSuite(
        InvestigationEvidenceScope scope,
        Action<AiToolInvocationRecord>? onToolInvoked = null)
    {
        ArgumentNullException.ThrowIfNull(scope);
        _scope = scope;
        _onToolInvoked = onToolInvoked;
    }

    public IReadOnlyList<AiToolInvocationRecord> AuditTrail
    {
        get { lock (_gate) return _auditTrail.ToArray(); }
    }

    public IReadOnlyList<AITool> CreateTools() =>
    [
        AIFunctionFactory.Create(GetIncidentOverview, name: "get_incident_overview", description: "Returns summary counts, time range, top event IDs/providers, top protocols/processes, and highest-confidence correlated items."),
        AIFunctionFactory.Create(SearchEvents, name: "search_events", description: "Searches correlated Chronicles and imported log events in the incident window. Returns citation IDs like EVT:<RecordId> or LOG:<EventId>."),
        AIFunctionFactory.Create(GetEventDetails, name: "get_event_details", description: "Returns full redacted details for a single event including its nearest correlated network packet, nearby log, and analyst note."),
        AIFunctionFactory.Create(QueryPackets, name: "query_packets", description: "Queries captured Scout network frames including DNS queries, TLS SNI/JA3/JA4, and process attribution. Returns citation IDs like PKT:<FrameNumber>."),
        AIFunctionFactory.Create(LookupStatusCode, name: "lookup_status_code", description: "Decodes a Windows NTSTATUS, HRESULT, Win32 error, or BugCheck hex code using Upuaut's authoritative offline status table."),
        AIFunctionFactory.Create(LookupIp, name: "lookup_ip", description: "Classifies an IP address (private/loopback/cloud/CDN/ASN/country) using Upuaut's offline IP attribution table.")
    ];

    private string GetIncidentOverview()
    {
        return ExecuteAudited("get_incident_overview", "()", () =>
        {
            var topProviders = _scope.TriageItems
                .GroupBy(i => i.Log.ProviderName)
                .OrderByDescending(g => g.Count())
                .Take(8)
                .Select(g => new { provider = g.Key, count = g.Count() })
                .ToArray();

            var topEventIds = _scope.TriageItems
                .GroupBy(i => i.Log.EventId)
                .OrderByDescending(g => g.Count())
                .Take(8)
                .Select(g => new { eventId = g.Key, count = g.Count() })
                .ToArray();

            var topProtocols = _scope.Packets
                .GroupBy(p => p.Protocol.ToString())
                .OrderByDescending(g => g.Count())
                .Take(6)
                .Select(g => new { protocol = g.Key, count = g.Count() })
                .ToArray();

            var topProcesses = _scope.Packets
                .Where(p => !string.IsNullOrWhiteSpace(p.ProcessName))
                .GroupBy(p => p.ProcessName!)
                .OrderByDescending(g => g.Count())
                .Take(6)
                .Select(g => new { process = g.Key, frames = g.Count() })
                .ToArray();

            var topCorrelated = _scope.TriageItems
                .Where(i => i.NearestPacket is not null)
                .OrderByDescending(i => i.OverallConfidence)
                .Take(8)
                .Select(i => new
                {
                    id = CitationIdFor(i.Log),
                    timestampUtc = i.Log.Timestamp.ToUniversalTime().ToString("O"),
                    provider = i.Log.ProviderName,
                    level = i.Log.Level.ToString(),
                    confidence = i.OverallConfidence,
                    packetId = $"PKT:{i.NearestPacket!.FrameNumber}",
                    process = i.NearestPacket.ProcessName,
                    basis = i.PacketMatchBasis
                })
                .ToArray();

            var payload = new
            {
                caseTitle = Redact(_scope.CaseTitle, 160),
                timeWindow = _scope.TimeWindowDescription,
                totalEvents = _scope.TriageItems.Count,
                totalPackets = _scope.Packets.Count,
                correlatedEvents = _scope.TriageItems.Count(i => i.NearestPacket is not null),
                analystNotesCount = _scope.Notes.Count,
                topProviders,
                topEventIds,
                topProtocols,
                topProcesses,
                topCorrelated
            };

            return ($"{_scope.TriageItems.Count} events, {_scope.Packets.Count} frames, {topCorrelated.Length} top links", JsonSerializer.Serialize(payload, JsonOptions));
        });
    }

    private string SearchEvents(
        [Description("Optional case-insensitive substring to match message, provider, or source file.")] string? query = null,
        [Description("Optional Windows Event ID filter.")] int? eventId = null,
        [Description("Optional severity filter: Critical, Error, Warning, Information.")] string? level = null,
        [Description("Maximum results to return (1-25).")] int limit = 15)
    {
        var capped = Math.Clamp(limit, 1, 25);
        var args = $"query={query ?? "*"}, eventId={eventId?.ToString() ?? "*"}, level={level ?? "*"}, limit={capped}";
        return ExecuteAudited("search_events", args, () =>
        {
            var q = _scope.TriageItems.AsEnumerable();
            if (eventId.HasValue)
                q = q.Where(i => i.Log.EventId == eventId.Value);
            if (!string.IsNullOrWhiteSpace(level))
                q = q.Where(i => i.Log.Level.ToString().Equals(level.Trim(), StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(query))
            {
                var term = query.Trim();
                q = q.Where(i =>
                    (i.Log.Message?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                    || i.Log.ProviderName.Contains(term, StringComparison.OrdinalIgnoreCase)
                    || (i.Log.SourceFile?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false));
            }

            var matches = q
                .OrderByDescending(i => i.OverallConfidence)
                .ThenByDescending(i => i.Log.Timestamp)
                .Take(capped)
                .Select(i => new
                {
                    id = CitationIdFor(i.Log),
                    timestampUtc = i.Log.Timestamp.ToUniversalTime().ToString("O"),
                    channel = i.Log.Channel,
                    provider = i.Log.ProviderName,
                    eventId = i.Log.EventId,
                    level = i.Log.Level.ToString(),
                    confidence = i.OverallConfidence,
                    nearestPacket = i.NearestPacket is null ? null : $"PKT:{i.NearestPacket.FrameNumber}",
                    message = Redact(i.Log.Message, 280)
                })
                .ToArray();

            return ($"{matches.Length} event(s)", JsonSerializer.Serialize(new { count = matches.Length, events = matches }, JsonOptions));
        });
    }

    private string GetEventDetails(
        [Description("Citation ID (e.g. EVT:1234 or LOG:56) or numeric RecordId.")] string recordId)
    {
        var raw = (recordId ?? string.Empty).Trim();
        return ExecuteAudited("get_event_details", $"id={raw}", () =>
        {
            var item = _scope.TriageItems.FirstOrDefault(i =>
                string.Equals(CitationIdFor(i.Log), raw, StringComparison.OrdinalIgnoreCase)
                || i.Log.RecordId.ToString() == raw
                || i.Log.EventId.ToString() == raw);

            if (item is null)
                return ("Not found", JsonSerializer.Serialize(new { found = false, id = raw }, JsonOptions));

            var noteKey = $"{item.Log.Channel}:{item.Log.RecordId}:{item.Log.EventId}";
            _scope.Notes.TryGetValue(noteKey, out var note);

            var detail = new
            {
                found = true,
                id = CitationIdFor(item.Log),
                timestampUtc = item.Log.Timestamp.ToUniversalTime().ToString("O"),
                channel = item.Log.Channel,
                provider = item.Log.ProviderName,
                eventId = item.Log.EventId,
                level = item.Log.Level.ToString(),
                computer = item.Log.ComputerName,
                sourceFile = item.Log.SourceFile,
                message = Redact(item.Log.Message, 1200),
                confidence = item.OverallConfidence,
                confidenceTier = item.ConfidenceTier,
                matchBasis = item.PacketMatchBasis,
                nearestPacket = item.NearestPacket is { } p ? new
                {
                    id = $"PKT:{p.FrameNumber}",
                    protocol = p.Protocol.ToString(),
                    src = $"{p.SourceIp}:{p.SourcePort}",
                    dst = $"{p.DestinationIp}:{p.DestinationPort}",
                    process = p.ProcessName,
                    deltaMs = item.TimeDelta?.TotalMilliseconds,
                    sni = p.TlsInfo?.SniHostname,
                    ja4 = p.TlsInfo?.Ja4Hash,
                    dnsQuery = p.DnsQueryName ?? p.DnsInfo?.Queries.FirstOrDefault()?.Name,
                    dnsRcode = p.DnsInfo?.ResponseCode,
                    summary = Redact(p.Summary, 240)
                } : null,
                nearestRelatedLog = item.NearestRelatedLog is { } rel ? new
                {
                    id = CitationIdFor(rel),
                    provider = rel.ProviderName,
                    deltaMs = item.RelatedLogDelta?.TotalMilliseconds,
                    message = Redact(rel.Message, 240)
                } : null,
                analystNote = string.IsNullOrWhiteSpace(note) ? null : Redact(note, 400)
            };

            return ($"Found {detail.id}", JsonSerializer.Serialize(detail, JsonOptions));
        });
    }

    private string QueryPackets(
        [Description("Optional IP address, hostname, SNI, JA3/JA4, or DNS name substring.")] string? ipOrHost = null,
        [Description("Optional protocol name (TCP, UDP, DNS, TLS, HTTP, QUIC, ICMP).")] string? protocol = null,
        [Description("Optional process name substring.")] string? processName = null,
        [Description("Maximum frames to return (1-25).")] int limit = 20)
    {
        var capped = Math.Clamp(limit, 1, 25);
        var args = $"ipOrHost={ipOrHost ?? "*"}, protocol={protocol ?? "*"}, process={processName ?? "*"}, limit={capped}";
        return ExecuteAudited("query_packets", args, () =>
        {
            var q = _scope.Packets.AsEnumerable();
            if (!string.IsNullOrWhiteSpace(protocol))
            {
                var proto = protocol.Trim();
                q = q.Where(p => p.Protocol.ToString().Equals(proto, StringComparison.OrdinalIgnoreCase)
                    || p.TransportProtocol.ToString().Equals(proto, StringComparison.OrdinalIgnoreCase));
            }
            if (!string.IsNullOrWhiteSpace(processName))
            {
                var proc = processName.Trim();
                q = q.Where(p => p.ProcessName?.Contains(proc, StringComparison.OrdinalIgnoreCase) ?? false);
            }
            if (!string.IsNullOrWhiteSpace(ipOrHost))
            {
                var term = ipOrHost.Trim();
                q = q.Where(p =>
                    p.SourceIp.Contains(term, StringComparison.OrdinalIgnoreCase)
                    || p.DestinationIp.Contains(term, StringComparison.OrdinalIgnoreCase)
                    || p.Summary.Contains(term, StringComparison.OrdinalIgnoreCase)
                    || (p.TlsInfo?.SniHostname?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (p.TlsInfo?.Ja3Hash?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (p.TlsInfo?.Ja4Hash?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (p.DnsQueryName?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)
                    || (p.DnsInfo?.Queries.Any(dq => dq.Name.Contains(term, StringComparison.OrdinalIgnoreCase)) ?? false)
                    || (p.QuicInfo?.DestinationConnectionId?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false));
            }

            var matches = q
                .TakeLast(capped)
                .Reverse()
                .Select(p => new
                {
                    id = $"PKT:{p.FrameNumber}",
                    timestampUtc = p.Timestamp.ToUniversalTime().ToString("O"),
                    protocol = p.Protocol.ToString(),
                    src = $"{p.SourceIp}:{p.SourcePort}",
                    dst = $"{p.DestinationIp}:{p.DestinationPort}",
                    bytes = p.TotalLength,
                    process = p.ProcessName,
                    pid = p.ProcessId,
                    sni = p.TlsInfo?.SniHostname,
                    ja4 = p.TlsInfo?.Ja4Hash,
                    quicCid = p.QuicInfo?.DestinationConnectionId,
                    dnsQuery = p.DnsQueryName ?? p.DnsInfo?.Queries.FirstOrDefault()?.Name,
                    dnsRcode = p.DnsInfo?.ResponseCode,
                    summary = Redact(p.Summary, 220)
                })
                .ToArray();

            return ($"{matches.Length} frame(s)", JsonSerializer.Serialize(new { count = matches.Length, frames = matches }, JsonOptions));
        });
    }

    private string LookupStatusCode([Description("Hex Windows status code, e.g. 0xC0000005 or 0x80070005.")] string hexCode)
    {
        var raw = (hexCode ?? string.Empty).Trim();
        return ExecuteAudited("lookup_status_code", $"code={raw}", () =>
        {
            if (!WindowsStatusLookup.TryGetStatus(raw, out var decoded))
                return ("Unknown status code", JsonSerializer.Serialize(new { found = false, code = raw }, JsonOptions));

            return (decoded.SymbolicName, JsonSerializer.Serialize(new
            {
                found = true,
                code = raw,
                name = decoded.SymbolicName,
                category = decoded.Category,
                meaning = decoded.Meaning,
                remediation = decoded.Remediation
            }, JsonOptions));
        });
    }

    private string LookupIp([Description("IPv4 or IPv6 address to classify offline.")] string ipAddress)
    {
        var raw = (ipAddress ?? string.Empty).Trim();
        return ExecuteAudited("lookup_ip", $"ip={raw}", () =>
        {
            var info = GeoIpLookup.Resolve(raw);
            return ($"{info.Category}{(info.Organization is null ? "" : $" · {info.Organization}")}",
                JsonSerializer.Serialize(new
                {
                    ip = info.IpAddress,
                    isPrivateOrLocal = info.IsPrivateOrLocal,
                    category = info.Category,
                    asn = info.Asn,
                    organization = info.Organization,
                    country = info.CountryName
                }, JsonOptions));
        });
    }

    private string ExecuteAudited(string toolName, string argsSummary, Func<(string Summary, string Payload)> action)
    {
        var sw = Stopwatch.StartNew();
        var (summary, payload) = action();
        sw.Stop();

        AiToolInvocationRecord record;
        lock (_gate)
        {
            _sequence++;
            record = new AiToolInvocationRecord(_sequence, toolName, argsSummary, summary, sw.ElapsedMilliseconds);
            _auditTrail.Add(record);
        }

        _onToolInvoked?.Invoke(record);
        return payload;
    }

    private string Redact(string? value, int maxChars)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        var compacted = AiPromptEngine.CompactValue(value, maxChars);
        return AiPayloadRedactor.Redact(compacted, _scope.EffectiveRedaction).Text;
    }

    private static string CitationIdFor(LogRecord log) =>
        string.IsNullOrWhiteSpace(log.SourceFile) ? $"EVT:{log.RecordId}" : $"LOG:{log.EventId}";
}
