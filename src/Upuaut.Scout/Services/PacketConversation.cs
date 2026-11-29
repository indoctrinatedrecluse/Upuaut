using Upuaut.Core.Models;

namespace Upuaut.Scout.Services;

public sealed record DnsTransaction(
    ushort TransactionId,
    string QueryName,
    DateTime QueryTime,
    DateTime? ResponseTime,
    TimeSpan? Rtt,
    IReadOnlyList<string> Answers,
    string? ResponseCode
);

public sealed record PacketConversation(
    string Key,
    string EndpointA,
    string EndpointB,
    NetworkProtocol Protocol,
    int PacketCount,
    long Bytes,
    DateTime FirstSeen,
    DateTime LastSeen,
    IReadOnlyList<PacketFrame> Frames,
    IReadOnlyList<DnsTransaction>? DnsTransactions = null
);

public static class PacketConversations
{
    public static IReadOnlyList<PacketConversation> Group(IEnumerable<PacketFrame> frames)
    {
        return frames
            .Where(f => f.SourcePort.HasValue && f.DestinationPort.HasValue)
            .GroupBy(f =>
            {
                var a = $"{f.SourceIp}:{f.SourcePort}";
                var b = $"{f.DestinationIp}:{f.DestinationPort}";
                var ordered = string.CompareOrdinal(a, b) <= 0 ? (a, b) : (b, a);
                var proto = f.TransportProtocol == NetworkProtocol.Unknown ? f.Protocol : f.TransportProtocol;
                return (ordered.Item1, ordered.Item2, proto);
            })
            .Select(g =>
            {
                var orderedFrames = g.OrderBy(f => f.Timestamp).ToList();
                List<DnsTransaction>? dnsPairs = null;

                if (g.Any(f => f.DnsInfo is not null || f.SourcePort == 53 || f.DestinationPort == 53))
                {
                    dnsPairs = PairDnsTransactions(orderedFrames);
                }

                return new PacketConversation(
                    $"{g.Key.Item1}|{g.Key.Item2}|{g.Key.proto}",
                    g.Key.Item1,
                    g.Key.Item2,
                    g.Key.proto,
                    g.Count(),
                    g.Sum(f => (long)f.TotalLength),
                    g.Min(f => f.Timestamp),
                    g.Max(f => f.Timestamp),
                    orderedFrames,
                    dnsPairs);
            })
            .OrderByDescending(g => g.LastSeen)
            .ToList();
    }

    private static List<DnsTransaction> PairDnsTransactions(IReadOnlyList<PacketFrame> frames)
    {
        var queries = new Dictionary<ushort, (string QueryName, DateTime Time)>();
        var transactions = new List<DnsTransaction>();

        foreach (var frame in frames)
        {
            if (frame.DnsInfo is not { } dns) continue;

            if (!dns.IsResponse)
            {
                var queryName = dns.Queries.FirstOrDefault()?.Name ?? frame.DnsQueryName ?? "unknown";
                queries[dns.TransactionId] = (queryName, frame.Timestamp);
            }
            else
            {
                if (queries.TryGetValue(dns.TransactionId, out var query))
                {
                    var rtt = frame.Timestamp - query.Time;
                    var answers = dns.Answers.Select(a => $"{a.Type}: {a.Data}").ToList();
                    transactions.Add(new DnsTransaction(
                        dns.TransactionId,
                        query.QueryName,
                        query.Time,
                        frame.Timestamp,
                        rtt,
                        answers,
                        dns.ResponseCode
                    ));
                    queries.Remove(dns.TransactionId);
                }
                else
                {
                    var queryName = dns.Queries.FirstOrDefault()?.Name ?? frame.DnsQueryName ?? "unknown";
                    var answers = dns.Answers.Select(a => $"{a.Type}: {a.Data}").ToList();
                    transactions.Add(new DnsTransaction(
                        dns.TransactionId,
                        queryName,
                        frame.Timestamp,
                        frame.Timestamp,
                        TimeSpan.Zero,
                        answers,
                        dns.ResponseCode
                    ));
                }
            }
        }

        foreach (var (txId, (qName, qTime)) in queries)
        {
            transactions.Add(new DnsTransaction(
                txId,
                qName,
                qTime,
                null,
                null,
                Array.Empty<string>(),
                "NO_RESPONSE"
            ));
        }

        return transactions.OrderBy(t => t.QueryTime).ToList();
    }
}
