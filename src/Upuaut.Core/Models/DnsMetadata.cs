namespace Upuaut.Core.Models;

public enum DnsQueryType : ushort
{
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    MX = 15,
    TXT = 16,
    AAAA = 28,
    SRV = 33,
    OPT = 41,
    HTTPS = 65,
    ANY = 255,
    Unknown = 0
}

public sealed record DnsAnswer
{
    public string Name { get; init; } = string.Empty;
    public DnsQueryType Type { get; init; }
    public uint Ttl { get; init; }
    public string Data { get; init; } = string.Empty;
}

public sealed record DnsQueryRecord
{
    public string Name { get; init; } = string.Empty;
    public DnsQueryType Type { get; init; }
    public ushort Class { get; init; } = 1;
}

public sealed record DnsMetadata
{
    public ushort TransactionId { get; init; }
    public bool IsResponse { get; init; }
    public string Opcode { get; init; } = "QUERY";
    public bool Authoritative { get; init; }
    public bool Truncated { get; init; }
    public bool RecursionDesired { get; init; }
    public bool RecursionAvailable { get; init; }
    public string ResponseCode { get; init; } = "NOERROR";
    public IReadOnlyList<DnsQueryRecord> Queries { get; init; } = Array.Empty<DnsQueryRecord>();
    public IReadOnlyList<DnsAnswer> Answers { get; init; } = Array.Empty<DnsAnswer>();
}
