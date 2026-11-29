namespace Upuaut.Core.Models;

public enum QuicPacketType
{
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
    OneRttShortHeader,
    VersionNegotiation,
    Unknown
}

public sealed record QuicMetadata
{
    public QuicPacketType PacketType { get; init; } = QuicPacketType.Unknown;
    public uint? Version { get; init; }
    public string? VersionName { get; init; }
    public string? DestinationConnectionId { get; init; }
    public string? SourceConnectionId { get; init; }
    public int? TokenLength { get; init; }
    public bool LongHeader { get; init; }
}
