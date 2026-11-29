namespace Upuaut.Core.Models;

public enum TlsRecordType : byte
{
    ChangeCipherSpec = 20,
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,
    Heartbeat = 24
}

public enum TlsHandshakeType : byte
{
    HelloRequest = 0,
    ClientHello = 1,
    ServerHello = 2,
    NewSessionTicket = 4,
    EndOfEarlyData = 5,
    EncryptedExtensions = 8,
    Certificate = 11,
    ServerKeyExchange = 12,
    CertificateRequest = 13,
    ServerHelloDone = 14,
    CertificateVerify = 15,
    ClientKeyExchange = 16,
    Finished = 20,
    KeyUpdate = 24,
    Unknown = 255
}

public sealed record TlsMetadata
{
    public TlsRecordType RecordType { get; init; } = TlsRecordType.Handshake;
    public TlsHandshakeType? HandshakeType { get; init; }
    public string? TlsVersion { get; init; }
    public string? SniHostname { get; init; }
    public string? Alpn { get; init; }
    public ushort? CipherSuiteCode { get; init; }
    public string? CipherSuiteName { get; init; }
    public string? Ja3RawString { get; init; }
    public string? Ja3Hash { get; init; }
    public string? Ja4Hash { get; init; }
    public string? CertificateSubject { get; init; }
    public string? CertificateIssuer { get; init; }
    public DateTime? CertificateNotBefore { get; init; }
    public DateTime? CertificateNotAfter { get; init; }
    public IReadOnlyList<string> CertificateSans { get; init; } = Array.Empty<string>();
    public string? CertificateThumbprint { get; init; }
    public string? AlertLevel { get; init; }
    public string? AlertDescription { get; init; }
}
