using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Upuaut.Core.Models;
using Upuaut.Scout.Parsers;
using Xunit;

namespace Upuaut.Tests;

public class DeepProtocolDissectionTests
{
    [Fact]
    public void DissectsTlsClientHello_WithSni_AndComputesJa3AndJa4()
    {
        // Build a synthetic TLS 1.2 ClientHello with SNI extension (0x0000) and ALPN extension (0x0010)
        var packet = new List<byte>
        {
            // TLS Record Header: ContentType=Handshake (22), Version=0x0301 (TLS 1.0 legacy), Length=TBD (filled later)
            0x16, 0x03, 0x01, 0x00, 0x00
        };

        int handshakeStart = packet.Count;
        // Handshake Header: Type=ClientHello (1), Length=TBD (3 bytes)
        packet.AddRange(new byte[] { 0x01, 0x00, 0x00, 0x00 });

        // Client Version (TLS 1.2 = 0x0303)
        packet.AddRange(new byte[] { 0x03, 0x03 });
        // Random (32 bytes)
        packet.AddRange(new byte[32]);
        // Session ID (0 length)
        packet.Add(0x00);

        // Cipher Suites (Length = 4 bytes: 0xC02F, 0xC030)
        packet.AddRange(new byte[] { 0x00, 0x04, 0xC0, 0x2F, 0xC0, 0x30 });
        // Compression Methods (1 byte: null compression)
        packet.AddRange(new byte[] { 0x01, 0x00 });

        // Extensions
        var extensions = new List<byte>();

        // Ext 0: SNI (server_name) for "api.upuaut.net"
        byte[] hostBytes = Encoding.ASCII.GetBytes("api.upuaut.net");
        extensions.AddRange(new byte[] { 0x00, 0x00 }); // Ext type 0
        ushort sniDataLen = (ushort)(hostBytes.Length + 5);
        extensions.Add((byte)(sniDataLen >> 8)); extensions.Add((byte)(sniDataLen & 0xFF));
        ushort listLen = (ushort)(hostBytes.Length + 3);
        extensions.Add((byte)(listLen >> 8)); extensions.Add((byte)(listLen & 0xFF));
        extensions.Add(0x00); // HostName type 0
        extensions.Add((byte)(hostBytes.Length >> 8)); extensions.Add((byte)(hostBytes.Length & 0xFF));
        extensions.AddRange(hostBytes);

        // Ext 16: ALPN ("h2", "http/1.1")
        extensions.AddRange(new byte[] { 0x00, 0x10 }); // Ext type 16
        extensions.AddRange(new byte[] { 0x00, 0x0E }); // Ext length 14
        extensions.AddRange(new byte[] { 0x00, 0x0C }); // ALPN list length 12
        extensions.Add(0x02); extensions.AddRange(Encoding.ASCII.GetBytes("h2"));
        extensions.Add(0x08); extensions.AddRange(Encoding.ASCII.GetBytes("http/1.1"));

        // Ext 10: Supported Groups (x25519 = 0x001d, secp256r1 = 0x0017)
        extensions.AddRange(new byte[] { 0x00, 0x0A, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1D, 0x00, 0x17 });

        // Ext 11: EC Point Formats (uncompressed = 0)
        extensions.AddRange(new byte[] { 0x00, 0x0B, 0x00, 0x02, 0x01, 0x00 });

        // Ext 43: Supported Versions (indicates TLS 1.3 support)
        extensions.AddRange(new byte[] { 0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04 });

        // Add extensions to packet
        packet.Add((byte)(extensions.Count >> 8));
        packet.Add((byte)(extensions.Count & 0xFF));
        packet.AddRange(extensions);

        // Fill Handshake length (3 bytes)
        int handshakeBodyLen = packet.Count - (handshakeStart + 4);
        packet[handshakeStart + 1] = (byte)((handshakeBodyLen >> 16) & 0xFF);
        packet[handshakeStart + 2] = (byte)((handshakeBodyLen >> 8) & 0xFF);
        packet[handshakeStart + 3] = (byte)(handshakeBodyLen & 0xFF);

        // Fill Record length (2 bytes)
        int recordBodyLen = packet.Count - 5;
        packet[3] = (byte)((recordBodyLen >> 8) & 0xFF);
        packet[4] = (byte)(recordBodyLen & 0xFF);

        byte[] rawBytes = packet.ToArray();
        var tls = TlsDissector.Dissect(rawBytes, 0, rawBytes.Length);

        Assert.NotNull(tls);
        Assert.Equal(TlsRecordType.Handshake, tls.RecordType);
        Assert.Equal(TlsHandshakeType.ClientHello, tls.HandshakeType);
        Assert.Equal("api.upuaut.net", tls.SniHostname);
        Assert.Contains("h2", tls.Alpn ?? string.Empty);
        Assert.Contains("http/1.1", tls.Alpn ?? string.Empty);
        Assert.NotNull(tls.Ja3Hash);
        Assert.Equal(32, tls.Ja3Hash.Length);
        Assert.NotNull(tls.Ja4Hash);
        Assert.StartsWith("t", tls.Ja4Hash); // TCP
    }

    [Fact]
    public void DissectsTlsServerHello_WithNegotiatedCipherAndVersion()
    {
        var packet = new List<byte>
        {
            // TLS Record Header: Handshake, TLS 1.2
            0x16, 0x03, 0x03, 0x00, 0x30,
            // Handshake Header: ServerHello (2), len 0x00002C
            0x02, 0x00, 0x00, 0x2C,
            // Server Version: TLS 1.2
            0x03, 0x03
        };
        // Random (32 bytes)
        packet.AddRange(new byte[32]);
        // Session ID (0 length)
        packet.Add(0x00);
        // Selected Cipher: TLS_AES_256_GCM_SHA384 (0x1302)
        packet.AddRange(new byte[] { 0x13, 0x02 });
        // Compression: 0
        packet.Add(0x00);
        // Extensions length (0)
        packet.AddRange(new byte[] { 0x00, 0x00 });

        byte[] rawBytes = packet.ToArray();
        var tls = TlsDissector.Dissect(rawBytes, 0, rawBytes.Length);

        Assert.NotNull(tls);
        Assert.Equal(TlsRecordType.Handshake, tls.RecordType);
        Assert.Equal(TlsHandshakeType.ServerHello, tls.HandshakeType);
        Assert.Equal((ushort)0x1302, tls.CipherSuiteCode);
        Assert.Equal("TLS_AES_256_GCM_SHA384", tls.CipherSuiteName);
    }

    [Fact]
    public void DissectsTlsCertificate_ExtractsSubjectIssuerAndSans()
    {
        // Generate a valid self-signed X.509 certificate in-memory
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=vault.upuaut.io, O=Upuaut Duat Systems", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName("vault.upuaut.io");
        sanBuilder.AddDnsName("duat.internal");
        req.CertificateExtensions.Add(sanBuilder.Build());

        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        byte[] certDer = cert.RawData;

        var packet = new List<byte>
        {
            // Record header
            0x16, 0x03, 0x03, 0x00, 0x00,
            // Certificate Handshake (11), len 3 bytes
            0x0B, 0x00, 0x00, 0x00
        };

        // Certificates total length (3 bytes)
        int certsTotalLen = certDer.Length + 3;
        packet.Add((byte)((certsTotalLen >> 16) & 0xFF));
        packet.Add((byte)((certsTotalLen >> 8) & 0xFF));
        packet.Add((byte)(certsTotalLen & 0xFF));

        // First certificate length (3 bytes)
        packet.Add((byte)((certDer.Length >> 16) & 0xFF));
        packet.Add((byte)((certDer.Length >> 8) & 0xFF));
        packet.Add((byte)(certDer.Length & 0xFF));
        packet.AddRange(certDer);

        // Fix handshake len
        int hsLen = packet.Count - 9;
        packet[6] = (byte)((hsLen >> 16) & 0xFF);
        packet[7] = (byte)((hsLen >> 8) & 0xFF);
        packet[8] = (byte)(hsLen & 0xFF);

        // Fix record len
        int recLen = packet.Count - 5;
        packet[3] = (byte)((recLen >> 8) & 0xFF);
        packet[4] = (byte)(recLen & 0xFF);

        byte[] rawBytes = packet.ToArray();
        var tls = TlsDissector.Dissect(rawBytes, 0, rawBytes.Length);

        Assert.NotNull(tls);
        Assert.Equal(TlsHandshakeType.Certificate, tls.HandshakeType);
        Assert.Contains("vault.upuaut.io", tls.CertificateSubject ?? string.Empty);
        Assert.Contains("vault.upuaut.io", tls.CertificateSans);
        Assert.Contains("duat.internal", tls.CertificateSans);
        Assert.NotNull(tls.CertificateThumbprint);
    }

    [Fact]
    public void DissectsTlsAlert_ExtractsFatalDescription()
    {
        // TLS Alert: Record 21, Version 0x0303, Length 2. Level 2 (Fatal), Desc 40 (handshake_failure)
        byte[] alertPacket = new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 };
        var tls = TlsDissector.Dissect(alertPacket, 0, alertPacket.Length);

        Assert.NotNull(tls);
        Assert.Equal(TlsRecordType.Alert, tls.RecordType);
        Assert.Equal("Fatal", tls.AlertLevel);
        Assert.Equal("handshake_failure", tls.AlertDescription);
    }

    [Fact]
    public void DissectsDnsQuestionAndAnswerRecords_WithResolvedIpAndTtl()
    {
        // Build DNS response for "upuaut.net" -> 142.250.190.46
        var packet = new List<byte>
        {
            0x12, 0x34, // ID
            0x81, 0x80, // Response, Recursion Desired, Recursion Available, NoError
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, // NSCOUNT = 0
            0x00, 0x00  // ARCOUNT = 0
        };

        // Question: 6 'u' 'p' 'u' 'a' 'u' 't' 3 'n' 'e' 't' 0
        packet.AddRange(new byte[] { 6, (byte)'u', (byte)'p', (byte)'u', (byte)'a', (byte)'u', (byte)'t', 3, (byte)'n', (byte)'e', (byte)'t', 0 });
        // QTYPE = A (1), QCLASS = IN (1)
        packet.AddRange(new byte[] { 0x00, 0x01, 0x00, 0x01 });

        // Answer: Compression pointer to byte 12 (0xC00C)
        packet.AddRange(new byte[] { 0xC0, 0x0C });
        // TYPE = A (1), CLASS = IN (1), TTL = 300 (0x0000012C), RDLENGTH = 4
        packet.AddRange(new byte[] { 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04 });
        // RDATA: 142.250.190.46
        packet.AddRange(new byte[] { 142, 250, 190, 46 });

        byte[] rawBytes = packet.ToArray();
        var dns = DnsDissector.Dissect(rawBytes, 0, rawBytes.Length);

        Assert.NotNull(dns);
        Assert.True(dns.IsResponse);
        Assert.Equal("NOERROR", dns.ResponseCode);
        Assert.Single(dns.Queries);
        Assert.Equal("upuaut.net", dns.Queries[0].Name);
        Assert.Equal(DnsQueryType.A, dns.Queries[0].Type);

        Assert.Single(dns.Answers);
        Assert.Equal("upuaut.net", dns.Answers[0].Name);
        Assert.Equal(300u, dns.Answers[0].Ttl);
        Assert.Equal("142.250.190.46", dns.Answers[0].Data);
    }

    [Fact]
    public void DissectsQuicInitialPacket_ExtractsVersionAndConnectionIds()
    {
        // QUIC Long Header Initial packet (RFC 9000)
        // First byte: Header Form (1), Fixed Bit (1), Type Initial (00) -> 0xC0
        var packet = new List<byte>
        {
            0xC0,
            0x00, 0x00, 0x00, 0x01 // Version 1 (RFC 9000)
        };

        // DCID Length: 8 bytes
        packet.Add(0x08);
        byte[] dcid = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
        packet.AddRange(dcid);

        // SCID Length: 4 bytes
        packet.Add(0x04);
        byte[] scid = new byte[] { 0xAA, 0xBB, 0xCC, 0xDD };
        packet.AddRange(scid);

        // Token Length: 0 (varint 0x00)
        packet.Add(0x00);

        byte[] rawBytes = packet.ToArray();
        var quic = QuicDissector.Dissect(rawBytes, 0, rawBytes.Length);

        Assert.NotNull(quic);
        Assert.True(quic.LongHeader);
        Assert.Equal(QuicPacketType.Initial, quic.PacketType);
        Assert.Equal("QUIC v1 (RFC 9000)", quic.VersionName);
        Assert.Equal("0102030405060708", quic.DestinationConnectionId);
        Assert.Equal("aabbccdd", quic.SourceConnectionId);
    }

    [Fact]
    public void DissectsQuicShortHeader_1RttPacket()
    {
        // QUIC Short Header: Header Form (0), Fixed Bit (1), Spin Bit (0) -> 0x40
        byte[] packet = new byte[] { 0x40, 0x11, 0x22, 0x33, 0x44, 0x55 };
        var quic = QuicDissector.Dissect(packet, 0, packet.Length);

        Assert.NotNull(quic);
        Assert.False(quic.LongHeader);
        Assert.Equal(QuicPacketType.OneRttShortHeader, quic.PacketType);
        Assert.Equal("1-RTT Application Data", quic.VersionName);
    }
}
