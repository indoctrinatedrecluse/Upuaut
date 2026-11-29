using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Upuaut.Core.Models;

namespace Upuaut.Scout.Parsers;

/// <summary>
/// Passive, zero-decryption TLS dissector.
/// Decodes ClientHello (SNI, ALPN, JA3/JA4 fingerprints), ServerHello (Cipher, Version),
/// Certificate chains (X.509 Subject, Issuer, Validity, SANs), and Alerts.
/// </summary>
public static class TlsDissector
{
    private static readonly HashSet<ushort> GreaseValues = new()
    {
        0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
        0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa
    };

    public static TlsMetadata? Dissect(byte[] buffer, int offset, int length)
    {
        if (buffer is null || offset < 0 || length < 5 || offset + length > buffer.Length)
            return null;

        var record = buffer.AsSpan(offset, length);
        byte contentType = record[0];
        if (contentType is < 20 or > 24) return null;

        var recordType = (TlsRecordType)contentType;
        ushort legacyVersion = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(1, 2));
        ushort recordLength = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(3, 2));

        if (recordType == TlsRecordType.Alert && length >= 7)
        {
            byte level = record[5];
            byte desc = record[6];
            return new TlsMetadata
            {
                RecordType = TlsRecordType.Alert,
                TlsVersion = FormatTlsVersion(legacyVersion),
                AlertLevel = level == 1 ? "Warning" : level == 2 ? "Fatal" : $"Level {level}",
                AlertDescription = DecodeAlertDescription(desc)
            };
        }

        if (recordType != TlsRecordType.Handshake || length < 9)
        {
            return new TlsMetadata
            {
                RecordType = recordType,
                TlsVersion = FormatTlsVersion(legacyVersion)
            };
        }

        byte handshakeTypeByte = record[5];
        var handshakeType = (TlsHandshakeType)handshakeTypeByte;

        return handshakeType switch
        {
            TlsHandshakeType.ClientHello => DissectClientHello(record, legacyVersion),
            TlsHandshakeType.ServerHello => DissectServerHello(record, legacyVersion),
            TlsHandshakeType.Certificate => DissectCertificate(record, legacyVersion),
            _ => new TlsMetadata
            {
                RecordType = TlsRecordType.Handshake,
                HandshakeType = handshakeType,
                TlsVersion = FormatTlsVersion(legacyVersion)
            }
        };
    }

    private static TlsMetadata DissectClientHello(ReadOnlySpan<byte> record, ushort legacyRecordVersion)
    {
        // Record Header (5) + Handshake Header (4) = 9
        if (record.Length < 9 + 34)
            return new TlsMetadata { RecordType = TlsRecordType.Handshake, HandshakeType = TlsHandshakeType.ClientHello };

        int cursor = 9;
        ushort clientVersion = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(cursor, 2));
        cursor += 34; // version (2) + random (32)

        if (cursor >= record.Length) return new TlsMetadata { RecordType = TlsRecordType.Handshake, HandshakeType = TlsHandshakeType.ClientHello };
        byte sessionIdLen = record[cursor++];
        cursor += sessionIdLen;

        if (cursor + 2 > record.Length) return new TlsMetadata { RecordType = TlsRecordType.Handshake, HandshakeType = TlsHandshakeType.ClientHello };
        ushort cipherListLen = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(cursor, 2));
        cursor += 2;

        var cipherSuites = new List<ushort>();
        int ciphersEnd = Math.Min(record.Length, cursor + cipherListLen);
        while (cursor + 2 <= ciphersEnd)
        {
            ushort cipher = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(cursor, 2));
            cipherSuites.Add(cipher);
            cursor += 2;
        }
        cursor = ciphersEnd;

        if (cursor >= record.Length) return new TlsMetadata { RecordType = TlsRecordType.Handshake, HandshakeType = TlsHandshakeType.ClientHello };
        byte compressionLen = record[cursor++];
        cursor += compressionLen;

        var extensions = new List<ushort>();
        var supportedGroups = new List<ushort>();
        var ecPointFormats = new List<byte>();
        string? sni = null;
        string? alpn = null;
        string negotiatedOrAdvertisedVersion = FormatTlsVersion(clientVersion);

        if (cursor + 2 <= record.Length)
        {
            ushort extensionsLen = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(cursor, 2));
            cursor += 2;
            int extensionsEnd = Math.Min(record.Length, cursor + extensionsLen);

            while (cursor + 4 <= extensionsEnd)
            {
                ushort extType = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(cursor, 2));
                ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(cursor + 2, 2));
                cursor += 4;

                if (cursor + extLen > extensionsEnd) break;
                var extData = record.Slice(cursor, extLen);
                extensions.Add(extType);

                // Extension 0: Server Name Indication (SNI)
                if (extType == 0 && extLen >= 5)
                {
                    ushort listLen = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(0, 2));
                    int p = 2;
                    int listEnd = Math.Min(extData.Length, 2 + listLen);
                    while (p + 3 <= listEnd)
                    {
                        byte nameType = extData[p++];
                        ushort nameLen = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(p, 2));
                        p += 2;
                        if (p + nameLen > listEnd) break;
                        if (nameType == 0 && nameLen is > 0 and <= 253)
                        {
                            var host = Encoding.ASCII.GetString(extData.Slice(p, nameLen));
                            if (host.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'))
                            {
                                sni = host;
                            }
                            break;
                        }
                        p += nameLen;
                    }
                }
                // Extension 16: ALPN
                else if (extType == 16 && extLen >= 3)
                {
                    ushort alpnListLen = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(0, 2));
                    int p = 2;
                    int alpnEnd = Math.Min(extData.Length, 2 + alpnListLen);
                    var alpnList = new List<string>();
                    while (p + 1 <= alpnEnd)
                    {
                        byte protoLen = extData[p++];
                        if (p + protoLen > alpnEnd) break;
                        alpnList.Add(Encoding.ASCII.GetString(extData.Slice(p, protoLen)));
                        p += protoLen;
                    }
                    if (alpnList.Count > 0) alpn = string.Join(", ", alpnList);
                }
                // Extension 10: Supported Groups (Elliptic Curves)
                else if (extType == 10 && extLen >= 2)
                {
                    ushort groupsLen = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(0, 2));
                    int p = 2;
                    int groupsEnd = Math.Min(extData.Length, 2 + groupsLen);
                    while (p + 2 <= groupsEnd)
                    {
                        ushort group = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(p, 2));
                        supportedGroups.Add(group);
                        p += 2;
                    }
                }
                // Extension 11: EC Point Formats
                else if (extType == 11 && extLen >= 1)
                {
                    byte formatsLen = extData[0];
                    int p = 1;
                    int formatsEnd = Math.Min(extData.Length, 1 + formatsLen);
                    while (p < formatsEnd)
                    {
                        ecPointFormats.Add(extData[p++]);
                    }
                }
                // Extension 43 (0x002b): Supported Versions (identifies TLS 1.3)
                else if (extType == 43 && extLen >= 1)
                {
                    byte versionsLen = extData[0];
                    int p = 1;
                    int versionsEnd = Math.Min(extData.Length, 1 + versionsLen);
                    while (p + 2 <= versionsEnd)
                    {
                        ushort v = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(p, 2));
                        if (v == 0x0304) negotiatedOrAdvertisedVersion = "TLS 1.3 (Advertised)";
                        p += 2;
                    }
                }

                cursor += extLen;
            }
        }

        // Calculate JA3 Fingerprint:
        // MD5(SSLVersion,CipherSuites,Extensions,EllipticCurves,EllipticCurvePointFormats) excluding GREASE
        var ja3Ciphers = cipherSuites.Where(c => !GreaseValues.Contains(c)).Select(c => c.ToString());
        var ja3Extensions = extensions.Where(e => !GreaseValues.Contains(e)).Select(e => e.ToString());
        var ja3Groups = supportedGroups.Where(g => !GreaseValues.Contains(g)).Select(g => g.ToString());
        var ja3Formats = ecPointFormats.Select(f => f.ToString());

        string ja3Raw = $"{clientVersion},{string.Join("-", ja3Ciphers)},{string.Join("-", ja3Extensions)},{string.Join("-", ja3Groups)},{string.Join("-", ja3Formats)}";
        string ja3Hash = ComputeMd5Hex(ja3Raw);

        // JA4 calculation
        string ja4 = ComputeJa4Client(clientVersion, sni is not null, cipherSuites, extensions, alpn);

        ushort? primaryCipher = cipherSuites.Count > 0 ? cipherSuites[0] : null;

        return new TlsMetadata
        {
            RecordType = TlsRecordType.Handshake,
            HandshakeType = TlsHandshakeType.ClientHello,
            TlsVersion = negotiatedOrAdvertisedVersion,
            SniHostname = sni,
            Alpn = alpn,
            CipherSuiteCode = primaryCipher,
            CipherSuiteName = primaryCipher.HasValue ? GetCipherSuiteName(primaryCipher.Value) : null,
            Ja3RawString = ja3Raw,
            Ja3Hash = ja3Hash,
            Ja4Hash = ja4
        };
    }

    private static TlsMetadata DissectServerHello(ReadOnlySpan<byte> record, ushort legacyRecordVersion)
    {
        if (record.Length < 9 + 34)
            return new TlsMetadata { RecordType = TlsRecordType.Handshake, HandshakeType = TlsHandshakeType.ServerHello };

        int cursor = 9;
        ushort serverVersion = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(cursor, 2));
        cursor += 34; // version (2) + random (32)

        if (cursor >= record.Length) return new TlsMetadata { RecordType = TlsRecordType.Handshake, HandshakeType = TlsHandshakeType.ServerHello };
        byte sessionIdLen = record[cursor++];
        cursor += sessionIdLen;

        if (cursor + 2 > record.Length) return new TlsMetadata { RecordType = TlsRecordType.Handshake, HandshakeType = TlsHandshakeType.ServerHello };
        ushort selectedCipher = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(cursor, 2));
        cursor += 2;

        if (cursor < record.Length) cursor++; // compression method

        string? alpn = null;
        string resolvedVersion = FormatTlsVersion(serverVersion);

        if (cursor + 2 <= record.Length)
        {
            ushort extensionsLen = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(cursor, 2));
            cursor += 2;
            int extensionsEnd = Math.Min(record.Length, cursor + extensionsLen);

            while (cursor + 4 <= extensionsEnd)
            {
                ushort extType = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(cursor, 2));
                ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(cursor + 2, 2));
                cursor += 4;
                if (cursor + extLen > extensionsEnd) break;
                var extData = record.Slice(cursor, extLen);

                // Extension 16: ALPN
                if (extType == 16 && extLen >= 3)
                {
                    ushort alpnListLen = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(0, 2));
                    if (extData.Length >= 3 + extData[2])
                    {
                        alpn = Encoding.ASCII.GetString(extData.Slice(3, extData[2]));
                    }
                }
                // Extension 43: Supported Versions (indicates TLS 1.3 negotiated)
                else if (extType == 43 && extLen == 2)
                {
                    ushort v = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(0, 2));
                    resolvedVersion = FormatTlsVersion(v);
                }

                cursor += extLen;
            }
        }

        return new TlsMetadata
        {
            RecordType = TlsRecordType.Handshake,
            HandshakeType = TlsHandshakeType.ServerHello,
            TlsVersion = resolvedVersion,
            CipherSuiteCode = selectedCipher,
            CipherSuiteName = GetCipherSuiteName(selectedCipher),
            Alpn = alpn
        };
    }

    private static TlsMetadata DissectCertificate(ReadOnlySpan<byte> record, ushort legacyRecordVersion)
    {
        // Record Header (5) + Handshake Header (4) = 9
        if (record.Length < 9 + 3)
            return new TlsMetadata { RecordType = TlsRecordType.Handshake, HandshakeType = TlsHandshakeType.Certificate };

        int cursor = 9;
        int certificatesTotalLen = (record[cursor] << 16) | (record[cursor + 1] << 8) | record[cursor + 2];
        cursor += 3;

        if (cursor + 3 > record.Length)
            return new TlsMetadata { RecordType = TlsRecordType.Handshake, HandshakeType = TlsHandshakeType.Certificate };

        int certLen = (record[cursor] << 16) | (record[cursor + 1] << 8) | record[cursor + 2];
        cursor += 3;

        if (cursor + certLen > record.Length || certLen <= 0)
            return new TlsMetadata { RecordType = TlsRecordType.Handshake, HandshakeType = TlsHandshakeType.Certificate };

        try
        {
            var certBytes = record.Slice(cursor, certLen).ToArray();
            using var cert = X509CertificateLoader.LoadCertificate(certBytes);

            var sans = new List<string>();
            foreach (var ext in cert.Extensions)
            {
                if (ext is X509SubjectAlternativeNameExtension sanExt)
                {
                    foreach (var dnsName in sanExt.EnumerateDnsNames())
                    {
                        sans.Add(dnsName);
                    }
                }
            }

            return new TlsMetadata
            {
                RecordType = TlsRecordType.Handshake,
                HandshakeType = TlsHandshakeType.Certificate,
                TlsVersion = FormatTlsVersion(legacyRecordVersion),
                CertificateSubject = cert.Subject,
                CertificateIssuer = cert.Issuer,
                CertificateNotBefore = cert.NotBefore,
                CertificateNotAfter = cert.NotAfter,
                CertificateThumbprint = cert.Thumbprint,
                CertificateSans = sans
            };
        }
        catch
        {
            return new TlsMetadata
            {
                RecordType = TlsRecordType.Handshake,
                HandshakeType = TlsHandshakeType.Certificate,
                TlsVersion = FormatTlsVersion(legacyRecordVersion)
            };
        }
    }

    public static string FormatTlsVersion(ushort version) => version switch
    {
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => $"0x{version:X4}"
    };

    public static string GetCipherSuiteName(ushort code) => code switch
    {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0x1304 => "TLS_AES_128_CCM_SHA256",
        0x1305 => "TLS_AES_128_CCM_8_SHA256",
        0xC02B => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xC02C => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xC02F => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xC030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0x009C => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009D => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0x002F => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0xC013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xC014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        _ => $"0x{code:X4}"
    };

    private static string DecodeAlertDescription(byte desc) => desc switch
    {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        21 => "decryption_failed_RESERVED",
        22 => "record_overflow",
        30 => "decompression_failure",
        40 => "handshake_failure",
        41 => "no_certificate_RESERVED",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        90 => "user_canceled",
        100 => "no_renegotiation",
        110 => "unsupported_extension",
        _ => $"Alert code {desc}"
    };

    private static string ComputeMd5Hex(string input)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(input);
        byte[] hash = MD5.HashData(bytes);
        return Convert.ToHexStringLower(hash);
    }

    private static string ComputeJa4Client(ushort version, bool hasSni, List<ushort> ciphers, List<ushort> extensions, string? alpn)
    {
        char proto = 't'; // TCP
        string ver = version switch
        {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            0x0300 => "s3",
            _ => "00"
        };
        char sniChar = hasSni ? 'd' : 'i';

        var cleanCiphers = ciphers.Where(c => !GreaseValues.Contains(c)).OrderBy(c => c).ToList();
        var cleanExts = extensions.Where(e => !GreaseValues.Contains(e)).OrderBy(e => e).ToList();

        string cipherCount = Math.Min(99, cleanCiphers.Count).ToString("D2");
        string extCount = Math.Min(99, cleanExts.Count).ToString("D2");

        string alpnCode = "00";
        if (!string.IsNullOrEmpty(alpn))
        {
            var first = alpn.Split(',')[0].Trim();
            if (first.Length >= 2) alpnCode = first[..2];
            else if (first.Length == 1) alpnCode = $"{first}_";
        }

        string partA = $"{proto}{ver}{sniChar}{cipherCount}{extCount}{alpnCode}";

        string cipherStr = string.Join(",", cleanCiphers.Select(c => c.ToString("X4")));
        string partB = Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(cipherStr)))[..12];

        string extStr = string.Join(",", cleanExts.Select(e => e.ToString("X4")));
        string partC = Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(extStr)))[..12];

        return $"{partA}_{partB}_{partC}";
    }
}
