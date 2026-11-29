using System.Buffers.Binary;
using Upuaut.Core.Models;

namespace Upuaut.Scout.Parsers;

/// <summary>
/// Passive QUIC and HTTP/3 header dissector.
/// Decodes Initial, Handshake, 0-RTT, Retry, and 1-RTT short header datagrams.
/// </summary>
public static class QuicDissector
{
    public static QuicMetadata? Dissect(byte[] buffer, int offset, int length)
    {
        if (buffer is null || offset < 0 || length < 5 || offset + length > buffer.Length)
            return null;

        var span = buffer.AsSpan(offset, length);
        byte first = span[0];

        bool isLongHeader = (first & 0x80) != 0;
        bool fixedBit = (first & 0x40) != 0;

        // RFC 9000 requires fixed bit to be 1 for valid QUIC packets (except version negotiation)
        if (isLongHeader)
        {
            if (length < 6) return null;
            uint version = BinaryPrimitives.ReadUInt32BigEndian(span.Slice(1, 4));

            if (version == 0)
            {
                return new QuicMetadata
                {
                    PacketType = QuicPacketType.VersionNegotiation,
                    Version = 0,
                    VersionName = "Version Negotiation",
                    LongHeader = true
                };
            }

            int packetTypeBits = (first >> 4) & 0x03;
            var packetType = packetTypeBits switch
            {
                0 => QuicPacketType.Initial,
                1 => QuicPacketType.ZeroRtt,
                2 => QuicPacketType.Handshake,
                3 => QuicPacketType.Retry,
                _ => QuicPacketType.Unknown
            };

            string versionName = version switch
            {
                0x00000001 => "QUIC v1 (RFC 9000)",
                0x00000002 => "QUIC v2 (RFC 9369)",
                0x51303434 => "Google QUIC Q044",
                0x51303433 => "Google QUIC Q043",
                _ => $"0x{version:X8}"
            };

            int cursor = 5;
            if (cursor >= span.Length) return null;
            byte dcidLen = span[cursor++];
            string? dcid = null;
            if (dcidLen > 0 && cursor + dcidLen <= span.Length)
            {
                dcid = Convert.ToHexStringLower(span.Slice(cursor, dcidLen));
                cursor += dcidLen;
            }

            string? scid = null;
            if (cursor < span.Length)
            {
                byte scidLen = span[cursor++];
                if (scidLen > 0 && cursor + scidLen <= span.Length)
                {
                    scid = Convert.ToHexStringLower(span.Slice(cursor, scidLen));
                    cursor += scidLen;
                }
            }

            int? tokenLen = null;
            if (packetType == QuicPacketType.Initial && cursor < span.Length)
            {
                // Varint decoding for token length
                if (TryReadVarInt(span, ref cursor, out long tLen))
                {
                    tokenLen = (int)tLen;
                }
            }

            return new QuicMetadata
            {
                PacketType = packetType,
                Version = version,
                VersionName = versionName,
                DestinationConnectionId = dcid,
                SourceConnectionId = scid,
                TokenLength = tokenLen,
                LongHeader = true
            };
        }
        else
        {
            // Short Header (1-RTT)
            if (!fixedBit) return null; // In RFC 9000 short header, fixed bit must be 1

            return new QuicMetadata
            {
                PacketType = QuicPacketType.OneRttShortHeader,
                VersionName = "1-RTT Application Data",
                LongHeader = false
            };
        }
    }

    private static bool TryReadVarInt(ReadOnlySpan<byte> span, ref int cursor, out long value)
    {
        value = 0;
        if (cursor >= span.Length) return false;
        byte prefix = span[cursor];
        int length = 1 << ((prefix >> 6) & 0x03);

        if (cursor + length > span.Length) return false;

        long res = prefix & 0x3F;
        for (int i = 1; i < length; i++)
        {
            res = (res << 8) | span[cursor + i];
        }

        cursor += length;
        value = res;
        return true;
    }
}
