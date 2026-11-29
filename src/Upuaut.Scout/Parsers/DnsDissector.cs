using System.Buffers.Binary;
using System.Net;
using System.Text;
using Upuaut.Core.Models;

namespace Upuaut.Scout.Parsers;

/// <summary>
/// High-speed DNS dissector for queries and responses over UDP or TCP.
/// Extracts question records, answer records, response codes, and resolved IPs/CNAMEs.
/// </summary>
public static class DnsDissector
{
    public static DnsMetadata? Dissect(byte[] buffer, int offset, int length)
    {
        if (buffer is null || offset < 0 || length < 12 || offset + length > buffer.Length)
            return null;

        var span = buffer.AsSpan(offset, length);
        ushort id = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(0, 2));
        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(2, 2));
        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(4, 2));
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(6, 2));
        ushort nsCount = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(8, 2));
        ushort arCount = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(10, 2));

        bool isResponse = (flags & 0x8000) != 0;
        int opcodeVal = (flags >> 11) & 0x0F;
        string opcode = opcodeVal switch
        {
            0 => "QUERY",
            1 => "IQUERY",
            2 => "STATUS",
            4 => "NOTIFY",
            5 => "UPDATE",
            _ => $"OPCODE_{opcodeVal}"
        };

        bool authoritative = (flags & 0x0400) != 0;
        bool truncated = (flags & 0x0200) != 0;
        bool recursionDesired = (flags & 0x0100) != 0;
        bool recursionAvailable = (flags & 0x0080) != 0;
        int rcode = flags & 0x000F;
        string rcodeName = rcode switch
        {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            6 => "YXDOMAIN",
            7 => "YXRRSET",
            8 => "NXRRSET",
            9 => "NOTAUTH",
            10 => "NOTZONE",
            _ => $"RCODE_{rcode}"
        };

        int cursor = 12;
        var queries = new List<DnsQueryRecord>(qdCount);

        // Parse Question section
        for (int i = 0; i < qdCount && cursor < span.Length; i++)
        {
            if (!TryReadName(span, ref cursor, out string qname)) break;

            ushort qtype = 0;
            ushort qclass = 1;
            if (cursor + 4 <= span.Length)
            {
                qtype = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(cursor, 2));
                qclass = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(cursor + 2, 2));
                cursor += 4;
            }
            else if (cursor + 2 <= span.Length)
            {
                qtype = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(cursor, 2));
                cursor += 2;
            }

            queries.Add(new DnsQueryRecord
            {
                Name = qname,
                Type = (DnsQueryType)qtype,
                Class = qclass
            });
        }

        var answers = new List<DnsAnswer>(anCount);

        // Parse Answer section
        for (int i = 0; i < anCount && cursor < span.Length; i++)
        {
            if (!TryReadName(span, ref cursor, out string aname)) break;
            if (cursor + 10 > span.Length) break;

            ushort atype = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(cursor, 2));
            ushort aclass = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(cursor + 2, 2));
            uint attl = BinaryPrimitives.ReadUInt32BigEndian(span.Slice(cursor + 4, 4));
            ushort rdLength = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(cursor + 8, 2));
            cursor += 10;

            if (cursor + rdLength > span.Length) break;

            string data = DecodeRdata(span, cursor, atype, rdLength);
            cursor += rdLength;

            answers.Add(new DnsAnswer
            {
                Name = aname,
                Type = (DnsQueryType)atype,
                Ttl = attl,
                Data = data
            });
        }

        // If no questions or answers could be decoded, return null so caller falls back to generic summary
        if (queries.Count == 0 && answers.Count == 0)
        {
            return null;
        }

        return new DnsMetadata
        {
            TransactionId = id,
            IsResponse = isResponse,
            Opcode = opcode,
            Authoritative = authoritative,
            Truncated = truncated,
            RecursionDesired = recursionDesired,
            RecursionAvailable = recursionAvailable,
            ResponseCode = rcodeName,
            Queries = queries,
            Answers = answers
        };
    }

    private static string DecodeRdata(ReadOnlySpan<byte> packet, int offset, ushort type, int rdLength)
    {
        try
        {
            switch (type)
            {
                case 1 when rdLength == 4: // A
                    return new IPAddress(packet.Slice(offset, 4)).ToString();

                case 28 when rdLength == 16: // AAAA
                    return new IPAddress(packet.Slice(offset, 16)).ToString();

                case 5: // CNAME
                case 12: // PTR
                case 2: // NS
                    int cur = offset;
                    if (TryReadName(packet, ref cur, out string target)) return target;
                    return $"[Name {rdLength} bytes]";

                case 15 when rdLength >= 3: // MX
                    ushort pref = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
                    int mxCur = offset + 2;
                    if (TryReadName(packet, ref mxCur, out string mxHost)) return $"{pref} {mxHost}";
                    return $"{pref} [Host]";

                case 16 when rdLength > 0: // TXT
                    var txtBuilder = new StringBuilder();
                    int tCursor = offset;
                    int tEnd = offset + rdLength;
                    while (tCursor < tEnd)
                    {
                        byte strLen = packet[tCursor++];
                        if (tCursor + strLen > tEnd) break;
                        if (txtBuilder.Length > 0) txtBuilder.Append(' ');
                        txtBuilder.Append(Encoding.UTF8.GetString(packet.Slice(tCursor, strLen)));
                        tCursor += strLen;
                    }
                    return txtBuilder.ToString();

                default:
                    return $"[{rdLength} bytes]";
            }
        }
        catch
        {
            return $"[{rdLength} bytes]";
        }
    }

    private static bool TryReadName(ReadOnlySpan<byte> packet, ref int cursor, out string name)
    {
        name = string.Empty;
        var labels = new List<string>(8);
        int localCursor = cursor;
        bool jumped = false;
        int jumps = 0;
        int finalCursor = cursor;

        while (localCursor < packet.Length && jumps < 16)
        {
            byte len = packet[localCursor++];

            if (len == 0)
            {
                if (!jumped) finalCursor = localCursor;
                break;
            }

            // Compression pointer: high two bits must both be 1 (0xC0).
            // Any other non-zero high two bits (0x40, 0x80) are invalid in standard DNS.
            if ((len & 0xC0) != 0)
            {
                if ((len & 0xC0) != 0xC0) return false; // Invalid label type/compression bits
                if (localCursor >= packet.Length) return false;
                int pointer = ((len & 0x3F) << 8) | packet[localCursor++];
                if (pointer >= packet.Length) return false;

                if (!jumped)
                {
                    finalCursor = localCursor;
                    jumped = true;
                }

                localCursor = pointer;
                jumps++;
                continue;
            }

            if (len > 63 || localCursor + len > packet.Length) return false;
            var labelSpan = packet.Slice(localCursor, len);
            if (!IsPlausibleDnsLabel(labelSpan)) return false;

            labels.Add(Encoding.ASCII.GetString(labelSpan));
            localCursor += len;

            if (!jumped) finalCursor = localCursor;
        }

        cursor = finalCursor;
        if (labels.Count > 0)
        {
            name = string.Join('.', labels);
            return true;
        }

        return false;
    }

    private static bool IsPlausibleDnsLabel(ReadOnlySpan<byte> label)
    {
        if (label.Length == 0) return false;
        foreach (var b in label)
        {
            if (b is >= (byte)'a' and <= (byte)'z') continue;
            if (b is >= (byte)'A' and <= (byte)'Z') continue;
            if (b is >= (byte)'0' and <= (byte)'9') continue;
            if (b is (byte)'-' or (byte)'_' or (byte)'.') continue;
            return false;
        }
        return true;
    }
}
