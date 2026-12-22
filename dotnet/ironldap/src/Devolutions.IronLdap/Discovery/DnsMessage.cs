using System.Buffers.Binary;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap;

/// <summary>The DNS messages (RFC 1035) of a query for SRV records (RFC 2782).</summary>
internal static class DnsMessage
{
    private const int HeaderLength = 12;
    private const ushort Internet = 1;
    private const ushort Cname = 5;
    private const ushort Srv = 33;

    /// <summary>What a response says: its records, or that it was cut to fit a datagram.</summary>
    public readonly record struct Response(IReadOnlyList<SrvRecord> Records, bool IsTruncated);

    public static byte[] Query(ushort id, string name)
    {
        var message = new List<byte>(new byte[HeaderLength]);
        CompressedName.Write(message, name);
        message.AddRange([0, (byte)Srv, 0, (byte)Internet]);
        var bytes = message.ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(bytes, id);
        bytes[2] = 1; // Recursion desired.
        bytes[5] = 1; // One question.
        return bytes;
    }

    /// <summary>
    /// Whether a message answers the query, and not another one: its ID and its question are the same.
    /// </summary>
    public static bool IsResponseTo(ReadOnlySpan<byte> message, ReadOnlySpan<byte> query, string name)
    {
        var position = HeaderLength;
        return message.Length >= query.Length
            && message[..2].SequenceEqual(query[..2])
            && (message[2] & 0x80) != 0
            && BinaryPrimitives.ReadUInt16BigEndian(message[4..]) == 1
            && CompressedName.TryRead(message, ref position, out var asked)
            && IsSame(asked, name)
            && message[position..].StartsWith(query[^4..]);
    }

    /// <summary>Reads a response to a query for <paramref name="name"/>; no records when the name has none.</summary>
    public static Response Read(ReadOnlySpan<byte> message, string name)
    {
        var code = message[3] & 0xF;
        if (code is not (0 or 3))
        {
            throw new IOException($"the DNS server refused the query for {name}: response code {code}");
        }

        if ((message[2] & 0x02) != 0)
        {
            return new Response([], true);
        }

        var position = HeaderLength;
        var isValid = CompressedName.TryRead(message, ref position, out _);
        position += 4;
        var aliases = new List<(string Owner, string Target)>();
        var records = new List<(string Owner, SrvRecord Record)>();
        for (int i = BinaryPrimitives.ReadUInt16BigEndian(message[6..]); i > 0 && isValid; i--)
        {
            // The owner, type, class, time to live, and length of the data.
            isValid = CompressedName.TryRead(message, ref position, out var owner) && message.Length - position >= 10;
            if (!isValid)
            {
                break;
            }

            var fields = message[position..];
            var type = BinaryPrimitives.ReadUInt16BigEndian(fields);
            var isInternet = BinaryPrimitives.ReadUInt16BigEndian(fields[2..]) == Internet;
            var length = BinaryPrimitives.ReadUInt16BigEndian(fields[8..]);
            position += 10;
            var end = position + length;
            if (end > message.Length)
            {
                isValid = false;
            }
            else if (isInternet && type == Cname)
            {
                isValid = CompressedName.TryRead(message, ref position, out var target) && position == end;
                aliases.Add((owner, target));
            }
            else if (isInternet && type == Srv && length > 6)
            {
                var data = message[position..];
                position += 6;
                isValid = CompressedName.TryRead(message, ref position, out var target) && position == end;
                records.Add((owner, new SrvRecord(
                    target,
                    BinaryPrimitives.ReadUInt16BigEndian(data[4..]),
                    BinaryPrimitives.ReadUInt16BigEndian(data),
                    BinaryPrimitives.ReadUInt16BigEndian(data[2..]))));
            }

            position = end;
        }

        if (!isValid)
        {
            throw new IOException($"malformed DNS response for {name}");
        }

        // The records of the name, or of what it is an alias of; an empty target says that there is no such service.
        var owners = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { name };
        while (aliases.Any(alias => owners.Contains(alias.Owner) && owners.Add(alias.Target)))
        {
        }

        return new Response(
            [.. records.Where(r => owners.Contains(r.Owner) && r.Record.Target.Length > 0).Select(r => r.Record)],
            false);
    }

    private static bool IsSame(string x, string y) => string.Equals(x, y, StringComparison.OrdinalIgnoreCase);
}
