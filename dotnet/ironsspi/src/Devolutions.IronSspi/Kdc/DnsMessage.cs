using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Kdc;

/// <summary>A server of a service, from an SRV record (RFC 2782).</summary>
internal readonly record struct ServiceRecord(int Priority, int Weight, int Port, string Host);

/// <summary>A query for SRV records and its response (RFC 1035 4).</summary>
internal static class DnsMessage
{
    private const int HeaderLength = 12;
    private const int MaxLabelLength = 63;
    private const int MaxNameLength = 253;

    /// <summary>More than a domain has controllers to choose from.</summary>
    private const int MaxRecords = 256;

    private const ushort ServiceType = 33;
    private const ushort InternetClass = 1;

    private const ushort IsResponse = 0x8000;
    private const ushort OperationMask = 0x7800;
    private const ushort IsTruncated = 0x0200;
    private const ushort RecursionDesired = 0x0100;
    private const ushort ResultMask = 0x000F;

    /// <summary>Those of a host name, with the underscore of the names of services.</summary>
    internal static SearchValues<char> NameCharacters { get; } =
        SearchValues.Create("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.");

    /// <summary>Null when it is no name for DNS.</summary>
    internal static byte[]? EncodeQuery(ushort id, string name)
    {
        var labels = name.Split('.');
        if (name.Length > MaxNameLength
            || name.AsSpan().ContainsAnyExcept(NameCharacters)
            || Array.Exists(labels, static label => label.Length is 0 or > MaxLabelLength))
        {
            return null;
        }

        var query = new ArrayBufferWriter<byte>();
        Write(id);
        Write(RecursionDesired);
        Write(1);
        Write(0);
        Write(0);
        Write(0);
        foreach (var label in labels)
        {
            query.Write<byte>([(byte)label.Length]);
            query.Write<byte>(Encoding.ASCII.GetBytes(label));
        }

        query.Write<byte>([0]);
        Write(ServiceType);
        Write(InternetClass);
        return query.WrittenSpan.ToArray();

        void Write(ushort value)
        {
            BinaryPrimitives.WriteUInt16BigEndian(query.GetSpan(sizeof(ushort)), value);
            query.Advance(sizeof(ushort));
        }
    }

    /// <summary>
    /// The records of a response; null when it does not answer the query, as one that someone else made up. Those of
    /// another name than the one that was asked for are left out.
    /// </summary>
    /// <exception cref="WireFormatException">The response is malformed.</exception>
    internal static List<ServiceRecord>? DecodeResponse(
        ReadOnlySpan<byte> message, ushort id, string name, out bool isTruncated)
    {
        isTruncated = false;
        if (message.Length < HeaderLength || ReadUInt16(message, 0) != id)
        {
            return null;
        }

        var flags = ReadUInt16(message, 2);
        var questions = ReadUInt16(message, 4);
        var answers = ReadUInt16(message, 6);
        if ((flags & (IsResponse | OperationMask)) != IsResponse || questions != 1)
        {
            return null;
        }

        var offset = HeaderLength;
        var isForQuery = ReadName(message, ref offset).Equals(name, StringComparison.OrdinalIgnoreCase)
            && ReadUInt16(message, offset) == ServiceType
            && ReadUInt16(message, offset + sizeof(ushort)) == InternetClass;
        if (!isForQuery)
        {
            return null;
        }

        offset += 2 * sizeof(ushort);
        isTruncated = (flags & IsTruncated) != 0;
        var records = new List<ServiceRecord>();
        if (isTruncated || (flags & ResultMask) != 0)
        {
            return records;
        }

        for (var i = 0; i < Math.Min((int)answers, MaxRecords); i++)
        {
            var owner = ReadName(message, ref offset);
            var type = ReadUInt16(message, offset);
            var recordClass = ReadUInt16(message, offset + 2);

            // Between them is the time to live.
            var length = ReadUInt16(message, offset + 8);
            offset += 10;
            if (length > message.Length - offset)
            {
                throw new WireFormatException("a DNS record is longer than its message");
            }

            if (type == ServiceType && recordClass == InternetClass && owner.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                var target = offset + (3 * sizeof(ushort));
                var record = new ServiceRecord(
                    ReadUInt16(message, offset),
                    ReadUInt16(message, offset + 2),
                    ReadUInt16(message, offset + 4),
                    ReadName(message, ref target));
                if (IsUsable(record))
                {
                    records.Add(record);
                }
            }

            offset += length;
        }

        return records;
    }

    /// <summary>A record without a host says that there is no such service.</summary>
    internal static bool IsUsable(ServiceRecord record) =>
        record.Port != 0 && record.Host.Length != 0 && !record.Host.AsSpan().ContainsAnyExcept(NameCharacters);

    /// <summary>Reads a name, of which the end may be elsewhere in the message, and moves after it.</summary>
    private static string ReadName(ReadOnlySpan<byte> message, ref int offset)
    {
        var name = new StringBuilder();
        var at = offset;
        var hasJumped = false;
        while (true)
        {
            var length = ReadByte(message, at);
            switch (length >> 6)
            {
                case 0 when length == 0:
                    offset = hasJumped ? offset : at + 1;
                    return name.ToString();
                case 0:
                    if (length > message.Length - at - 1 || name.Length + length > MaxNameLength)
                    {
                        throw new WireFormatException("a DNS name is too long");
                    }

                    _ = name.Append(name.Length == 0 ? string.Empty : ".")
                        .Append(Encoding.Latin1.GetString(message.Slice(at + 1, length)));
                    at += 1 + length;
                    break;
                case 3:
                    // Always to what comes before, so that this ends.
                    var target = ReadUInt16(message, at) & 0x3FFF;
                    if (target >= at)
                    {
                        throw new WireFormatException("a DNS name goes on where it cannot");
                    }

                    offset = hasJumped ? offset : at + sizeof(ushort);
                    hasJumped = true;
                    at = target;
                    break;
                default:
                    throw new WireFormatException("a DNS name has a label of an unknown type");
            }
        }
    }

    private static byte ReadByte(ReadOnlySpan<byte> message, int offset) => offset < message.Length
        ? message[offset]
        : throw new WireFormatException("a DNS message is too short");

    private static ushort ReadUInt16(ReadOnlySpan<byte> message, int offset) => offset <= message.Length - sizeof(ushort)
        ? BinaryPrimitives.ReadUInt16BigEndian(message[offset..])
        : throw new WireFormatException("a DNS message is too short");
}
