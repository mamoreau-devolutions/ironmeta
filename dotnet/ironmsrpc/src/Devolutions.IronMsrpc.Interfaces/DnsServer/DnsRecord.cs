using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DnsServer;

/// <summary><c>DNS_RPC_NODE_FLAGS</c> (MS-DNSP 2.2.2.1.2) of nodes and records.</summary>
/// <remarks>
/// The low byte of the flags of a record is its rank: where it comes from. Compare it through <see cref="RankMask"/>.
/// </remarks>
[Flags]
public enum DnsRecordFlags : uint
{
    None = 0,
    RankMask = 0x0000_00FF,
    RankRootHint = 0x0000_0008,
    RankGlue = 0x0000_0080,
    RankNsGlue = 0x0000_0082,

    /// <summary>The record is authoritative data of a zone.</summary>
    RankZone = 0x0000_00F0,
    SuppressNotify = 0x0001_0000,
    AgingOn = 0x0002_0000,

    /// <summary>Let any authenticated user change the new node.</summary>
    OpenAcl = 0x0004_0000,

    /// <summary>The data is as DNS sends it, not in the layout of the type here.</summary>
    WireFormat = 0x0010_0000,

    /// <summary>Do not touch the PTR record of the address.</summary>
    SuppressPtrUpdate = 0x0020_0000,
    NodeComplete = 0x0080_0000,
    NodeSticky = 0x0100_0000,

    /// <summary>Make the PTR record that goes with a new address.</summary>
    CreatePtr = 0x0200_0000,

    /// <summary>The update changes only the TTL.</summary>
    TtlChange = 0x0400_0000,

    /// <summary>The TTL is the default of the zone.</summary>
    DefaultTtl = 0x0800_0000,
    ZoneDelegation = 0x1000_0000,
    AuthZoneRoot = 0x2000_0000,
    ZoneRoot = 0x4000_0000,
    CacheData = 0x8000_0000,
}

/// <summary>
/// A resource record (<c>DNS_RPC_RECORD</c>, MS-DNSP 2.2.2.2.5), without the name of its node. Two are equal when all
/// their fields are.
/// </summary>
public sealed record DnsRecord
{
    /// <summary>The bytes of the header.</summary>
    internal const int HeaderSize = 24;

    private const long TicksPerHour = TimeSpan.TicksPerHour;

    /// <summary>A static record of a zone.</summary>
    public DnsRecord(DnsRecordType type, uint ttl, DnsRecordData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        (Type, Ttl, Data) = (type, ttl, data);
    }

    public DnsRecordType Type { get; init; }

    public DnsRecordFlags Flags { get; init; } = DnsRecordFlags.RankZone;

    /// <summary>Kept as read; a new record has 0.</summary>
    public uint Serial { get; init; }

    /// <summary>In seconds.</summary>
    public uint Ttl { get; init; }

    /// <summary>The hours from 1601 to the last refresh, 0 for a static record: one that does not age.</summary>
    public uint TimeStamp { get; init; }

    /// <summary>Kept as read; a new record has 0.</summary>
    public uint Reserved { get; init; }

    public DnsRecordData Data { get; init; }

    /// <summary>Whether the record does not age.</summary>
    public bool IsStatic => TimeStamp == 0;

    /// <summary>
    /// The time of <see cref="TimeStamp"/>, in UTC; null for a static record, and for a time after the year 9999.
    /// </summary>
    public DateTime? LastRefresh => IsStatic || TimeStamp > DateTime.MaxValue.ToFileTimeUtc() / TicksPerHour
        ? null
        : DateTime.FromFileTimeUtc(TimeStamp * TicksPerHour);

    /// <summary>An A record, of an IPv4 address.</summary>
    public static DnsRecord A(uint ttl, IPAddress address) =>
        new(DnsRecordType.A, ttl, new DnsRecordData.A(address));

    /// <summary>An AAAA record, of an IPv6 address.</summary>
    public static DnsRecord Aaaa(uint ttl, IPAddress address) =>
        new(DnsRecordType.Aaaa, ttl, new DnsRecordData.Aaaa(address));

    public static DnsRecord Cname(uint ttl, DnsText target) =>
        new(DnsRecordType.Cname, ttl, new DnsRecordData.Name(target));

    public static DnsRecord Ns(uint ttl, DnsText server) => new(DnsRecordType.Ns, ttl, new DnsRecordData.Name(server));

    public static DnsRecord Ptr(uint ttl, DnsText target) =>
        new(DnsRecordType.Ptr, ttl, new DnsRecordData.Name(target));

    public static DnsRecord Mx(uint ttl, ushort preference, DnsText exchange) =>
        new(DnsRecordType.Mx, ttl, new DnsRecordData.Preference(preference, exchange));

    public static DnsRecord Srv(uint ttl, ushort priority, ushort weight, ushort port, DnsText target) =>
        new(DnsRecordType.Srv, ttl, new DnsRecordData.Srv(priority, weight, port, target));

    /// <summary>A TXT record. Each string has up to 255 bytes.</summary>
    public static DnsRecord Txt(uint ttl, params DnsText[] strings) =>
        new(DnsRecordType.Txt, ttl, new DnsRecordData.Strings(strings));

    internal static DnsRecord Decode(ref WireReader reader)
    {
        var length = reader.ReadUInt16LittleEndian();
        var type = (DnsRecordType)reader.ReadUInt16LittleEndian();
        var flags = (DnsRecordFlags)reader.ReadUInt32LittleEndian();
        var serial = reader.ReadUInt32LittleEndian();
        var ttl = reader.ReadUInt32LittleEndian();
        var timeStamp = reader.ReadUInt32LittleEndian();
        var reserved = reader.ReadUInt32LittleEndian();
        var data = reader.ReadBytes(length);

        // A server may leave out the padding of the last record.
        reader.Skip(Math.Min(-reader.Position & 3, reader.Remaining));
        return new DnsRecord(type, ttl, DnsRecordData.Decode(type, flags, data))
        {
            Flags = flags,
            Serial = serial,
            TimeStamp = timeStamp,
            Reserved = reserved,
        };
    }

    internal void Encode(WireWriter writer)
    {
        var data = EncodeData();
        writer.WriteUInt16LittleEndian((ushort)data.Length);
        writer.WriteUInt16LittleEndian((ushort)Type);
        writer.WriteUInt32LittleEndian((uint)Flags);
        writer.WriteUInt32LittleEndian(Serial);
        writer.WriteUInt32LittleEndian(Ttl);
        writer.WriteUInt32LittleEndian(TimeStamp);
        writer.WriteUInt32LittleEndian(Reserved);
        writer.WriteBytes(data);
        writer.WriteZeros(-writer.Length & 3);
    }

    /// <summary>The data, once it is known to go with the type and to fit.</summary>
    internal byte[] EncodeData()
    {
        if (!Data.Fits(Type))
        {
            throw new ArgumentException($"{Data.GetType().Name} is not the data of a record of type {Type}");
        }

        var data = Data.Encode();
        return data.Length <= ushort.MaxValue
            ? data
            : throw new ArgumentException($"a record with {data.Length} bytes of data");
    }

    /// <summary>
    /// <c>DNS_RPC_RECORD</c> as a parameter: the header that a buffer packs is an NDR structure there.
    /// </summary>
    internal sealed class Parameter
    {
        public static readonly NdrType<Parameter?> Ndr = Unique(Struct<Parameter>()
            .Field(U16, p => (ushort)p._data.Length, (p, v) => p._length = v)
            .Field(U16, p => p._type, (p, v) => p._type = v)
            .Field(U32, p => p._flags, (p, v) => p._flags = v)
            .Field(U32, p => p._serial, (p, v) => p._serial = v)
            .Field(U32, p => p._ttl, (p, v) => p._ttl = v)
            .Field(U32, p => p._timeStamp, (p, v) => p._timeStamp = v)
            .Field(U32, p => p._reserved, (p, v) => p._reserved = v)
            .Field(ConformantBytes, p => p._data, (p, v) => p._data = Counts.Check(v, p._length, "DNS_RPC_RECORD")));

        private ushort _length;
        private ushort _type;
        private uint _flags;
        private uint _serial;
        private uint _ttl;
        private uint _timeStamp;
        private uint _reserved;
        private byte[] _data = [];

        public static Parameter? From(DnsRecord? record) => record is null ? null : new Parameter
        {
            _type = (ushort)record.Type,
            _flags = (uint)record.Flags,
            _serial = record.Serial,
            _ttl = record.Ttl,
            _timeStamp = record.TimeStamp,
            _reserved = record.Reserved,
            _data = record.EncodeData(),
        };

        public DnsRecord ToRecord()
        {
            var (type, flags) = ((DnsRecordType)_type, (DnsRecordFlags)_flags);
            return new DnsRecord(type, _ttl, DnsRecordData.Decode(type, flags, _data))
            {
                Flags = flags,
                Serial = _serial,
                TimeStamp = _timeStamp,
                Reserved = _reserved,
            };
        }
    }
}

/// <summary>
/// A node with its records, as <see cref="DnsServerManagement.EnumRecords2"/> lists it (<c>DNS_RPC_NODE</c>, MS-DNSP
/// 2.2.2.2.3): a packed layout of its own, not NDR.
/// </summary>
public sealed record DnsNode
{
    /// <summary>The bytes of the header, without the name.</summary>
    private const int HeaderSize = 12;

    /// <summary>The label of a child, or an empty name for the node that was asked for.</summary>
    public DnsText Name { get; init; } = DnsText.Empty;

    public DnsRecordFlags Flags { get; init; }

    /// <summary>How many children the node has.</summary>
    public uint ChildCount { get; init; }

    public DnsList<DnsRecord> Records { get; init; } = [];

    /// <summary>Reads the buffer of an enumeration.</summary>
    public static IReadOnlyList<DnsNode> DecodeAll(ReadOnlySpan<byte> buffer)
    {
        var reader = new WireReader(buffer);
        var nodes = new List<DnsNode>();
        while (!reader.IsEmpty)
        {
            nodes.Add(Decode(ref reader));
        }

        return nodes;
    }

    /// <summary>Writes the buffer of an enumeration.</summary>
    public static byte[] EncodeAll(IEnumerable<DnsNode> nodes)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        var writer = new WireWriter();
        foreach (var node in nodes)
        {
            node.Encode(writer);
        }

        return writer.ToArray();
    }

    private static DnsNode Decode(ref WireReader reader)
    {
        var length = reader.ReadUInt16LittleEndian();
        var recordCount = reader.ReadUInt16LittleEndian();
        var flags = (DnsRecordFlags)reader.ReadUInt32LittleEndian();
        var childCount = reader.ReadUInt32LittleEndian();

        // The length counts the header, the name and its padding.
        if (length <= HeaderSize || length % 4 != 0)
        {
            throw new WireFormatException($"DNS_RPC_NODE: a length of {length}");
        }

        var nameReader = new WireReader(reader.ReadBytes(length - HeaderSize));
        var name = new DnsText(nameReader.ReadBytes(nameReader.ReadByte()));
        if (reader.Remaining / DnsRecord.HeaderSize < recordCount)
        {
            throw new WireFormatException($"DNS_RPC_NODE: {recordCount} records in {reader.Remaining} bytes");
        }

        var records = new DnsRecord[recordCount];
        for (var i = 0; i < records.Length; i++)
        {
            records[i] = DnsRecord.Decode(ref reader);
        }

        return new DnsNode { Name = name, Flags = flags, ChildCount = childCount, Records = new(records) };
    }

    private void Encode(WireWriter writer)
    {
        if (Name.Length > byte.MaxValue || Records.Count > ushort.MaxValue)
        {
            throw new ArgumentException($"a node with a name of {Name.Length} bytes and {Records.Count} records");
        }

        writer.WriteUInt16LittleEndian((ushort)((HeaderSize + 1 + Name.Length + 3) & ~3));
        writer.WriteUInt16LittleEndian((ushort)Records.Count);
        writer.WriteUInt32LittleEndian((uint)Flags);
        writer.WriteUInt32LittleEndian(ChildCount);
        writer.WriteByte((byte)Name.Length);
        writer.WriteBytes(Name.Span);
        writer.WriteZeros(-writer.Length & 3);
        foreach (var record in Records)
        {
            record.Encode(writer);
        }
    }
}

/// <summary>The counts next to the arrays, which NDR does not compare.</summary>
internal static class Counts
{
    public static T[] Check<T>(T[] items, uint count, string structure) => items.Length == count
        ? items
        : throw new WireFormatException($"{structure}: a count of {count} for an array of {items.Length}");
}
