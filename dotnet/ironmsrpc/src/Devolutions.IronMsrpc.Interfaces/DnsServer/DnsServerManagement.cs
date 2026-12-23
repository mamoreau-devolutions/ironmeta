using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DnsServer;

/// <summary>The names of the operations and queries that <see cref="DnsClient"/> makes.</summary>
public static class DnsOperation
{
    public const string ZoneCreate = "ZoneCreate";
    public const string DeleteZone = "DeleteZone";
    public const string DeleteZoneFromDs = "DeleteZoneFromDs";
    public const string PauseZone = "PauseZone";
    public const string ResumeZone = "ResumeZone";
    public const string ReloadZone = "ReloadZone";
    public const string DeleteNode = "DeleteNode";
    public const string DeleteRecordSet = "DeleteRecordSet";

    /// <summary>The query for a <see cref="DnsServerInfo"/>.</summary>
    public const string ServerInfo = "ServerInfo";

    /// <summary>The query for a <see cref="DnsZone"/>.</summary>
    public const string Zone = "Zone";

    /// <summary>The query for a <see cref="DnsZoneInfo"/>.</summary>
    public const string ZoneInfo = "ZoneInfo";

    /// <summary>The query for whether a zone is in the directory.</summary>
    public const string DsIntegrated = "DsIntegrated";
    public const string EnumZones2 = "EnumZones2";
    public const string EnumerateTrustPoints = "EnumerateTrustPoints";
    public const string EnumerateTrustAnchors = "EnumerateTrustAnchors";
}

/// <summary>
/// The records that an enumeration selects (<c>DNS_RPC_VIEW_*</c>, MS-DNSP 3.1.4.4).
/// </summary>
[Flags]
public enum DnsRecordSelection : uint
{
    None = 0,
    AuthorityData = 0x0000_0001,
    CacheData = 0x0000_0002,
    GlueData = 0x0000_0004,
    RootHintData = 0x0000_0008,
    AdditionalData = 0x0000_0010,
    NoChildren = 0x0001_0000,
    OnlyChildren = 0x0002_0000,
}

/// <summary>What every request starts with.</summary>
public abstract class DnsRequest
{
    /// <summary><c>DNS_CLIENT_VERSION_LONGHORN</c>: the structures of Windows Server 2008 and later.</summary>
    public const uint LonghornVersion = 0x0007_0000;

    private protected DnsRequest()
    {
    }

    public uint ClientVersion { get; set; } = LonghornVersion;

    public uint SettingFlags { get; set; }

    /// <summary>The name of the server, which it ignores.</summary>
    public string? ServerName { get; set; }

    /// <summary>The zone; null for the server itself.</summary>
    public DnsText? Zone { get; set; }

    private protected static NdrParameters<T> Header<T>()
        where T : DnsRequest, new() => ParametersOf<T>()
        .With(U32, r => r.ClientVersion, (r, v) => r.ClientVersion = v)
        .With(U32, r => r.SettingFlags, (r, v) => r.SettingFlags = v)
        .With(Unique(WideString), r => r.ServerName, (r, v) => r.ServerName = v)
        .With(Unique(DnsText.Ndr), r => r.Zone, (r, v) => r.Zone = v);
}

/// <summary>The request of <see cref="DnsServerManagement.Operation2"/>.</summary>
public sealed class DnsOperationRequest : DnsRequest
{
    internal static readonly NdrParameters<DnsOperationRequest> Ndr = Header<DnsOperationRequest>()
        .With(U32, r => r.Context, (r, v) => r.Context = v)
        .With(Unique(DnsText.Ndr), r => r.Operation, (r, v) => r.Operation = v)
        .With(DnsData.Parameters, r => r.Data, (r, v) => r.Data = v);

    /// <summary>
    /// With no zone, the zones to act on, as <see cref="DnsZoneFilters"/>; 0 for operations on the server.
    /// </summary>
    public uint Context { get; set; }

    public DnsText? Operation { get; set; }

    public DnsData Data { get; set; } = new DnsData.Null();
}

/// <summary>The request of <see cref="DnsServerManagement.Query2"/>.</summary>
public sealed class DnsQueryRequest : DnsRequest
{
    internal static readonly NdrParameters<DnsQueryRequest> Ndr = Header<DnsQueryRequest>()
        .With(Unique(DnsText.Ndr), r => r.Operation, (r, v) => r.Operation = v);

    /// <summary>The name of a property, or one of <see cref="DnsOperation"/>.</summary>
    public DnsText? Operation { get; set; }
}

/// <summary>The request of <see cref="DnsServerManagement.ComplexOperation2"/>.</summary>
public sealed class DnsComplexOperationRequest : DnsRequest
{
    internal static readonly NdrParameters<DnsComplexOperationRequest> Ndr = Header<DnsComplexOperationRequest>()
        .With(Unique(DnsText.Ndr), r => r.Operation, (r, v) => r.Operation = v)
        .With(DnsData.Parameters, r => r.Data, (r, v) => r.Data = v);

    public DnsText? Operation { get; set; }

    public DnsData Data { get; set; } = new DnsData.Null();
}

/// <summary>The answer of a query or of a complex operation.</summary>
public sealed class DnsDataResponse
{
    internal static readonly NdrParameters<DnsDataResponse> Ndr = ParametersOf<DnsDataResponse>()
        .With(DnsData.Parameters, r => r.Data, (r, v) => r.Data = v)
        .With(U32, r => r.Status, (r, v) => r.Status = v);

    public DnsData Data { get; set; } = new DnsData.Null();

    /// <summary>A Win32 error, see <see cref="DnsError"/>.</summary>
    public uint Status { get; set; }
}

/// <summary>The request of <see cref="DnsServerManagement.EnumRecords2"/>.</summary>
public sealed class DnsEnumRecordsRequest : DnsRequest
{
    internal static readonly NdrParameters<DnsEnumRecordsRequest> Ndr = Header<DnsEnumRecordsRequest>()
        .With(Unique(DnsText.Ndr), r => r.Node, (r, v) => r.Node = v)
        .With(Unique(DnsText.Ndr), r => r.StartChild, (r, v) => r.StartChild = v)
        .With(U16, r => (ushort)r.RecordType, (r, v) => r.RecordType = (DnsRecordType)v)
        .With(U32, r => (uint)r.Selection, (r, v) => r.Selection = (DnsRecordSelection)v)
        .With(Unique(DnsText.Ndr), r => r.FilterStart, (r, v) => r.FilterStart = v)
        .With(Unique(DnsText.Ndr), r => r.FilterStop, (r, v) => r.FilterStop = v);

    /// <summary>
    /// Relative to the zone, or absolute with a dot at the end; <c>@</c> is the root of the zone.
    /// </summary>
    public DnsText? Node { get; set; }

    /// <summary>The last child of the page before.</summary>
    public DnsText? StartChild { get; set; }

    public DnsRecordType RecordType { get; set; } = DnsRecordType.All;

    public DnsRecordSelection Selection { get; set; }

    /// <summary>Reserved, as the next one.</summary>
    public DnsText? FilterStart { get; set; }

    public DnsText? FilterStop { get; set; }
}

/// <summary>The answer of <see cref="DnsServerManagement.EnumRecords2"/>.</summary>
public sealed class DnsEnumRecordsResponse
{
    internal static readonly NdrParameters<DnsEnumRecordsResponse> Ndr = ParametersOf<DnsEnumRecordsResponse>()
        .With(NodeBuffer.Ndr, r => new NodeBuffer(DnsNode.EncodeAll(r.Nodes)), (r, v) => r._buffer = v)
        .With(U32, r => r.Status, (r, v) => r.SetStatus(v));

    private NodeBuffer? _buffer;

    /// <summary>
    /// The first node of a first page is the one that was asked for, with an empty name; the others are its children.
    /// </summary>
    public IReadOnlyList<DnsNode> Nodes { get; set; } = [];

    /// <summary>
    /// A Win32 error, see <see cref="DnsError"/>. <see cref="DnsError.MoreData"/> comes with nodes.
    /// </summary>
    public uint Status { get; set; }

    /// <summary>What comes with a failure has no meaning, and must not hide it.</summary>
    private void SetStatus(uint status)
    {
        Status = status;
        if (status is DnsError.Success or DnsError.MoreData)
        {
            Nodes = _buffer!.Decode();
        }

        _buffer = null;
    }

    /// <summary>
    /// The length of the buffer and the buffer. These two parameters start the stub, so they have the layout of a
    /// structure.
    /// </summary>
    private sealed class NodeBuffer
    {
        public static readonly NdrType<NodeBuffer> Ndr = Struct<NodeBuffer>()
            .Field(U32, b => b._length, (b, v) => b._length = v)
            .Field(Unique(ConformantBytes), b => b._bytes, (b, v) => b._bytes = v);

        private uint _length;
        private byte[]? _bytes;

        public NodeBuffer()
        {
        }

        public NodeBuffer(byte[] bytes)
        {
            _length = (uint)bytes.Length;
            _bytes = bytes.Length == 0 ? null : bytes;
        }

        public IReadOnlyList<DnsNode> Decode() =>
            _bytes is null ? [] : DnsNode.DecodeAll(Counts.Check(_bytes, _length, "R_DnssrvEnumRecords2"));
    }
}

/// <summary>
/// The request of <see cref="DnsServerManagement.UpdateRecord2"/>: adds a record, deletes one, or replaces one with
/// both. With neither, the server makes an empty node.
/// </summary>
public sealed class DnsUpdateRecordRequest : DnsRequest
{
    internal static readonly NdrParameters<DnsUpdateRecordRequest> Ndr = Header<DnsUpdateRecordRequest>()
        .With(DnsText.Ndr, r => r.Node, (r, v) => r.Node = v)
        .With(DnsRecord.Parameter.Ndr, r => DnsRecord.Parameter.From(r.Add), (r, v) => r.Add = v?.ToRecord())
        .With(DnsRecord.Parameter.Ndr, r => DnsRecord.Parameter.From(r.Delete), (r, v) => r.Delete = v?.ToRecord());

    /// <summary>As in <see cref="DnsEnumRecordsRequest"/>.</summary>
    public DnsText Node { get; set; } = DnsText.ZoneRoot;

    public DnsRecord? Add { get; set; }

    public DnsRecord? Delete { get; set; }
}

/// <summary>
/// <c>DnsServer</c>, the management of a DNS server (MS-DNSP), with the structures of Windows Server 2008 and later.
/// These versions serve it over TCP only, at the port that the endpoint mapper gives.
/// </summary>
public static class DnsServerManagement
{
    /// <summary>The well-known named pipe, of servers before Windows Server 2008.</summary>
    public const string PipeName = "DNSSERVER";

    public static readonly SyntaxId Interface = new("50abc2a4-574d-40b3-9d66-ee4fd5fba076", 5, 0);

    /// <summary>
    /// <c>R_DnssrvOperation2</c>: an operation on a zone, or on the server without one. Returns a Win32 error.
    /// </summary>
    public static readonly RpcOperation<DnsOperationRequest, uint> Operation2 =
        new(Interface, 5, "R_DnssrvOperation2", DnsOperationRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DnssrvQuery2</c>: a property of a zone, or of the server without one.</summary>
    public static readonly RpcOperation<DnsQueryRequest, DnsDataResponse> Query2 =
        new(Interface, 6, "R_DnssrvQuery2", DnsQueryRequest.Ndr, DnsDataResponse.Ndr);

    /// <summary>
    /// <c>R_DnssrvComplexOperation2</c>: lists, and some changes, by the name of the operation. See
    /// <see cref="IsReadingComplexOperation"/>.
    /// </summary>
    public static readonly RpcOperation<DnsComplexOperationRequest, DnsDataResponse> ComplexOperation2 =
        new(Interface, 7, "R_DnssrvComplexOperation2", DnsComplexOperationRequest.Ndr, DnsDataResponse.Ndr);

    /// <summary><c>R_DnssrvEnumRecords2</c>: a page of the nodes and records of a zone.</summary>
    public static readonly RpcOperation<DnsEnumRecordsRequest, DnsEnumRecordsResponse> EnumRecords2 =
        new(Interface, 8, "R_DnssrvEnumRecords2", DnsEnumRecordsRequest.Ndr, DnsEnumRecordsResponse.Ndr);

    /// <summary><c>R_DnssrvUpdateRecord2</c>: adds, deletes or replaces a record. Returns a Win32 error.</summary>
    public static readonly RpcOperation<DnsUpdateRecordRequest, uint> UpdateRecord2 =
        new(Interface, 9, "R_DnssrvUpdateRecord2", DnsUpdateRecordRequest.Ndr, Parameters(U32));

    /// <summary>
    /// What reads and what acts, for the rules of a proxy, with all the operations of the specification. The complex
    /// operations (opnums 2, 7 and 14) do both, and count among what acts.
    /// </summary>
    /// <remarks>
    /// A console needs opnum 7 to list zones. A proxy that lets clients only read must look into the stub of that
    /// one: see <see cref="ComplexOperationName"/>.
    /// </remarks>
    public static InterfaceOperations Operations { get; } = new(
        Interface,
        reading: [1, 3, 6, 8, 11, 13, 16, 18],
        acting: [0, 2, 4, 5, 7, 9, 10, 12, 14, 15, 17]);

    /// <summary>
    /// The complex operations that only read. The others in the specification are
    /// <c>ModifyZoneSigningKeyDescriptor</c>, <c>SetZoneSigningKeyDescriptorState</c>,
    /// <c>ImportZoneSigningSettings</c>, and <c>ZoneStatistics</c>, which also clears.
    /// </summary>
    private static readonly HashSet<string> ReadingComplexOperations = new(StringComparer.OrdinalIgnoreCase)
    {
        "EnumZones",
        "EnumZones2",
        "EnumDirectoryPartitions",
        "DirectoryPartitionInfo",
        "Statistics",
        "QueryDwordProperty",
        "IpValidate",
        "EnumZoneSigningKeyDescriptors",
        "GetZoneSigningKeyDescriptorState",
        "ValidateZoneSigningParameters",
        "EnumerateKeyStorageProviders",
        "EnumerateTrustPoints",
        "EnumerateTrustAnchors",
        "ExportZoneSigningSettings",
        "EnumZoneScopes",
        "EnumServerScopes",
        "EnumerateClientSubnetRecord",
        "GetClientSubnetRecord",
        "EnumeratePolicy",
        "GetPolicy",
        "GetRRLInfo",
        "EnumVirtualizationInstances",
    };

    /// <summary>
    /// The name of the operation in the stub of a request of <see cref="ComplexOperation2"/>, for a filter; null if
    /// it has none. It reads no further, so it works for operations whose data is not described here.
    /// </summary>
    /// <remarks>
    /// Only for opnum 7: the stubs of opnums 2 and 14 have other parameters before the name.
    /// </remarks>
    /// <exception cref="WireFormatException">The stub is malformed: refuse the request.</exception>
    public static DnsText? ComplexOperationName(NdrSyntax syntax, ReadOnlyMemory<byte> stub) =>
        DnsQueryRequest.Ndr.Decode(syntax, stub).Operation;

    /// <summary>
    /// Whether the complex operation of that name only reads. False for a name that is not known here, and for none.
    /// </summary>
    public static bool IsReadingComplexOperation(DnsText? name) =>
        name is not null && !name.Span.ContainsAnyExceptInRange((byte)0, (byte)0x7F)
        && ReadingComplexOperations.Contains(name.ToString());
}
