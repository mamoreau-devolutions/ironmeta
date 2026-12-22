using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronWmi.Wmio;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronWmi.Pdu;

/// <summary>The versions that both sides of a refresher announce.</summary>
public static class RefresherVersion
{
    /// <summary><c>dwClientRefrVersion</c>.</summary>
    public const uint Client = 2;

    /// <summary><c>pdwSvrRefrVersion</c>.</summary>
    public const uint Server = 1;
}

/// <summary><c>_WBEM_REFRESHER_ID</c>: names the refresher of a client.</summary>
/// <param name="MachineName">The NetBIOS name of the client.</param>
/// <param name="ProcessId">Unique within the client.</param>
/// <param name="Id">Chosen by the client.</param>
public sealed record RefresherId(string? MachineName, uint ProcessId, Guid Id)
{
    private static readonly NdrType<Wire> WireNdr = Struct<Wire>()
        .Field(Unique(AnsiString), w => w.MachineName, (w, v) => w.MachineName = v)
        .Field(U32, w => w.ProcessId, (w, v) => w.ProcessId = v)
        .Field(Uuid, w => w.Id, (w, v) => w.Id = v);

    internal void Write(NdrEncoder encoder) =>
        encoder.WriteValue(WireNdr, new Wire { MachineName = MachineName, ProcessId = ProcessId, Id = Id });

    internal static RefresherId Read(NdrDecoder decoder)
    {
        var wire = decoder.ReadValue(WireNdr);
        return new(wire.MachineName, wire.ProcessId, wire.Id);
    }

    private sealed class Wire
    {
        public string? MachineName { get; set; }

        public uint ProcessId { get; set; }

        public Guid Id { get; set; }
    }
}

/// <summary><c>_WBEM_REFRESH_INFO</c>: how an object added to a refresher is refreshed.</summary>
public abstract record RefreshInfo
{
    private static readonly NdrType<Wire> WireNdr = Struct<Wire>()
        .Field(U32, w => w.Kind, (w, v) => w.Kind = v)
        .Field(
            Union<WireInfo>(NdrDiscriminant.UInt32)
                .Arm<WireRemote, WireRemote>(
                    3,
                    Struct<WireRemote>()
                        .Field(Unique(MInterfacePointer.Ndr), w => w.Refresher, (w, v) => w.Refresher = v)
                        .Field(Unique(MInterfacePointer.Ndr), w => w.Template, (w, v) => w.Template = v)
                        .Field(Uuid, w => w.Id, (w, v) => w.Id = v),
                    w => w,
                    w => w)
                .Arm<WireNonHiperf, WireNonHiperf>(
                    6,
                    Struct<WireNonHiperf>()
                        .Field(Unique(WideString), w => w.Namespace, (w, v) => w.Namespace = v)
                        .Field(Unique(MInterfacePointer.Ndr), w => w.Template, (w, v) => w.Template = v),
                    w => w,
                    w => w)
                .Arm<WireInvalid, uint>(0, U32, w => w.Status, v => new WireInvalid { Status = v }),
            w => w.Info,
            (w, v) => w.Info = v)
        .Field(I32, w => w.CancelId, (w, v) => w.CancelId = v);

    private RefreshInfo()
    {
    }

    /// <summary>The number of the object in the remote refresher.</summary>
    public int CancelId { get; init; }

    /// <summary>Refreshed by a remote refresher.</summary>
    /// <param name="Refresher">The <c>IWbemRemoteRefresher</c>. The caller owns its references.</param>
    /// <param name="Template">An instance with default values, whose class decodes the refreshed instances.</param>
    /// <param name="Id">Identifies the remote refresher, see <see cref="RemoteRefresherResponse.Id"/>.</param>
    public sealed record Remote(ObjRef Refresher, EncodingUnit Template, Guid Id) : RefreshInfo;

    /// <summary>
    /// Not refreshable: the client reads it with <c>GetObject</c> or <c>CreateInstanceEnum</c> in <paramref name="Namespace"/>.
    /// </summary>
    public sealed record NonHiperf(string Namespace, EncodingUnit Template) : RefreshInfo;

    /// <summary>The call failed.</summary>
    public sealed record Invalid(WbemStatus Status) : RefreshInfo;

    internal void Write(NdrEncoder encoder)
    {
        (uint Kind, WireInfo Info) wire = this switch
        {
            Remote r => (3u, new WireRemote
            {
                Refresher = new MInterfacePointer(r.Refresher),
                Template = ClassObject.ToInterface(r.Template),
                Id = r.Id,
            }),
            NonHiperf n => (6u, new WireNonHiperf
            {
                Namespace = n.Namespace,
                Template = ClassObject.ToInterface(n.Template),
            }),
            Invalid i => (0u, new WireInvalid { Status = i.Status.Value }),
            _ => throw new InvalidOperationException(),
        };
        encoder.WriteValue(WireNdr, new Wire { Kind = wire.Kind, Info = wire.Info, CancelId = CancelId });
    }

    /// <summary>
    /// Reads the parameter, and the function that interprets it: what a failed call left there is not looked at.
    /// </summary>
    internal static Func<RefreshInfo> Read(NdrDecoder decoder)
    {
        var wire = decoder.ReadValue(WireNdr);
        return () => wire.Info switch
        {
            WireRemote r => new Remote(
                (r.Refresher ?? throw new WireFormatException("_WBEM_REFRESH_INFO: no refresher")).ToObjRef(),
                Template(r.Template),
                r.Id)
            { CancelId = wire.CancelId },
            WireNonHiperf n => new NonHiperf(n.Namespace ?? "", Template(n.Template)) { CancelId = wire.CancelId },
            WireInvalid i => new Invalid(new WbemStatus(i.Status)) { CancelId = wire.CancelId },
            _ => throw new InvalidOperationException(),
        };

        static EncodingUnit Template(MInterfacePointer? pointer) =>
            ClassObject.FromInterface(pointer ?? throw new WireFormatException("_WBEM_REFRESH_INFO: no template"));
    }

    private sealed class Wire
    {
        public uint Kind { get; set; }

        public WireInfo Info { get; set; } = new WireInvalid();

        public int CancelId { get; set; }
    }

    private abstract class WireInfo;

    private sealed class WireRemote : WireInfo
    {
        public MInterfacePointer? Refresher { get; set; }

        public MInterfacePointer? Template { get; set; }

        public Guid Id { get; set; }
    }

    private sealed class WireNonHiperf : WireInfo
    {
        public string? Namespace { get; set; }

        public MInterfacePointer? Template { get; set; }
    }

    private sealed class WireInvalid : WireInfo
    {
        public uint Status { get; set; }
    }
}

/// <summary>
/// <c>IWbemRefreshingServices::AddObjectToRefresher</c>, for the instance at a path, or <c>AddEnumToRefresher</c>, for the
/// instances of a class. The response is a <see cref="RefreshInfoResponse"/>.
/// </summary>
/// <param name="Refresher">The refresher.</param>
/// <param name="Target">The path, or the class.</param>
/// <param name="Flags">See <see cref="WbemFlags"/>.</param>
/// <param name="Context">The context of the call.</param>
public sealed record AddToRefresherRequest(
    RefresherId Refresher, string Target, int Flags = 0, WbemContext? Context = null)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        Refresher.Write(e);
        e.WriteValue(WideString, Target);
        e.WriteInt32(Flags);
        e.WriteContext(Context);
        e.WriteUInt32(RefresherVersion.Client);
    });

    public static AddToRefresherRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var request = new AddToRefresherRequest(
            RefresherId.Read(d), d.ReadValue(WideString), d.ReadInt32(), d.ReadContext());
        _ = d.ReadUInt32();
        return request;
    }
}

/// <summary>
/// <c>IWbemRefreshingServices::AddObjectToRefresherByTemplate</c>. The response is a <see cref="RefreshInfoResponse"/>.
/// </summary>
/// <param name="Refresher">The refresher.</param>
/// <param name="Template">The instance to refresh; null only when decoded, from a client that sent none.</param>
/// <param name="Flags">See <see cref="WbemFlags"/>.</param>
/// <param name="Context">The context of the call.</param>
public sealed record AddTemplateToRefresherRequest(
    RefresherId Refresher, EncodingUnit? Template, int Flags = 0, WbemContext? Context = null)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        Refresher.Write(e);
        e.WriteObject(Template);
        e.WriteInt32(Flags);
        e.WriteContext(Context);
        e.WriteUInt32(RefresherVersion.Client);
    });

    public static AddTemplateToRefresherRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var request = new AddTemplateToRefresherRequest(
            RefresherId.Read(d), d.ReadObject(), d.ReadInt32(), d.ReadContext());
        _ = d.ReadUInt32();
        return request;
    }
}

/// <summary>
/// The response of <see cref="AddToRefresherRequest"/> and <see cref="AddTemplateToRefresherRequest"/>.
/// </summary>
/// <param name="Info">How the object is refreshed; <see cref="RefreshInfo.Invalid"/> when the call failed.</param>
/// <param name="Status">The HRESULT.</param>
public sealed record RefreshInfoResponse(RefreshInfo Info, WbemStatus Status)
{
    public uint ServerVersion { get; init; } = RefresherVersion.Server;

    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        Info.Write(e);
        e.WriteUInt32(ServerVersion);
        e.WriteStatus(Status);
    });

    public static RefreshInfoResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        var info = RefreshInfo.Read(d);
        var version = d.ReadUInt32();
        var status = d.ReadStatus();
        return new(status.IsError ? new RefreshInfo.Invalid(status) : info(), status) { ServerVersion = version };
    }
}

/// <summary>
/// <c>IWbemRefreshingServices::RemoveObjectFromRefresher</c>, which Windows does not implement. The response is a
/// <see cref="VersionResponse"/>.
/// </summary>
public sealed record RemoveFromRefresherRequest(RefresherId Refresher, int CancelId, int Flags = 0)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        Refresher.Write(e);
        e.WriteInt32(CancelId);
        e.WriteInt32(Flags);
        e.WriteUInt32(RefresherVersion.Client);
    });

    public static RemoveFromRefresherRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var request = new RemoveFromRefresherRequest(RefresherId.Read(d), d.ReadInt32(), d.ReadInt32());
        _ = d.ReadUInt32();
        return request;
    }
}

/// <summary>The response of a call that returns the server's refresher version and an HRESULT.</summary>
public sealed record VersionResponse(uint ServerVersion, WbemStatus Status)
{
    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        e.WriteUInt32(ServerVersion);
        e.WriteStatus(Status);
    });

    public static VersionResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        return new(d.ReadUInt32(), d.ReadStatus());
    }
}

/// <summary>
/// <c>IWbemRefreshingServices::GetRemoteRefresher</c>. The response is a <see cref="RemoteRefresherResponse"/>.
/// </summary>
public sealed record GetRemoteRefresherRequest(RefresherId Refresher, int Flags = 0)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        Refresher.Write(e);
        e.WriteInt32(Flags);
        e.WriteUInt32(RefresherVersion.Client);
    });

    public static GetRemoteRefresherRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var request = new GetRemoteRefresherRequest(RefresherId.Read(d), d.ReadInt32());
        _ = d.ReadUInt32();
        return request;
    }
}

/// <summary>The response of <c>IWbemRefreshingServices::GetRemoteRefresher</c>.</summary>
/// <param name="Refresher">The <c>IWbemRemoteRefresher</c>. The caller owns its references.</param>
/// <param name="Id">Identifies it: another one than before means that the server lost the objects added.</param>
/// <param name="Status">The HRESULT.</param>
public sealed record RemoteRefresherResponse(ObjRef? Refresher, Guid Id, WbemStatus Status)
{
    public uint ServerVersion { get; init; } = RefresherVersion.Server;

    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        e.WriteReference(Refresher);
        e.WriteValue(Uuid, Id);
        e.WriteUInt32(ServerVersion);
        e.WriteStatus(Status);
    });

    public static RemoteRefresherResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        var refresher = d.ReadReference();
        var id = d.ReadValue(Uuid);
        var version = d.ReadUInt32();
        return new(refresher, id, d.ReadStatus()) { ServerVersion = version };
    }
}

/// <summary><c>_WBEM_RECONNECT_INFO</c>: an object to add back to a refresher.</summary>
/// <param name="IsEnumeration">Whether it is the instances of a class, or one object.</param>
/// <param name="Path">The class, or the path of the object.</param>
public sealed record ReconnectInfo(bool IsEnumeration, string? Path)
{
    internal static readonly NdrType<ReconnectInfo[]> Ndr = Conformant(Map(
        Struct<Wire>()
            .Field(I32, w => w.Kind, (w, v) => w.Kind = v)
            .Field(Unique(WideString), w => w.Path, (w, v) => w.Path = v),
        (ReconnectInfo i) => new Wire { Kind = i.IsEnumeration ? 1 : 0, Path = i.Path },
        w => new ReconnectInfo(w.Kind == 1, w.Path)));

    private sealed class Wire
    {
        public int Kind { get; set; }

        public string? Path { get; set; }
    }
}

/// <summary><c>_WBEM_RECONNECT_RESULTS</c>.</summary>
/// <param name="CancelId">The new number of the object.</param>
/// <param name="Status">Whether it was added back.</param>
public sealed record ReconnectResult(int CancelId, WbemStatus Status)
{
    internal static readonly NdrType<ReconnectResult[]> Ndr = Conformant(Map(
        Struct<Wire>()
            .Field(I32, w => w.CancelId, (w, v) => w.CancelId = v)
            .Field(U32, w => w.Status, (w, v) => w.Status = v),
        (ReconnectResult r) => new Wire { CancelId = r.CancelId, Status = r.Status.Value },
        w => new ReconnectResult(w.CancelId, new WbemStatus(w.Status))));

    private sealed class Wire
    {
        public int CancelId { get; set; }

        public uint Status { get; set; }
    }
}

/// <summary>
/// <c>IWbemRefreshingServices::ReconnectRemoteRefresher</c>: adds objects back to the refresher. The response is a
/// <see cref="ReconnectResponse"/>.
/// </summary>
public sealed record ReconnectRequest(RefresherId Refresher, IReadOnlyList<ReconnectInfo> Objects, int Flags = 0)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        Refresher.Write(e);
        e.WriteInt32(Flags);
        e.WriteInt32(Objects.Count);
        e.WriteUInt32(RefresherVersion.Client);
        e.WriteValue(ReconnectInfo.Ndr, [.. Objects]);
        e.WriteValue(ReconnectResult.Ndr, [.. Objects.Select(_ => new ReconnectResult(0, WbemStatus.NoError))]);
    });

    public static ReconnectRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var id = RefresherId.Read(d);
        var flags = d.ReadInt32();
        var count = d.ReadInt32();
        _ = d.ReadUInt32();
        var objects = d.ReadValue(ReconnectInfo.Ndr);
        return count == objects.Length
            ? new(id, objects, flags)
            : throw new WireFormatException(
                $"ReconnectRemoteRefresher: {count} objects announced, {objects.Length} sent");
    }
}

/// <summary>The response of <c>IWbemRefreshingServices::ReconnectRemoteRefresher</c>.</summary>
/// <param name="Results">One result for each object, in order.</param>
/// <param name="Status">The HRESULT.</param>
public sealed record ReconnectResponse(IReadOnlyList<ReconnectResult> Results, WbemStatus Status)
{
    public uint ServerVersion { get; init; } = RefresherVersion.Server;

    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        e.WriteValue(ReconnectResult.Ndr, [.. Results]);
        e.WriteUInt32(ServerVersion);
        e.WriteStatus(Status);
    });

    public static ReconnectResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        var results = d.ReadValue(ReconnectResult.Ndr);
        var version = d.ReadUInt32();
        return new(results, d.ReadStatus()) { ServerVersion = version };
    }
}

/// <summary><c>IWbemRemoteRefresher::RemoteRefresh</c>. The response is a <see cref="RemoteRefreshResponse"/>.</summary>
public sealed record RemoteRefreshRequest(int Flags = 0)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e => e.WriteInt32(Flags));

    public static RemoteRefreshRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        return new(d.ReadInt32());
    }
}

/// <summary><c>WBEM_REFRESHED_OBJECT</c>: the new values of an object or enumeration.</summary>
public sealed class RefreshedObject
{
    private const int BlobAll = 2;
    private const int BlobError = 3;
    private const int BlobEnum = 4;

    internal static readonly NdrType<RefreshedObject[]> Ndr = Conformant(Map(
        Struct<Wire>()
            .Field(I32, w => w.RequestId, (w, v) => w.RequestId = v)
            .Field(I32, w => w.BlobType, (w, v) => w.BlobType = v)
            .Field(I32, w => w.BlobLength, (w, v) => w.BlobLength = v)
            .Field(Unique(ConformantBytes), w => w.Blob, (w, v) => w.Blob = v),
        (RefreshedObject o) => new Wire
        {
            RequestId = o.RequestId,
            BlobType = o._blobType,
            BlobLength = o._blob?.Length ?? 0,
            Blob = o._blob,
        },
        w => new RefreshedObject(w.RequestId, w.BlobType, w.Blob)));

    private readonly int _blobType;
    private readonly byte[]? _blob;

    /// <summary>What all the objects of the response may decode to; null once this one was counted.</summary>
    private DecodeBudget? _page;

    private RefreshedObject(int requestId, int blobType, byte[]? blob)
    {
        RequestId = requestId;
        _blobType = blobType;
        _blob = blob;
    }

    /// <summary>The <see cref="RefreshInfo.CancelId"/> of the object or enumeration.</summary>
    public int RequestId { get; }

    /// <summary>Gives the objects of one response a common bound.</summary>
    internal static void Limit(RefreshedObject[] objects)
    {
        var page = DecodeBudget.ForPage(objects.Sum(o => (long)(o._blob?.Length ?? 0)));
        foreach (var obj in objects)
        {
            obj._page = page;
        }
    }

    /// <summary>One refreshed instance of <paramref name="classPart"/>.</summary>
    public static RefreshedObject Single(int requestId, InstancePart instance, ClassPart classPart)
    {
        ArgumentNullException.ThrowIfNull(instance);
        return new(requestId, BlobAll, instance.EncodeRefreshed(classPart));
    }

    /// <summary>The refreshed instances of an enumeration of <paramref name="classPart"/>.</summary>
    public static RefreshedObject Enumeration(int requestId, IReadOnlyList<InstancePart> instances, ClassPart classPart)
    {
        ArgumentNullException.ThrowIfNull(instances);
        var blob = new WireWriter();
        blob.WriteUInt32LittleEndian(1);
        blob.WriteUInt32LittleEndian((uint)instances.Count);
        foreach (var instance in instances)
        {
            var encoded = instance.EncodeRefreshed(classPart);
            blob.WriteUInt32LittleEndian((uint)encoded.Length);
            blob.WriteBytes(encoded);
        }

        return new(requestId, BlobEnum, blob.ToArray());
    }

    /// <summary>An object that could not be refreshed.</summary>
    public static RefreshedObject Failed(int requestId) => new(requestId, BlobError, null);

    /// <summary>The instances, decoded with their class; none when they could not be refreshed.</summary>
    public IReadOnlyList<InstancePart> Instances(ClassPart classPart)
    {
        ArgumentNullException.ThrowIfNull(classPart);
        var page = _page ?? DecodeBudget.ForPage(_blob?.Length ?? 0);
        _page = null;
        switch (_blobType)
        {
            case BlobError:
                return [];
            case BlobAll:
                return [InstancePart.DecodeRefreshed(_blob, classPart, page)];
            case BlobEnum:
                var src = new WireReader(_blob);
                var version = src.ReadUInt32LittleEndian();
                if (version != 1)
                {
                    throw new WireFormatException($"WBEM_INSTANCE_BLOB: version {version}");
                }

                var instances = new List<InstancePart>();
                for (var count = src.ReadUInt32LittleEndian(); count > 0; count--)
                {
                    var size = src.ReadUInt32LittleEndian();
                    if (size > (uint)src.Remaining)
                    {
                        throw new WireFormatException($"WBEM_INSTANCE_BLOB: {size} bytes announced, {src.Remaining} left");
                    }

                    instances.Add(InstancePart.DecodeRefreshed(src.ReadBytes((int)size), classPart, page));
                }

                return instances;
            default:
                throw new WireFormatException($"WBEM_REFRESHED_OBJECT: blob type {_blobType}");
        }
    }

    private sealed class Wire
    {
        public int RequestId { get; set; }

        public int BlobType { get; set; }

        public int BlobLength { get; set; }

        public byte[]? Blob { get; set; }
    }
}

/// <summary>The response of <c>IWbemRemoteRefresher::RemoteRefresh</c>.</summary>
public sealed record RemoteRefreshResponse(IReadOnlyList<RefreshedObject> Objects, WbemStatus Status)
{
    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        e.WriteInt32(Objects.Count);
        e.WriteValue(Unique(RefreshedObject.Ndr), [.. Objects]);
        e.WriteStatus(Status);
    });

    public static RemoteRefreshResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        var count = d.ReadInt32();
        var objects = d.ReadValue(Unique(RefreshedObject.Ndr)) ?? [];
        var status = d.ReadStatus();
        RefreshedObject.Limit(objects);
        return count == objects.Length
            ? new(objects, status)
            : throw new WireFormatException(
                $"IWbemRemoteRefresher::RemoteRefresh: {count} objects announced, {objects.Length} sent");
    }
}

/// <summary>
/// <c>IWbemRemoteRefresher::StopRefreshing</c>. The response is a <see cref="StatusResponse"/>.
/// </summary>
/// <param name="CancelIds">The numbers of the objects to drop.</param>
/// <param name="Flags">Must be 0.</param>
public sealed record StopRefreshingRequest(IReadOnlyList<int> CancelIds, int Flags = 0)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteInt32(CancelIds.Count);
        e.WriteValue(Conformant(I32), [.. CancelIds]);
        e.WriteInt32(Flags);
    });

    public static StopRefreshingRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var count = d.ReadInt32();
        var ids = d.ReadValue(Conformant(I32));
        return count == ids.Length
            ? new(ids, d.ReadInt32())
            : throw new WireFormatException(
                $"IWbemRemoteRefresher::StopRefreshing: {count} ids announced, {ids.Length} sent");
    }
}
