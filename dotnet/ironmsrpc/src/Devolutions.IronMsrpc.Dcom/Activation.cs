using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary>The operations of <c>IRemoteSCMActivator</c> and <c>IActivation</c> (MS-DCOM 3.1.2.5.2.3).</summary>
public static class ActivationOpnum
{
    /// <summary><c>IRemoteSCMActivator::RemoteGetClassObject</c>: activates the class factory.</summary>
    public const ushort RemoteGetClassObject = 3;

    /// <summary><c>IRemoteSCMActivator::RemoteCreateInstance</c>: activates an object.</summary>
    public const ushort RemoteCreateInstance = 4;

    /// <summary><c>IActivation::RemoteActivation</c>: the activation of servers older than COM 5.6.</summary>
    public const ushort RemoteActivation = 0;
}

/// <summary>The input of an activation.</summary>
/// <param name="Clsid">The class to activate.</param>
/// <param name="Iids">The interfaces to return, at least one.</param>
/// <param name="ClientVersion">The DCOM version of the client.</param>
/// <param name="ProtocolSequences">Those the client supports, as <see cref="TowerId"/> values.</param>
public sealed record ActivationRequest(
    Guid Clsid, IReadOnlyList<Guid> Iids, ComVersion ClientVersion, IReadOnlyList<ushort> ProtocolSequences)
{
    /// <summary>
    /// <c>MODE_GET_CLASS_OBJECT</c>: <c>RemoteActivation</c> returns the class factory instead of an instance.
    /// </summary>
    public const uint ModeGetClassObject = 0xFFFF_FFFF;

    /// <summary><c>RPC_C_IMP_LEVEL_IDENTIFY</c>.</summary>
    private const uint ImpersonationLevelIdentify = 2;

    /// <summary>Activates <paramref name="clsid"/> for <paramref name="iids"/>, over TCP.</summary>
    public ActivationRequest(Guid clsid, params Guid[] iids)
        : this(clsid, iids, DcomId.ClientVersion, [TowerId.Tcp])
    {
    }

    /// <summary>
    /// The <c>OBJREF_CUSTOM</c> of the activation properties: <c>InstantiationInfoData</c>, <c>ActivationContextInfoData</c>,
    /// <c>LocationInfoData</c> and <c>ScmRequestInfoData</c>, as Windows clients send them.
    /// </summary>
    public ObjRef.Custom ToObjRef()
    {
        var instantiation = new InstantiationInfo
        {
            ClassId = Clsid,
            IidCount = (uint)Iids.Count,
            Iids = [.. Iids],
            ClientVersion = ClientVersion,
        };
        instantiation.Size = (uint)TypeSerialization.Serialize(InstantiationInfo.Ndr, instantiation).Length;
        var scmRequest = new ScmRequestInfo
        {
            RemoteRequest = new RemoteRequestScmInfo
            {
                ImpersonationLevel = ImpersonationLevelIdentify,
                ProtocolSequenceCount = checked((ushort)ProtocolSequences.Count),
                ProtocolSequences = [.. ProtocolSequences],
            },
        };
        return new ObjRef.Custom(
            DcomId.IidActivationPropertiesIn,
            DcomId.ClsidActivationPropertiesIn,
            ActivationProperties.Encode(
            [
                (DcomId.ClsidInstantiationInfo, TypeSerialization.Serialize(InstantiationInfo.Ndr, instantiation)),
                (DcomId.ClsidActivationContextInfo, TypeSerialization.Serialize(ActivationContextInfo.Ndr, new())),
                (DcomId.ClsidServerLocationInfo, TypeSerialization.Serialize(LocationInfo.Ndr, new())),
                (DcomId.ClsidScmRequestInfo, TypeSerialization.Serialize(ScmRequestInfo.Ndr, scmRequest)),
            ]));
    }

    /// <summary>Reads the activation properties of a client.</summary>
    public static ActivationRequest FromObjRef(ObjRef reference)
    {
        InstantiationInfo? instantiation = null;
        ScmRequestInfo? scmRequest = null;
        foreach (var (clsid, data) in ActivationProperties.Decode(ActivationProperties.DataOf(reference)))
        {
            if (clsid == DcomId.ClsidInstantiationInfo)
            {
                CheckOnce(instantiation);
                instantiation = TypeSerialization.Deserialize(InstantiationInfo.Ndr, data, out _);
            }
            else if (clsid == DcomId.ClsidScmRequestInfo)
            {
                CheckOnce(scmRequest);
                scmRequest = TypeSerialization.Deserialize(ScmRequestInfo.Ndr, data, out _);
            }
        }

        if (instantiation is null)
        {
            throw new WireFormatException("activation properties: no InstantiationInfoData");
        }

        return new ActivationRequest(
            instantiation.ClassId,
            CheckIids(instantiation.Iids),
            instantiation.ClientVersion,
            scmRequest?.RemoteRequest?.ProtocolSequences ?? []);

        // Which of two a server takes is its business: a filter must not choose another.
        static void CheckOnce(object? property)
        {
            if (property is not null)
            {
                throw new WireFormatException("activation properties: a property is given twice");
            }
        }
    }

    /// <summary>
    /// The stub of <see cref="ActivationOpnum.RemoteCreateInstance"/> or
    /// <see cref="ActivationOpnum.RemoteGetClassObject"/>.
    /// </summary>
    public byte[] Encode(OrpcThis orpcThis, ushort opnum = ActivationOpnum.RemoteCreateInstance) =>
        Orpc.EncodeRequest(orpcThis, e =>
        {
            if (opnum == ActivationOpnum.RemoteCreateInstance)
            {
                // pUnkOuter: no aggregation.
                e.WriteValue(Unique(MInterfacePointer.Ndr), null);
            }

            e.WriteValue(Unique(MInterfacePointer.Ndr), new MInterfacePointer(ToObjRef()));
        });

    /// <summary>Reads what <see cref="Encode"/> writes, as a server or a proxy sees it.</summary>
    public static ActivationRequest Decode(ReadOnlyMemory<byte> stub, ushort opnum, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        if (opnum == ActivationOpnum.RemoteCreateInstance)
        {
            _ = d.ReadValue(Unique(MInterfacePointer.Ndr));
        }

        var properties = d.ReadValue(Unique(MInterfacePointer.Ndr))
            ?? throw new WireFormatException("the activation has no properties");
        return FromObjRef(properties.ToObjRef());
    }

    /// <summary>
    /// The stub of <see cref="ActivationOpnum.RemoteActivation"/>: <paramref name="mode"/> is 0 to create an instance, or
    /// <see cref="ModeGetClassObject"/>.
    /// </summary>
    public byte[] EncodeRemoteActivation(OrpcThis orpcThis, uint mode = 0) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteValue(Uuid, Clsid);

        // pwszObjectName, pObjectStorage.
        e.WriteValue(Unique(WideString), null);
        e.WriteValue(Unique(MInterfacePointer.Ndr), null);
        e.WriteValue(U32, ImpersonationLevelIdentify);
        e.WriteValue(U32, mode);
        e.WriteValue(U32, (uint)Iids.Count);
        e.WriteValue(Unique(Conformant(Uuid)), [.. Iids]);
        e.WriteValue(U16, checked((ushort)ProtocolSequences.Count));
        e.WriteValue(Conformant(U16), [.. ProtocolSequences]);
    });

    /// <summary>
    /// Reads what <see cref="EncodeRemoteActivation"/> writes; the client version is that of the <c>ORPCTHIS</c>.
    /// </summary>
    public static ActivationRequest DecodeRemoteActivation(
        ReadOnlyMemory<byte> stub, out OrpcThis orpcThis, out uint mode)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var clsid = d.ReadValue(Uuid);
        _ = d.ReadValue(Unique(WideString));
        _ = d.ReadValue(Unique(MInterfacePointer.Ndr));
        _ = d.ReadValue(U32);
        mode = d.ReadValue(U32);
        _ = d.ReadValue(U32);
        var iids = CheckIids(d.ReadValue(Unique(Conformant(Uuid))));
        _ = d.ReadValue(U16);
        return new ActivationRequest(clsid, iids, orpcThis.Version, d.ReadValue(Conformant(U16)));
    }

    private static Guid[] CheckIids(Guid[]? iids) =>
        iids is { Length: > 0 } ? iids : throw new WireFormatException("the activation requests no interface");
}

/// <summary>One interface returned by an activation.</summary>
/// <param name="Iid">The interface.</param>
/// <param name="HResult">Whether the object has it.</param>
/// <param name="Reference">The object reference, when it does.</param>
public sealed record ActivatedInterface(Guid Iid, uint HResult, ObjRef? Reference);

/// <summary>An activated object: its exporter and its interfaces.</summary>
public sealed record ActivationResult
{
    public ulong Oxid { get; init; }

    /// <summary>The object exporter's bindings, with endpoints.</summary>
    public DualStringArray OxidBindings { get; init; } = new();

    /// <summary>The IPID of the exporter's <c>IRemUnknown</c>.</summary>
    public Guid RemUnknownIpid { get; init; }

    /// <summary>The minimum authentication level of the exporter.</summary>
    public uint AuthenticationHint { get; init; }

    public ComVersion ServerVersion { get; init; }

    public IReadOnlyList<ActivatedInterface> Interfaces { get; init; } = [];

    /// <summary>The object reference of <paramref name="iid"/>, if the server returned it.</summary>
    public ObjRef? Interface(Guid iid) =>
        Interfaces.FirstOrDefault(i => i.Iid == iid && i.HResult == HResult.Ok)?.Reference;

    /// <summary>The <c>OBJREF_CUSTOM</c> of the activation properties, as a server returns them.</summary>
    public ObjRef.Custom ToObjRef()
    {
        var propsOut = new PropsOutInfo
        {
            InterfaceCount = (uint)Interfaces.Count,
            Iids = [.. Interfaces.Select(i => i.Iid)],
            HResults = [.. Interfaces.Select(i => i.HResult)],
            Interfaces = [.. Interfaces.Select(i => i.Reference is null ? null : new MInterfacePointer(i.Reference))],
        };
        var scmReply = new ScmReplyInfo
        {
            RemoteReply = new RemoteReplyScmInfo
            {
                Oxid = Oxid,
                OxidBindings = OxidBindings,
                RemUnknownIpid = RemUnknownIpid,
                AuthenticationHint = AuthenticationHint,
                ServerVersion = ServerVersion,
            },
        };
        return new ObjRef.Custom(
            DcomId.IidActivationPropertiesOut,
            DcomId.ClsidActivationPropertiesOut,
            ActivationProperties.Encode(
            [
                (DcomId.ClsidPropsOutInfo, TypeSerialization.Serialize(PropsOutInfo.Ndr, propsOut)),
                (DcomId.ClsidScmReplyInfo, TypeSerialization.Serialize(ScmReplyInfo.Ndr, scmReply)),
            ]));
    }

    /// <summary>Reads the activation properties of a server.</summary>
    public static ActivationResult FromObjRef(ObjRef reference)
    {
        ScmReplyInfo? scmReply = null;
        PropsOutInfo? propsOut = null;
        foreach (var (clsid, data) in ActivationProperties.Decode(ActivationProperties.DataOf(reference)))
        {
            if (clsid == DcomId.ClsidScmReplyInfo)
            {
                scmReply = TypeSerialization.Deserialize(ScmReplyInfo.Ndr, data, out _);
            }
            else if (clsid == DcomId.ClsidPropsOutInfo)
            {
                propsOut = TypeSerialization.Deserialize(PropsOutInfo.Ndr, data, out _);
            }
        }

        if (scmReply?.RemoteReply is not { } reply || propsOut is null)
        {
            throw new WireFormatException("activation properties: no ScmReplyInfoData or PropsOutInfo");
        }

        var (iids, hresults, interfaces) = (propsOut.Iids ?? [], propsOut.HResults ?? [], propsOut.Interfaces ?? []);
        if (iids.Length != hresults.Length || iids.Length != interfaces.Length)
        {
            throw new WireFormatException("activation properties: inconsistent interface count");
        }

        return new ActivationResult
        {
            Oxid = reply.Oxid,
            OxidBindings = reply.OxidBindings ?? new DualStringArray(),
            RemUnknownIpid = reply.RemUnknownIpid,
            AuthenticationHint = reply.AuthenticationHint,
            ServerVersion = reply.ServerVersion,
            Interfaces =
            [
                .. iids.Select((iid, i) => new ActivatedInterface(iid, hresults[i], interfaces[i]?.ToObjRef())),
            ],
        };
    }
}

/// <summary>The response of <c>RemoteCreateInstance</c> and <c>RemoteGetClassObject</c>.</summary>
/// <param name="Properties">The activation properties; none when the activation failed.</param>
/// <param name="HResult">The HRESULT of the activation.</param>
public sealed record ActivationResponse(ObjRef? Properties, uint HResult)
{
    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        e.WriteValue(Unique(MInterfacePointer.Ndr), Properties is null ? null : new MInterfacePointer(Properties));
        e.WriteValue(U32, HResult);
    });

    public static ActivationResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        var properties = d.ReadValue(Unique(MInterfacePointer.Ndr));
        return new(properties?.ToObjRef(), d.ReadValue(U32));
    }

    /// <summary>The activated object; throws an <see cref="Connector.RpcException"/> if the activation failed.</summary>
    public ActivationResult GetResult()
    {
        Dcom.HResult.ThrowIfFailed("the activation", HResult);
        return ActivationResult.FromObjRef(
            Properties ?? throw new WireFormatException("the activation returned no properties"));
    }
}

/// <summary>The response of <c>IActivation::RemoteActivation</c>.</summary>
/// <param name="HResult">The HRESULT of the activation.</param>
/// <param name="Result">The activated object, when <paramref name="HResult"/> is a success.</param>
/// <param name="Status">The status of the call.</param>
public sealed record RemoteActivationResponse(uint HResult, ActivationResult? Result, uint Status)
{
    private static readonly NdrType<MInterfacePointer?[]> Pointers = Conformant(Unique(MInterfacePointer.Ndr));

    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        var result = Result ?? new ActivationResult();
        e.WriteValue(U64, result.Oxid);
        e.WriteValue(Unique(DualStringArray.Ndr), Result?.OxidBindings);
        e.WriteValue(Uuid, result.RemUnknownIpid);
        e.WriteValue(U32, result.AuthenticationHint);
        e.WriteValue(ComVersion.Ndr, result.ServerVersion);
        e.WriteValue(U32, HResult);
        e.WriteValue(
            Pointers, [.. result.Interfaces.Select(i => i.Reference is null ? null : new MInterfacePointer(i.Reference))]);
        e.WriteValue(Conformant(U32), [.. result.Interfaces.Select(i => i.HResult)]);
        e.WriteValue(U32, Status);
    });

    /// <param name="iids">The interfaces requested, which the response does not name.</param>
    /// <param name="stub">The stub.</param>
    public static RemoteActivationResponse Decode(IReadOnlyList<Guid> iids, ReadOnlyMemory<byte> stub)
    {
        ArgumentNullException.ThrowIfNull(iids);
        Orpc.DecodeResponse(stub, out var d);
        var result = new ActivationResult
        {
            Oxid = d.ReadValue(U64),
            OxidBindings = d.ReadValue(Unique(DualStringArray.Ndr)) ?? new DualStringArray(),
            RemUnknownIpid = d.ReadValue(Uuid),
            AuthenticationHint = d.ReadValue(U32),
            ServerVersion = d.ReadValue(ComVersion.Ndr),
        };
        var hresult = d.ReadValue(U32);
        var pointers = d.ReadValue(Pointers);
        var hresults = d.ReadValue(Conformant(U32));
        var status = d.ReadValue(U32);
        if (Dcom.HResult.IsFailure(hresult))
        {
            return new(hresult, null, status);
        }

        var interfaces = iids.Select((iid, i) =>
        {
            var result = i < hresults.Length ? hresults[i] : Dcom.HResult.NoInterface;
            var pointer = i < pointers.Length && !Dcom.HResult.IsFailure(result) ? pointers[i] : null;
            return new ActivatedInterface(iid, result, pointer?.ToObjRef());
        });
        return new(hresult, result with { Interfaces = [.. interfaces] }, status);
    }
}
