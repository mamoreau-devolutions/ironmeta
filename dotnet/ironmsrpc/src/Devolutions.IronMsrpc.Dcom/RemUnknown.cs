using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary>
/// The operations of <c>IRemUnknown</c> (MS-DCOM 3.1.1.5.6), reference counting and <c>QueryInterface</c> on remote objects:
/// ORPC calls on the exporter's <c>IRemUnknown</c> IPID.
/// </summary>
public static class RemUnknownOpnum
{
    public const ushort QueryInterface = 3;
    public const ushort AddRef = 4;
    public const ushort Release = 5;

    /// <summary><c>IRemUnknown2::RemQueryInterface2</c>.</summary>
    public const ushort QueryInterface2 = 6;
}

/// <summary><c>RemQueryInterface</c>: references to other interfaces of the object behind an interface.</summary>
/// <param name="Ipid">The interface pointer whose object is queried.</param>
/// <param name="References">The public references wanted on each new interface pointer.</param>
/// <param name="Iids">The interfaces wanted.</param>
public sealed record RemQueryInterfaceRequest(Guid Ipid, uint References, IReadOnlyList<Guid> Iids)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteValue(Uuid, Ipid);
        e.WriteValue(U32, References);
        e.WriteValue(U16, checked((ushort)Iids.Count));
        e.WriteValue(Conformant(Uuid), [.. Iids]);
    });

    public static RemQueryInterfaceRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        var ipid = d.ReadValue(Uuid);
        var references = d.ReadValue(U32);
        _ = d.ReadValue(U16);
        return new(ipid, references, d.ReadValue(Conformant(Uuid)));
    }
}

/// <summary>The response of <c>RemQueryInterface</c>, with a result for each interface.</summary>
public sealed record RemQueryInterfaceResponse(IReadOnlyList<RemQiResult> Results, uint HResult)
{
    private static readonly NdrType<RemQiResult[]?> ResultsNdr = Unique(Conformant(RemQiResult.Ndr));

    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        e.WriteValue(ResultsNdr, Results.Count == 0 ? null : [.. Results]);
        e.WriteValue(U32, HResult);
    });

    public static RemQueryInterfaceResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        return new(d.ReadValue(ResultsNdr) ?? [], d.ReadValue(U32));
    }
}

/// <summary>The request of <c>RemAddRef</c> and <c>RemRelease</c>: the references to add or release.</summary>
public sealed record RemReferencesRequest(IReadOnlyList<RemInterfaceRef> References)
{
    public byte[] Encode(OrpcThis orpcThis) => Orpc.EncodeRequest(orpcThis, e =>
    {
        e.WriteValue(U16, checked((ushort)References.Count));
        e.WriteValue(Conformant(RemInterfaceRef.Ndr), [.. References]);
    });

    public static RemReferencesRequest Decode(ReadOnlyMemory<byte> stub, out OrpcThis orpcThis)
    {
        orpcThis = Orpc.DecodeRequest(stub, out var d);
        _ = d.ReadValue(U16);
        return new(d.ReadValue(Conformant(RemInterfaceRef.Ndr)));
    }
}

/// <summary>The response of <c>RemAddRef</c>, with an HRESULT for each reference.</summary>
public sealed record RemAddRefResponse(IReadOnlyList<uint> Results, uint HResult)
{
    public byte[] Encode() => Orpc.EncodeResponse(e =>
    {
        e.WriteValue(Conformant(U32), [.. Results]);
        e.WriteValue(U32, HResult);
    });

    public static RemAddRefResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        return new(d.ReadValue(Conformant(U32)), d.ReadValue(U32));
    }
}

/// <summary>The response of <c>RemRelease</c>.</summary>
public sealed record RemReleaseResponse(uint HResult)
{
    public byte[] Encode() => Orpc.EncodeResponse(e => e.WriteValue(U32, HResult));

    public static RemReleaseResponse Decode(ReadOnlyMemory<byte> stub)
    {
        Orpc.DecodeResponse(stub, out var d);
        return new(d.ReadValue(U32));
    }
}
