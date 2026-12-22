using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary><c>COMVERSION</c>.</summary>
public readonly record struct ComVersion(ushort Major, ushort Minor)
{
    public static readonly NdrType<ComVersion> Ndr = Map<ComVersion, ushort[]>(
        Fixed(U16, 2), v => [v.Major, v.Minor], w => new ComVersion(w[0], w[1]));

    public override string ToString() => $"{Major}.{Minor}";
}

/// <summary><c>ORPC_EXTENT</c>: out-of-band data identified by a GUID.</summary>
public sealed class OrpcExtent
{
    public static readonly NdrType<OrpcExtent> Ndr = Struct<OrpcExtent>()
        .Field(Uuid, e => e.Id, (e, v) => e.Id = v)
        .Field(U32, e => e.Size, (e, v) => e.Size = v)
        .Field(ConformantBytes, e => e.Data, (e, v) => e.Data = v);

    public OrpcExtent()
    {
    }

    public OrpcExtent(Guid id, ReadOnlySpan<byte> payload)
    {
        Id = id;
        Size = (uint)payload.Length;
        Data = new byte[(payload.Length + 7) & ~7];
        payload.CopyTo(Data);
    }

    public Guid Id { get; set; }

    /// <summary>The size of the data without its padding.</summary>
    public uint Size { get; set; }

    /// <summary>The data, padded to a multiple of 8 bytes.</summary>
    public byte[] Data { get; set; } = [];

    /// <summary>The data without its padding.</summary>
    public ReadOnlyMemory<byte> Payload => Data.AsMemory(0, (int)Math.Min(Size, (uint)Data.Length));
}

/// <summary><c>ORPC_EXTENT_ARRAY</c>.</summary>
public sealed class OrpcExtentArray
{
    public static readonly NdrType<OrpcExtentArray> Ndr = Struct<OrpcExtentArray>()
        .Field(U32, a => a.Size, (a, v) => a.Size = v)
        .Field(U32, a => a.Reserved, (a, v) => a.Reserved = v)
        .Field(Unique(Conformant(Unique(OrpcExtent.Ndr))), a => a.Entries, (a, v) => a.Entries = v);

    public OrpcExtentArray()
    {
    }

    public OrpcExtentArray(params OrpcExtent[] extents)
    {
        ArgumentNullException.ThrowIfNull(extents);
        Size = (uint)extents.Length;
        var entries = new OrpcExtent?[(extents.Length + 1) & ~1];
        extents.CopyTo(entries, 0);
        Entries = entries;
    }

    /// <summary>The number of non-null extents.</summary>
    public uint Size { get; set; }

    public uint Reserved { get; set; }

    /// <summary>The extents, with a null one to make their number even.</summary>
    public OrpcExtent?[]? Entries { get; set; }

    /// <summary>The extents that are present.</summary>
    public IEnumerable<OrpcExtent> Extents => (Entries ?? []).OfType<OrpcExtent>();
}

/// <summary><c>ORPCTHIS</c>: the implicit first argument of an ORPC request, and the first one of activation calls.</summary>
public sealed class OrpcThis
{
    public static readonly NdrType<OrpcThis> Ndr = Struct<OrpcThis>()
        .Field(ComVersion.Ndr, t => t.Version, (t, v) => t.Version = v)
        .Field(U32, t => t.Flags, (t, v) => t.Flags = v)
        .Field(U32, t => t.Reserved1, (t, v) => t.Reserved1 = v)
        .Field(Uuid, t => t.CausalityId, (t, v) => t.CausalityId = v)
        .Field(Unique(OrpcExtentArray.Ndr), t => t.Extensions, (t, v) => t.Extensions = v);

    public ComVersion Version { get; set; } = DcomId.ClientVersion;

    public uint Flags { get; set; }

    public uint Reserved1 { get; set; }

    /// <summary>The same for all the calls that one logical operation makes; new by default.</summary>
    public Guid CausalityId { get; set; } = Guid.NewGuid();

    public OrpcExtentArray? Extensions { get; set; }
}

/// <summary><c>ORPCTHAT</c>: the implicit first result of an ORPC response.</summary>
public sealed class OrpcThat
{
    public static readonly NdrType<OrpcThat> Ndr = Struct<OrpcThat>()
        .Field(U32, t => t.Flags, (t, v) => t.Flags = v)
        .Field(Unique(OrpcExtentArray.Ndr), t => t.Extensions, (t, v) => t.Extensions = v);

    public uint Flags { get; set; }

    public OrpcExtentArray? Extensions { get; set; }
}

/// <summary><c>MInterfacePointer</c>: an NDR envelope around an <see cref="ObjRef"/>.</summary>
public sealed class MInterfacePointer
{
    public static readonly NdrType<MInterfacePointer> Ndr = Struct<MInterfacePointer>()
        .Field(U32, p => p.Size, (p, v) => p.Size = v)
        .Field(ConformantBytes, p => p.Data, (p, v) => p.Data = v);

    public MInterfacePointer()
    {
    }

    public MInterfacePointer(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        Size = (uint)data.Length;
        Data = data;
    }

    public MInterfacePointer(ObjRef reference)
        : this((reference ?? throw new ArgumentNullException(nameof(reference))).Encode())
    {
    }

    public uint Size { get; set; }

    public byte[] Data { get; set; } = [];

    /// <summary>Decodes the object reference inside.</summary>
    public ObjRef ToObjRef() => ObjRef.Decode(Data);
}

/// <summary><c>STDOBJREF</c>: a standard object reference.</summary>
public sealed record StdObjRef
{
    /// <summary><c>SORF_NOPING</c>: the client is asked not to ping the object.</summary>
    public const uint NoPing = 0x1000;

    public static readonly NdrType<StdObjRef> Ndr = Struct<StdObjRef>()
        .Field(U32, r => r.Flags, (r, v) => r.Flags = v)
        .Field(U32, r => r.PublicReferences, (r, v) => r.PublicReferences = v)
        .Field(U64, r => r.Oxid, (r, v) => r.Oxid = v)
        .Field(U64, r => r.Oid, (r, v) => r.Oid = v)
        .Field(Uuid, r => r.Ipid, (r, v) => r.Ipid = v);

    public uint Flags { get; set; }

    public uint PublicReferences { get; set; }

    /// <summary>The object exporter.</summary>
    public ulong Oxid { get; set; }

    /// <summary>The object.</summary>
    public ulong Oid { get; set; }

    /// <summary>The interface on the object.</summary>
    public Guid Ipid { get; set; }

    /// <summary>Whether the client keeps the object alive with pings (MS-DCOM 3.2.6.1).</summary>
    public bool IsPinged => (Flags & NoPing) == 0;
}

/// <summary><c>REMQIRESULT</c>: the result of <c>RemQueryInterface</c> for one IID.</summary>
public sealed record RemQiResult
{
    public static readonly NdrType<RemQiResult> Ndr = Struct<RemQiResult>()
        .Field(U32, r => r.HResult, (r, v) => r.HResult = v)
        .Field(StdObjRef.Ndr, r => r.Reference, (r, v) => r.Reference = v);

    public uint HResult { get; set; }

    public StdObjRef Reference { get; set; } = new();
}

/// <summary><c>REMINTERFACEREF</c>: references to add to or release from an interface.</summary>
public sealed record RemInterfaceRef
{
    public static readonly NdrType<RemInterfaceRef> Ndr = Struct<RemInterfaceRef>()
        .Field(Uuid, r => r.Ipid, (r, v) => r.Ipid = v)
        .Field(U32, r => r.PublicReferences, (r, v) => r.PublicReferences = v)
        .Field(U32, r => r.PrivateReferences, (r, v) => r.PrivateReferences = v);

    public Guid Ipid { get; set; }

    public uint PublicReferences { get; set; }

    public uint PrivateReferences { get; set; }
}
