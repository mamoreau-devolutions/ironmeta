using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary>The activation properties BLOB (MS-DCOM 2.2.22): serialized properties, by CLSID.</summary>
internal static class ActivationProperties
{
    /// <summary><c>MSHCTX_DIFFERENTMACHINE</c>, the destination context of a remote activation.</summary>
    private const uint DifferentMachine = 2;

    /// <summary><c>MAX_ACTPROP_LIMIT</c>.</summary>
    private const int MaxProperties = 10;

    public static byte[] DataOf(ObjRef reference) => reference is ObjRef.Custom custom
        ? custom.Data
        : throw new WireFormatException("activation properties: not a custom OBJREF");

    public static byte[] Encode(IReadOnlyList<(Guid Clsid, byte[] Data)> properties)
    {
        var header = new CustomHeader
        {
            DestinationContext = DifferentMachine,
            PropertyCount = (uint)properties.Count,
            Clsids = [.. properties.Select(p => p.Clsid)],
            Sizes = [.. properties.Select(p => (uint)p.Data.Length)],
        };

        // Its size does not depend on its values.
        header.HeaderSize = (uint)TypeSerialization.Serialize(CustomHeader.Ndr, header).Length;
        header.TotalSize = header.HeaderSize + (uint)properties.Sum(p => p.Data.Length);
        var writer = new WireWriter(8 + (int)header.TotalSize);
        writer.WriteUInt32LittleEndian(header.TotalSize);
        writer.WriteUInt32LittleEndian(0);
        writer.WriteBytes(TypeSerialization.Serialize(CustomHeader.Ndr, header));
        foreach (var (_, data) in properties)
        {
            writer.WriteBytes(data);
        }

        return writer.ToArray();
    }

    public static List<(Guid Clsid, ReadOnlyMemory<byte> Data)> Decode(ReadOnlyMemory<byte> blob)
    {
        var reader = new WireReader(blob.Span);
        var totalSize = reader.ReadUInt32LittleEndian();
        reader.Skip(4);
        if (totalSize > reader.Remaining)
        {
            throw new WireFormatException("activation properties: cut short");
        }

        var rest = blob.Slice(reader.Position, (int)totalSize);
        var header = TypeSerialization.Deserialize(CustomHeader.Ndr, rest, out var consumed);
        var (clsids, sizes) = (header.Clsids ?? [], header.Sizes ?? []);
        if (clsids.Length != sizes.Length || clsids.Length > MaxProperties)
        {
            throw new WireFormatException("activation properties: inconsistent property count");
        }

        Take(Math.Max(header.HeaderSize, (uint)consumed));
        return [.. clsids.Zip(sizes, (clsid, size) => (clsid, Take(size)))];

        ReadOnlyMemory<byte> Take(uint size)
        {
            if (size > rest.Length)
            {
                throw new WireFormatException("activation properties: a property is beyond the BLOB");
            }

            var taken = rest[..(int)size];
            rest = rest[(int)size..];
            return taken;
        }
    }
}

/// <summary><c>CustomHeader</c>: the list of the properties of the BLOB and their sizes.</summary>
internal sealed class CustomHeader
{
    public static readonly NdrType<CustomHeader> Ndr = Struct<CustomHeader>()
        .Field(U32, h => h.TotalSize, (h, v) => h.TotalSize = v)
        .Field(U32, h => h.HeaderSize, (h, v) => h.HeaderSize = v)
        .Field(U32, h => h.Reserved, (h, v) => h.Reserved = v)
        .Field(U32, h => h.DestinationContext, (h, v) => h.DestinationContext = v)
        .Field(U32, h => h.PropertyCount, (h, v) => h.PropertyCount = v)
        .Field(Uuid, h => h.ClassInfoClsid, (h, v) => h.ClassInfoClsid = v)
        .Field(Unique(Conformant(Uuid)), h => h.Clsids, (h, v) => h.Clsids = v)
        .Field(Unique(Conformant(U32)), h => h.Sizes, (h, v) => h.Sizes = v)
        .Field(UniqueValue(U32), h => h.ReservedPointer, (h, v) => h.ReservedPointer = v);

    public uint TotalSize { get; set; }

    public uint HeaderSize { get; set; }

    public uint Reserved { get; set; }

    public uint DestinationContext { get; set; }

    public uint PropertyCount { get; set; }

    public Guid ClassInfoClsid { get; set; }

    public Guid[]? Clsids { get; set; }

    public uint[]? Sizes { get; set; }

    public uint? ReservedPointer { get; set; }
}

/// <summary><c>InstantiationInfoData</c>: the class and the interfaces requested.</summary>
internal sealed class InstantiationInfo
{
    public static readonly NdrType<InstantiationInfo> Ndr = Struct<InstantiationInfo>()
        .Field(Uuid, i => i.ClassId, (i, v) => i.ClassId = v)
        .Field(U32, i => i.ClassContext, (i, v) => i.ClassContext = v)
        .Field(U32, i => i.ActivationFlags, (i, v) => i.ActivationFlags = v)
        .Field(I32, i => i.IsSurrogate, (i, v) => i.IsSurrogate = v)
        .Field(U32, i => i.IidCount, (i, v) => i.IidCount = v)
        .Field(U32, i => i.InstanceFlag, (i, v) => i.InstanceFlag = v)
        .Field(Unique(Conformant(Uuid)), i => i.Iids, (i, v) => i.Iids = v)
        .Field(U32, i => i.Size, (i, v) => i.Size = v)
        .Field(ComVersion.Ndr, i => i.ClientVersion, (i, v) => i.ClientVersion = v);

    public Guid ClassId { get; set; }

    public uint ClassContext { get; set; }

    public uint ActivationFlags { get; set; }

    public int IsSurrogate { get; set; }

    public uint IidCount { get; set; }

    public uint InstanceFlag { get; set; }

    public Guid[]? Iids { get; set; }

    /// <summary>The size of this property, serialized.</summary>
    public uint Size { get; set; }

    public ComVersion ClientVersion { get; set; }
}

/// <summary><c>ActivationContextInfoData</c>.</summary>
internal sealed class ActivationContextInfo
{
    public static readonly NdrType<ActivationContextInfo> Ndr = Struct<ActivationContextInfo>()
        .Field(I32, i => i.ClientOk, (i, v) => i.ClientOk = v)
        .Field(I32, i => i.Reserved1, (i, v) => i.Reserved1 = v)
        .Field(U32, i => i.Reserved2, (i, v) => i.Reserved2 = v)
        .Field(U32, i => i.Reserved3, (i, v) => i.Reserved3 = v)
        .Field(Unique(MInterfacePointer.Ndr), i => i.ClientContext, (i, v) => i.ClientContext = v)
        .Field(Unique(MInterfacePointer.Ndr), i => i.PrototypeContext, (i, v) => i.PrototypeContext = v);

    public int ClientOk { get; set; }

    public int Reserved1 { get; set; }

    public uint Reserved2 { get; set; }

    public uint Reserved3 { get; set; }

    public MInterfacePointer? ClientContext { get; set; }

    public MInterfacePointer? PrototypeContext { get; set; }
}

/// <summary><c>LocationInfoData</c>: present, and ignored by the server.</summary>
internal sealed class LocationInfo
{
    public static readonly NdrType<LocationInfo> Ndr = Struct<LocationInfo>()
        .Field(Unique(WideString), i => i.MachineName, (i, v) => i.MachineName = v)
        .Field(U32, i => i.ProcessId, (i, v) => i.ProcessId = v)
        .Field(U32, i => i.ApartmentId, (i, v) => i.ApartmentId = v)
        .Field(U32, i => i.ContextId, (i, v) => i.ContextId = v);

    public string? MachineName { get; set; }

    public uint ProcessId { get; set; }

    public uint ApartmentId { get; set; }

    public uint ContextId { get; set; }
}

/// <summary><c>customREMOTE_REQUEST_SCM_INFO</c>: the protocol sequences the client supports.</summary>
internal sealed class RemoteRequestScmInfo
{
    public static readonly NdrType<RemoteRequestScmInfo> Ndr = Struct<RemoteRequestScmInfo>()
        .Field(U32, i => i.ImpersonationLevel, (i, v) => i.ImpersonationLevel = v)
        .Field(U16, i => i.ProtocolSequenceCount, (i, v) => i.ProtocolSequenceCount = v)
        .Field(Unique(Conformant(U16)), i => i.ProtocolSequences, (i, v) => i.ProtocolSequences = v);

    public uint ImpersonationLevel { get; set; }

    public ushort ProtocolSequenceCount { get; set; }

    public ushort[]? ProtocolSequences { get; set; }
}

/// <summary><c>ScmRequestInfoData</c>.</summary>
internal sealed class ScmRequestInfo
{
    public static readonly NdrType<ScmRequestInfo> Ndr = Struct<ScmRequestInfo>()
        .Field(UniqueValue(U32), i => i.Reserved, (i, v) => i.Reserved = v)
        .Field(Unique(RemoteRequestScmInfo.Ndr), i => i.RemoteRequest, (i, v) => i.RemoteRequest = v);

    public uint? Reserved { get; set; }

    public RemoteRequestScmInfo? RemoteRequest { get; set; }
}

/// <summary><c>customREMOTE_REPLY_SCM_INFO</c>: the object exporter.</summary>
internal sealed class RemoteReplyScmInfo
{
    public static readonly NdrType<RemoteReplyScmInfo> Ndr = Struct<RemoteReplyScmInfo>()
        .Field(U64, i => i.Oxid, (i, v) => i.Oxid = v)
        .Field(Unique(DualStringArray.Ndr), i => i.OxidBindings, (i, v) => i.OxidBindings = v)
        .Field(Uuid, i => i.RemUnknownIpid, (i, v) => i.RemUnknownIpid = v)
        .Field(U32, i => i.AuthenticationHint, (i, v) => i.AuthenticationHint = v)
        .Field(ComVersion.Ndr, i => i.ServerVersion, (i, v) => i.ServerVersion = v);

    public ulong Oxid { get; set; }

    public DualStringArray? OxidBindings { get; set; }

    public Guid RemUnknownIpid { get; set; }

    public uint AuthenticationHint { get; set; }

    public ComVersion ServerVersion { get; set; }
}

/// <summary><c>ScmReplyInfoData</c>.</summary>
internal sealed class ScmReplyInfo
{
    public static readonly NdrType<ScmReplyInfo> Ndr = Struct<ScmReplyInfo>()
        .Field(UniqueValue(U32), i => i.Reserved, (i, v) => i.Reserved = v)
        .Field(Unique(RemoteReplyScmInfo.Ndr), i => i.RemoteReply, (i, v) => i.RemoteReply = v);

    public uint? Reserved { get; set; }

    public RemoteReplyScmInfo? RemoteReply { get; set; }
}

/// <summary><c>PropsOutInfo</c>: the interfaces returned.</summary>
internal sealed class PropsOutInfo
{
    public static readonly NdrType<PropsOutInfo> Ndr = Struct<PropsOutInfo>()
        .Field(U32, i => i.InterfaceCount, (i, v) => i.InterfaceCount = v)
        .Field(Unique(Conformant(Uuid)), i => i.Iids, (i, v) => i.Iids = v)
        .Field(Unique(Conformant(U32)), i => i.HResults, (i, v) => i.HResults = v)
        .Field(Unique(Conformant(Unique(MInterfacePointer.Ndr))), i => i.Interfaces, (i, v) => i.Interfaces = v);

    public uint InterfaceCount { get; set; }

    public Guid[]? Iids { get; set; }

    public uint[]? HResults { get; set; }

    public MInterfacePointer?[]? Interfaces { get; set; }
}
