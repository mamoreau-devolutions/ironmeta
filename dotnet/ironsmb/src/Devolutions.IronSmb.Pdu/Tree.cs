using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>SMB2 TREE_CONNECT Request ([MS-SMB2] 2.2.9).</summary>
public sealed record TreeConnectRequest : RequestBody
{
    public const ushort StructureSize = 9;

    public override Command Command => Command.TreeConnect;

    /// <summary><c>Flags</c> (3.1.1) or <c>Reserved</c>.</summary>
    public ushort Flags { get; init; }

    /// <summary>UNC path of the share, such as <c>\\server\share</c>.</summary>
    public string Path { get; init; } = "";

    internal override void EncodeBody(WireWriter writer)
    {
        var path = Utf16.GetBytes(Path);
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian(Flags);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(TreeConnectRequest), writer.Length + 4));
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(TreeConnectRequest), path.Length));
        Body.WriteVariable(writer, path);
    }

    internal static TreeConnectRequest DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(TreeConnectRequest), StructureSize);
        var flags = reader.ReadUInt16LittleEndian();
        var offset = reader.ReadUInt16LittleEndian();
        var length = reader.ReadUInt16LittleEndian();
        return new TreeConnectRequest
        {
            Flags = flags,
            Path = Utf16.GetString(Body.SliceAt(nameof(TreeConnectRequest), message, offset, length).Span),
        };
    }
}

/// <summary>Type of a share.</summary>
public enum ShareType : byte
{
    Disk = 0x01,
    Pipe = 0x02,
    Print = 0x03,
}

/// <summary><c>ShareFlags</c> of TREE_CONNECT responses. No caching flag means manual caching.</summary>
[Flags]
public enum ShareFlags : uint
{
    None = 0,
    Dfs = 0x0000_0001,
    DfsRoot = 0x0000_0002,
    AutoCaching = 0x0000_0010,
    VdoCaching = 0x0000_0020,
    NoCaching = 0x0000_0030,
    RestrictExclusiveOpens = 0x0000_0100,
    ForceSharedDelete = 0x0000_0200,
    AllowNamespaceCaching = 0x0000_0400,
    AccessBasedDirectoryEnum = 0x0000_0800,
    ForceLevelIIOplock = 0x0000_1000,
    EnableHashV1 = 0x0000_2000,
    EnableHashV2 = 0x0000_4000,
    EncryptData = 0x0000_8000,
    IdentityRemoting = 0x0004_0000,
    CompressData = 0x0010_0000,
    IsolatedTransport = 0x0020_0000,
}

/// <summary><c>Capabilities</c> of TREE_CONNECT responses.</summary>
[Flags]
public enum ShareCapabilities : uint
{
    None = 0,
    Dfs = 0x0000_0008,
    ContinuousAvailability = 0x0000_0010,
    Scaleout = 0x0000_0020,
    Cluster = 0x0000_0040,
    Asymmetric = 0x0000_0080,
    RedirectToOwner = 0x0000_0100,
}

/// <summary>SMB2 TREE_CONNECT Response ([MS-SMB2] 2.2.10).</summary>
public sealed record TreeConnectResponse : ResponseBody
{
    public const ushort StructureSize = 16;

    public ShareType ShareType { get; init; } = ShareType.Disk;

    public ShareFlags ShareFlags { get; init; }

    public ShareCapabilities Capabilities { get; init; }

    public AccessMask MaximalAccess { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteByte((byte)ShareType);
        writer.WriteByte(0);
        writer.WriteUInt32LittleEndian((uint)ShareFlags);
        writer.WriteUInt32LittleEndian((uint)Capabilities);
        writer.WriteUInt32LittleEndian((uint)MaximalAccess);
    }

    internal static TreeConnectResponse DecodeBody(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(TreeConnectResponse), StructureSize);
        var type = (ShareType)reader.ReadByte();
        reader.Skip(1);
        return new TreeConnectResponse
        {
            ShareType = type,
            ShareFlags = (ShareFlags)reader.ReadUInt32LittleEndian(),
            Capabilities = (ShareCapabilities)reader.ReadUInt32LittleEndian(),
            MaximalAccess = (AccessMask)reader.ReadUInt32LittleEndian(),
        };
    }
}

/// <summary>SMB2 TREE_DISCONNECT Request ([MS-SMB2] 2.2.11).</summary>
public sealed record TreeDisconnectRequest : RequestBody
{
    public override Command Command => Command.TreeDisconnect;

    internal override void EncodeBody(WireWriter writer) => EmptyBody.Encode(writer);
}

/// <summary>SMB2 TREE_DISCONNECT Response ([MS-SMB2] 2.2.12).</summary>
public sealed record TreeDisconnectResponse : ResponseBody
{
    internal override void EncodeBody(WireWriter writer) => EmptyBody.Encode(writer);
}
