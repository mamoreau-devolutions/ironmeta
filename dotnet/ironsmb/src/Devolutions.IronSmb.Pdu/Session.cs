using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>SESSION_SETUP request flags.</summary>
[Flags]
public enum SessionSetupFlags : byte
{
    None = 0,
    Binding = 0x01,
}

/// <summary>SESSION_SETUP response flags.</summary>
[Flags]
public enum SessionFlags : ushort
{
    None = 0,
    IsGuest = 0x0001,
    IsNull = 0x0002,
    EncryptData = 0x0004,
}

/// <summary>SMB2 SESSION_SETUP Request ([MS-SMB2] 2.2.5).</summary>
public sealed record SessionSetupRequest : RequestBody
{
    public const ushort StructureSize = 25;

    public override Command Command => Command.SessionSetup;

    public SessionSetupFlags Flags { get; init; }

    /// <summary>Only the low byte is sent.</summary>
    public SecurityMode SecurityMode { get; init; }

    public Capabilities Capabilities { get; init; }

    public uint Channel { get; init; }

    public ulong PreviousSessionId { get; init; }

    /// <summary>GSS token.</summary>
    public ReadOnlyMemory<byte> SecurityBuffer { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteByte((byte)Flags);
        writer.WriteByte((byte)SecurityMode);
        writer.WriteUInt32LittleEndian((uint)Capabilities);
        writer.WriteUInt32LittleEndian(Channel);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(SessionSetupRequest), writer.Length + 12));
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(SessionSetupRequest), SecurityBuffer.Length));
        writer.WriteUInt64LittleEndian(PreviousSessionId);
        Body.WriteVariable(writer, SecurityBuffer.Span);
    }

    internal static SessionSetupRequest DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(SessionSetupRequest), StructureSize);
        var flags = (SessionSetupFlags)reader.ReadByte();
        var mode = (SecurityMode)reader.ReadByte();
        var capabilities = (Capabilities)reader.ReadUInt32LittleEndian();
        var channel = reader.ReadUInt32LittleEndian();
        var offset = reader.ReadUInt16LittleEndian();
        var length = reader.ReadUInt16LittleEndian();
        return new SessionSetupRequest
        {
            Flags = flags,
            SecurityMode = mode,
            Capabilities = capabilities,
            Channel = channel,
            PreviousSessionId = reader.ReadUInt64LittleEndian(),
            SecurityBuffer = Body.SliceAt(nameof(SessionSetupRequest), message, offset, length),
        };
    }
}

/// <summary>SMB2 SESSION_SETUP Response ([MS-SMB2] 2.2.6).</summary>
public sealed record SessionSetupResponse : ResponseBody
{
    public const ushort StructureSize = 9;

    public SessionFlags SessionFlags { get; init; }

    /// <summary>GSS token.</summary>
    public ReadOnlyMemory<byte> SecurityBuffer { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian((ushort)SessionFlags);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(SessionSetupResponse), writer.Length + 4));
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(SessionSetupResponse), SecurityBuffer.Length));
        Body.WriteVariable(writer, SecurityBuffer.Span);
    }

    internal static SessionSetupResponse DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(SessionSetupResponse), StructureSize);
        var flags = (SessionFlags)reader.ReadUInt16LittleEndian();
        var offset = reader.ReadUInt16LittleEndian();
        var length = reader.ReadUInt16LittleEndian();
        return new SessionSetupResponse
        {
            SessionFlags = flags,
            SecurityBuffer = Body.SliceAt(nameof(SessionSetupResponse), message, offset, length),
        };
    }
}

/// <summary>
/// Bodies made of <c>StructureSize</c> (4) and a reserved field: LOGOFF, TREE_DISCONNECT, ECHO, CANCEL, FLUSH response
/// and LOCK response.
/// </summary>
internal static class EmptyBody
{
    public const ushort StructureSize = 4;

    public static void Encode(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian(0);
    }

    /// <summary>Some servers omit the reserved field: it is not read.</summary>
    public static T Decode<T>(ref WireReader reader)
        where T : new()
    {
        Body.ReadStructureSize(ref reader, typeof(T).Name, StructureSize);
        return new T();
    }
}

/// <summary>SMB2 LOGOFF Request ([MS-SMB2] 2.2.7).</summary>
public sealed record LogoffRequest : RequestBody
{
    public override Command Command => Command.Logoff;

    internal override void EncodeBody(WireWriter writer) => EmptyBody.Encode(writer);
}

/// <summary>SMB2 LOGOFF Response ([MS-SMB2] 2.2.8).</summary>
public sealed record LogoffResponse : ResponseBody
{
    internal override void EncodeBody(WireWriter writer) => EmptyBody.Encode(writer);
}

/// <summary>SMB2 ECHO Request ([MS-SMB2] 2.2.28).</summary>
public sealed record EchoRequest : RequestBody
{
    public override Command Command => Command.Echo;

    internal override void EncodeBody(WireWriter writer) => EmptyBody.Encode(writer);
}

/// <summary>SMB2 ECHO Response ([MS-SMB2] 2.2.29).</summary>
public sealed record EchoResponse : ResponseBody
{
    internal override void EncodeBody(WireWriter writer) => EmptyBody.Encode(writer);
}

/// <summary>SMB2 CANCEL Request ([MS-SMB2] 2.2.30), which has no response.</summary>
public sealed record CancelRequest : RequestBody
{
    public override Command Command => Command.Cancel;

    internal override void EncodeBody(WireWriter writer) => EmptyBody.Encode(writer);
}
