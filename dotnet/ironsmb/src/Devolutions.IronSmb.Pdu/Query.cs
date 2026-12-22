using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>QUERY_DIRECTORY flags.</summary>
[Flags]
public enum QueryDirectoryFlags : byte
{
    None = 0,
    RestartScans = 0x01,
    ReturnSingleEntry = 0x02,
    IndexSpecified = 0x04,
    Reopen = 0x10,
}

/// <summary>SMB2 QUERY_DIRECTORY Request ([MS-SMB2] 2.2.33).</summary>
public sealed record QueryDirectoryRequest : RequestBody
{
    public const ushort StructureSize = 33;

    public override Command Command => Command.QueryDirectory;

    public override uint PayloadSize => OutputBufferLength;

    public FileInformationClass FileInformationClass { get; init; }

    public QueryDirectoryFlags Flags { get; init; }

    public uint FileIndex { get; init; }

    public FileId FileId { get; init; }

    public uint OutputBufferLength { get; init; }

    /// <summary>Search pattern, such as <c>*</c>.</summary>
    public string Pattern { get; init; } = "";

    internal override void EncodeBody(WireWriter writer)
    {
        var pattern = Utf16.GetBytes(Pattern);
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteByte((byte)FileInformationClass);
        writer.WriteByte((byte)Flags);
        writer.WriteUInt32LittleEndian(FileIndex);
        FileId.Encode(writer);
        writer.WriteUInt16LittleEndian(pattern.Length == 0 ? (ushort)0 : (ushort)(writer.Length + 8));
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(QueryDirectoryRequest), pattern.Length));
        writer.WriteUInt32LittleEndian(OutputBufferLength);
        Body.WriteVariable(writer, pattern);
    }

    internal static QueryDirectoryRequest DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(QueryDirectoryRequest), StructureSize);
        var informationClass = (FileInformationClass)reader.ReadByte();
        var flags = (QueryDirectoryFlags)reader.ReadByte();
        var index = reader.ReadUInt32LittleEndian();
        var fileId = FileId.Decode(ref reader);
        var offset = reader.ReadUInt16LittleEndian();
        var length = reader.ReadUInt16LittleEndian();
        return new QueryDirectoryRequest
        {
            FileInformationClass = informationClass,
            Flags = flags,
            FileIndex = index,
            FileId = fileId,
            OutputBufferLength = reader.ReadUInt32LittleEndian(),
            Pattern = Utf16.GetString(Body.SliceAt(nameof(QueryDirectoryRequest), message, offset, length).Span),
        };
    }
}

/// <summary>Response body shared by QUERY_DIRECTORY, CHANGE_NOTIFY and QUERY_INFO: an output buffer.</summary>
public abstract record OutputBufferResponse : ResponseBody
{
    public const ushort StructureSize = 9;

    public ReadOnlyMemory<byte> Buffer { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(OutputBufferResponse), writer.Length + 6));
        writer.WriteUInt32LittleEndian((uint)Buffer.Length);
        Body.WriteVariable(writer, Buffer.Span);
    }

    internal static ReadOnlyMemory<byte> DecodeBuffer(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(OutputBufferResponse), StructureSize);
        var offset = reader.ReadUInt16LittleEndian();
        return Body.SliceAt(nameof(OutputBufferResponse), message, offset, reader.ReadUInt32LittleEndian());
    }
}

/// <summary>SMB2 QUERY_DIRECTORY Response ([MS-SMB2] 2.2.34).</summary>
public sealed record QueryDirectoryResponse : OutputBufferResponse;

/// <summary>SMB2 CHANGE_NOTIFY Response ([MS-SMB2] 2.2.36).</summary>
public sealed record ChangeNotifyResponse : OutputBufferResponse;

/// <summary>SMB2 QUERY_INFO Response ([MS-SMB2] 2.2.38).</summary>
public sealed record QueryInfoResponse : OutputBufferResponse;

/// <summary>CHANGE_NOTIFY flags.</summary>
[Flags]
public enum ChangeNotifyFlags : ushort
{
    None = 0,
    WatchTree = 0x0001,
}

/// <summary>What changes CHANGE_NOTIFY reports.</summary>
[Flags]
public enum CompletionFilter : uint
{
    None = 0,
    FileName = 0x0000_0001,
    DirName = 0x0000_0002,
    Attributes = 0x0000_0004,
    Size = 0x0000_0008,
    LastWrite = 0x0000_0010,
    LastAccess = 0x0000_0020,
    Creation = 0x0000_0040,
    Ea = 0x0000_0080,
    Security = 0x0000_0100,
    StreamName = 0x0000_0200,
    StreamSize = 0x0000_0400,
    StreamWrite = 0x0000_0800,
    All = 0x0000_0FFF,
}

/// <summary>SMB2 CHANGE_NOTIFY Request ([MS-SMB2] 2.2.35).</summary>
public sealed record ChangeNotifyRequest : RequestBody
{
    public const ushort StructureSize = 32;

    public override Command Command => Command.ChangeNotify;

    public override uint PayloadSize => OutputBufferLength;

    public ChangeNotifyFlags Flags { get; init; }

    public uint OutputBufferLength { get; init; }

    public FileId FileId { get; init; }

    public CompletionFilter CompletionFilter { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian((ushort)Flags);
        writer.WriteUInt32LittleEndian(OutputBufferLength);
        FileId.Encode(writer);
        writer.WriteUInt32LittleEndian((uint)CompletionFilter);
        writer.WriteUInt32LittleEndian(0);
    }

    internal static ChangeNotifyRequest DecodeBody(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(ChangeNotifyRequest), StructureSize);
        return new ChangeNotifyRequest
        {
            Flags = (ChangeNotifyFlags)reader.ReadUInt16LittleEndian(),
            OutputBufferLength = reader.ReadUInt32LittleEndian(),
            FileId = FileId.Decode(ref reader),
            CompletionFilter = (CompletionFilter)reader.ReadUInt32LittleEndian(),
        };
    }
}

/// <summary>SMB2 QUERY_INFO Request ([MS-SMB2] 2.2.37).</summary>
public sealed record QueryInfoRequest : RequestBody
{
    public const ushort StructureSize = 41;

    public override Command Command => Command.QueryInfo;

    public override uint PayloadSize => Math.Max((uint)Input.Length, OutputBufferLength);

    public InfoType InfoType { get; init; }

    /// <summary>
    /// A <see cref="Pdu.FileInformationClass"/> or <see cref="FsInformationClass"/> value, depending on the type.
    /// </summary>
    public byte FileInfoClass { get; init; }

    public uint OutputBufferLength { get; init; }

    public ReadOnlyMemory<byte> Input { get; init; }

    /// <summary>
    /// Security information flags (<c>OWNER_SECURITY_INFORMATION</c>...) for security queries.
    /// </summary>
    public uint AdditionalInformation { get; init; }

    public uint Flags { get; init; }

    public FileId FileId { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteByte((byte)InfoType);
        writer.WriteByte(FileInfoClass);
        writer.WriteUInt32LittleEndian(OutputBufferLength);
        writer.WriteUInt16LittleEndian(Input.IsEmpty ? (ushort)0 : (ushort)(writer.Length + 32));
        writer.WriteUInt16LittleEndian(0);
        writer.WriteUInt32LittleEndian((uint)Input.Length);
        writer.WriteUInt32LittleEndian(AdditionalInformation);
        writer.WriteUInt32LittleEndian(Flags);
        FileId.Encode(writer);
        Body.WriteVariable(writer, Input.Span);
    }

    internal static QueryInfoRequest DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(QueryInfoRequest), StructureSize);
        var infoType = (InfoType)reader.ReadByte();
        var infoClass = reader.ReadByte();
        var outputLength = reader.ReadUInt32LittleEndian();
        var inputOffset = reader.ReadUInt16LittleEndian();
        reader.Skip(2);
        var inputLength = reader.ReadUInt32LittleEndian();
        return new QueryInfoRequest
        {
            InfoType = infoType,
            FileInfoClass = infoClass,
            OutputBufferLength = outputLength,
            Input = Body.SliceAt(nameof(QueryInfoRequest), message, inputOffset, inputLength),
            AdditionalInformation = reader.ReadUInt32LittleEndian(),
            Flags = reader.ReadUInt32LittleEndian(),
            FileId = FileId.Decode(ref reader),
        };
    }
}

/// <summary>SMB2 SET_INFO Request ([MS-SMB2] 2.2.39).</summary>
public sealed record SetInfoRequest : RequestBody
{
    public const ushort StructureSize = 33;

    public override Command Command => Command.SetInfo;

    public override uint PayloadSize => (uint)Buffer.Length;

    public InfoType InfoType { get; init; }

    /// <summary>
    /// A <see cref="Pdu.FileInformationClass"/> or <see cref="FsInformationClass"/> value, depending on the type.
    /// </summary>
    public byte FileInfoClass { get; init; }

    public uint AdditionalInformation { get; init; }

    public FileId FileId { get; init; }

    public ReadOnlyMemory<byte> Buffer { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteByte((byte)InfoType);
        writer.WriteByte(FileInfoClass);
        writer.WriteUInt32LittleEndian((uint)Buffer.Length);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(SetInfoRequest), writer.Length + 24));
        writer.WriteUInt16LittleEndian(0);
        writer.WriteUInt32LittleEndian(AdditionalInformation);
        FileId.Encode(writer);
        Body.WriteVariable(writer, Buffer.Span);
    }

    internal static SetInfoRequest DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(SetInfoRequest), StructureSize);
        var infoType = (InfoType)reader.ReadByte();
        var infoClass = reader.ReadByte();
        var length = reader.ReadUInt32LittleEndian();
        var offset = reader.ReadUInt16LittleEndian();
        reader.Skip(2);
        return new SetInfoRequest
        {
            InfoType = infoType,
            FileInfoClass = infoClass,
            AdditionalInformation = reader.ReadUInt32LittleEndian(),
            FileId = FileId.Decode(ref reader),
            Buffer = Body.SliceAt(nameof(SetInfoRequest), message, offset, length),
        };
    }
}

/// <summary>SMB2 SET_INFO Response ([MS-SMB2] 2.2.40): <c>StructureSize</c> (2) only.</summary>
public sealed record SetInfoResponse : ResponseBody
{
    public const ushort StructureSize = 2;

    internal override void EncodeBody(WireWriter writer) => writer.WriteUInt16LittleEndian(StructureSize);

    internal static SetInfoResponse DecodeBody(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(SetInfoResponse), StructureSize);
        return new SetInfoResponse();
    }
}
