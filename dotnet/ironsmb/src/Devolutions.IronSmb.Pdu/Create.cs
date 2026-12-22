using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>An SMB2 file handle.</summary>
public readonly record struct FileId(ulong Persistent, ulong Volatile)
{
    /// <summary>The handle of the previous operation in a related compound chain.</summary>
    public static FileId Related => new(ulong.MaxValue, ulong.MaxValue);

    public void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteUInt64LittleEndian(Persistent);
        writer.WriteUInt64LittleEndian(Volatile);
    }

    public static FileId Decode(ref WireReader reader) =>
        new(reader.ReadUInt64LittleEndian(), reader.ReadUInt64LittleEndian());

    public override string ToString() => $"FileId({Persistent:x16}:{Volatile:x16})";
}

/// <summary>
/// A create context: a named blob attached to CREATE requests and responses ([MS-SMB2] 2.2.13.2).
/// </summary>
public sealed record CreateContext
{
    public CreateContext(ReadOnlyMemory<byte> name, ReadOnlyMemory<byte> data)
    {
        Name = name;
        Data = data;
    }

    public CreateContext(ReadOnlySpan<byte> name, ReadOnlyMemory<byte> data)
        : this(new ReadOnlyMemory<byte>(name.ToArray()), data)
    {
    }

    /// <summary>Query maximal access (<c>SMB2_CREATE_QUERY_MAXIMAL_ACCESS_REQUEST</c>).</summary>
    public static ReadOnlySpan<byte> QueryMaximalAccess => "MxAc"u8;

    /// <summary>Query the on-disk file id (<c>SMB2_CREATE_QUERY_ON_DISK_ID</c>).</summary>
    public static ReadOnlySpan<byte> QueryOnDiskId => "QFid"u8;

    /// <summary>Durable handle request (<c>SMB2_CREATE_DURABLE_HANDLE_REQUEST</c>).</summary>
    public static ReadOnlySpan<byte> DurableHandleRequest => "DHnQ"u8;

    /// <summary>Durable handle reconnect (<c>SMB2_CREATE_DURABLE_HANDLE_RECONNECT</c>).</summary>
    public static ReadOnlySpan<byte> DurableHandleReconnect => "DHnC"u8;

    /// <summary>Durable handle request, version 2 (SMB 3.x).</summary>
    public static ReadOnlySpan<byte> DurableHandleRequestV2 => "DH2Q"u8;

    /// <summary>Durable handle reconnect, version 2 (SMB 3.x).</summary>
    public static ReadOnlySpan<byte> DurableHandleReconnectV2 => "DH2C"u8;

    /// <summary>Lease request (<c>SMB2_CREATE_REQUEST_LEASE</c>).</summary>
    public static ReadOnlySpan<byte> RequestLease => "RqLs"u8;

    /// <summary>Timewarp token (<c>SMB2_CREATE_TIMEWARP_TOKEN</c>).</summary>
    public static ReadOnlySpan<byte> TimewarpToken => "TWrp"u8;

    /// <summary>Usually a 4-byte ASCII tag such as <c>MxAc</c> or <c>QFid</c>, or a 16-byte GUID.</summary>
    public ReadOnlyMemory<byte> Name { get; }

    public ReadOnlyMemory<byte> Data { get; }

    /// <summary>Finds a create context by name.</summary>
    public static CreateContext? Find(IReadOnlyList<CreateContext> contexts, ReadOnlySpan<byte> name)
    {
        ArgumentNullException.ThrowIfNull(contexts);
        foreach (var context in contexts)
        {
            if (context.Name.Span.SequenceEqual(name))
            {
                return context;
            }
        }

        return null;
    }

    internal static void EncodeList(IReadOnlyList<CreateContext> contexts, WireWriter writer)
    {
        const int nameOffset = 16;
        for (var i = 0; i < contexts.Count; i++)
        {
            var context = contexts[i];
            var start = writer.Length;
            var dataOffset = context.Data.IsEmpty ? 0 : Body.AlignUp(nameOffset + context.Name.Length, 8);
            writer.WriteUInt32LittleEndian(0); // Next
            writer.WriteUInt16LittleEndian(nameOffset);
            writer.WriteUInt16LittleEndian(Body.UInt16(nameof(CreateContext), context.Name.Length));
            writer.WriteUInt16LittleEndian(0);
            writer.WriteUInt16LittleEndian(Body.UInt16(nameof(CreateContext), dataOffset));
            writer.WriteUInt32LittleEndian((uint)context.Data.Length);
            writer.WriteBytes(context.Name.Span);
            if (!context.Data.IsEmpty)
            {
                writer.WriteZeros(start + dataOffset - writer.Length);
                writer.WriteBytes(context.Data.Span);
            }

            if (i + 1 < contexts.Count)
            {
                var next = Body.AlignUp(writer.Length - start, 8);
                writer.WriteZeros(start + next - writer.Length);
                Body.PatchUInt32(writer, start, (uint)next);
            }
        }
    }

    internal static CreateContext[] DecodeList(ReadOnlyMemory<byte> buffer)
    {
        var contexts = new List<CreateContext>();
        while (!buffer.IsEmpty)
        {
            var next = new WireReader(buffer.Span).ReadUInt32LittleEndian();
            if (next > buffer.Length)
            {
                throw Body.Invalid(nameof(CreateContext), "Next", "past the end of the contexts");
            }

            // An entry ends where the next begins: entries cannot overlap (which would make decoding quadratic).
            var entry = next == 0 ? buffer : buffer[..(int)next];
            var reader = new WireReader(entry.Span);
            reader.Skip(4);
            var nameOffset = reader.ReadUInt16LittleEndian();
            var nameLength = reader.ReadUInt16LittleEndian();
            reader.Skip(2);
            var dataOffset = reader.ReadUInt16LittleEndian();
            var dataLength = reader.ReadUInt32LittleEndian();
            contexts.Add(new CreateContext(
                Body.SliceAt(nameof(CreateContext), entry, nameOffset, nameLength),
                Body.SliceAt(nameof(CreateContext), entry, dataOffset, dataLength)));
            if (next == 0)
            {
                break;
            }

            if (next < 16 || next % 8 != 0)
            {
                throw Body.Invalid(nameof(CreateContext), "Next", "not an aligned offset past this context");
            }

            buffer = buffer[(int)next..];
        }

        return [.. contexts];
    }
}

/// <summary>SMB2 CREATE Request ([MS-SMB2] 2.2.13).</summary>
public sealed record CreateRequest : RequestBody
{
    public const ushort StructureSize = 57;

    public override Command Command => Command.Create;

    public OplockLevel RequestedOplockLevel { get; init; }

    public ImpersonationLevel ImpersonationLevel { get; init; } = ImpersonationLevel.Impersonation;

    public AccessMask DesiredAccess { get; init; }

    public FileAttributes FileAttributes { get; init; }

    public ShareAccess ShareAccess { get; init; }

    public CreateDisposition CreateDisposition { get; init; } = CreateDisposition.Open;

    public CreateOptions CreateOptions { get; init; }

    /// <summary>
    /// Path relative to the share, with backslashes and no leading separator. Empty for the share root.
    /// </summary>
    public string Name { get; init; } = "";

    public IReadOnlyList<CreateContext> Contexts { get; init; } = [];

    internal override void EncodeBody(WireWriter writer)
    {
        var name = Utf16.GetBytes(Name);
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteByte(0); // SecurityFlags
        writer.WriteByte((byte)RequestedOplockLevel);
        writer.WriteUInt32LittleEndian((uint)ImpersonationLevel);
        writer.WriteUInt64LittleEndian(0); // SmbCreateFlags
        writer.WriteUInt64LittleEndian(0); // Reserved
        writer.WriteUInt32LittleEndian((uint)DesiredAccess);
        writer.WriteUInt32LittleEndian((uint)FileAttributes);
        writer.WriteUInt32LittleEndian((uint)ShareAccess);
        writer.WriteUInt32LittleEndian((uint)CreateDisposition);
        writer.WriteUInt32LittleEndian((uint)CreateOptions);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(CreateRequest), writer.Length + 12));
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(CreateRequest), name.Length));
        var contextsAt = writer.Length;
        writer.WriteUInt64LittleEndian(0);
        Body.WriteVariable(writer, name);
        if (Contexts.Count > 0)
        {
            Body.Align(writer, 8);
            var start = writer.Length;
            CreateContext.EncodeList(Contexts, writer);
            Body.PatchUInt32(writer, contextsAt, (uint)start);
            Body.PatchUInt32(writer, contextsAt + 4, (uint)(writer.Length - start));
        }
    }

    internal static CreateRequest DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(CreateRequest), StructureSize);
        reader.Skip(1);
        var oplock = (OplockLevel)reader.ReadByte();
        var impersonation = (ImpersonationLevel)reader.ReadUInt32LittleEndian();
        reader.Skip(16);
        var request = new CreateRequest
        {
            RequestedOplockLevel = oplock,
            ImpersonationLevel = impersonation,
            DesiredAccess = (AccessMask)reader.ReadUInt32LittleEndian(),
            FileAttributes = (FileAttributes)reader.ReadUInt32LittleEndian(),
            ShareAccess = (ShareAccess)reader.ReadUInt32LittleEndian(),
            CreateDisposition = (CreateDisposition)reader.ReadUInt32LittleEndian(),
            CreateOptions = (CreateOptions)reader.ReadUInt32LittleEndian(),
        };
        var nameOffset = reader.ReadUInt16LittleEndian();
        var nameLength = reader.ReadUInt16LittleEndian();
        var contextsOffset = reader.ReadUInt32LittleEndian();
        var contextsLength = reader.ReadUInt32LittleEndian();
        return request with
        {
            Name = Utf16.GetString(Body.SliceAt(nameof(CreateRequest), message, nameOffset, nameLength).Span),
            Contexts = CreateContext.DecodeList(
                Body.SliceAt(nameof(CreateRequest), message, contextsOffset, contextsLength)),
        };
    }
}

/// <summary>CREATE response flags.</summary>
[Flags]
public enum CreateResponseFlags : byte
{
    None = 0,
    ReparsePoint = 0x01,
}

/// <summary>SMB2 CREATE Response ([MS-SMB2] 2.2.14).</summary>
public sealed record CreateResponse : ResponseBody
{
    public const ushort StructureSize = 89;

    public OplockLevel OplockLevel { get; init; }

    public CreateResponseFlags Flags { get; init; }

    public CreateAction CreateAction { get; init; }

    public FileTime CreationTime { get; init; }

    public FileTime LastAccessTime { get; init; }

    public FileTime LastWriteTime { get; init; }

    public FileTime ChangeTime { get; init; }

    public ulong AllocationSize { get; init; }

    public ulong EndOfFile { get; init; }

    public FileAttributes FileAttributes { get; init; }

    public FileId FileId { get; init; }

    public IReadOnlyList<CreateContext> Contexts { get; init; } = [];

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteByte((byte)OplockLevel);
        writer.WriteByte((byte)Flags);
        writer.WriteUInt32LittleEndian((uint)CreateAction);
        writer.WriteUInt64LittleEndian(CreationTime.Value);
        writer.WriteUInt64LittleEndian(LastAccessTime.Value);
        writer.WriteUInt64LittleEndian(LastWriteTime.Value);
        writer.WriteUInt64LittleEndian(ChangeTime.Value);
        writer.WriteUInt64LittleEndian(AllocationSize);
        writer.WriteUInt64LittleEndian(EndOfFile);
        writer.WriteUInt32LittleEndian((uint)FileAttributes);
        writer.WriteUInt32LittleEndian(0);
        FileId.Encode(writer);
        var contextsAt = writer.Length;
        writer.WriteUInt64LittleEndian(0);
        if (Contexts.Count == 0)
        {
            writer.WriteByte(0);
            return;
        }

        var start = writer.Length;
        CreateContext.EncodeList(Contexts, writer);
        Body.PatchUInt32(writer, contextsAt, (uint)start);
        Body.PatchUInt32(writer, contextsAt + 4, (uint)(writer.Length - start));
    }

    internal static CreateResponse DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(CreateResponse), StructureSize);
        var response = new CreateResponse
        {
            OplockLevel = (OplockLevel)reader.ReadByte(),
            Flags = (CreateResponseFlags)reader.ReadByte(),
            CreateAction = (CreateAction)reader.ReadUInt32LittleEndian(),
            CreationTime = new FileTime(reader.ReadUInt64LittleEndian()),
            LastAccessTime = new FileTime(reader.ReadUInt64LittleEndian()),
            LastWriteTime = new FileTime(reader.ReadUInt64LittleEndian()),
            ChangeTime = new FileTime(reader.ReadUInt64LittleEndian()),
            AllocationSize = reader.ReadUInt64LittleEndian(),
            EndOfFile = reader.ReadUInt64LittleEndian(),
            FileAttributes = (FileAttributes)reader.ReadUInt32LittleEndian(),
        };
        reader.Skip(4);
        var fileId = FileId.Decode(ref reader);
        var contextsOffset = reader.ReadUInt32LittleEndian();
        var contextsLength = reader.ReadUInt32LittleEndian();
        return response with
        {
            FileId = fileId,
            Contexts = CreateContext.DecodeList(
                Body.SliceAt(nameof(CreateResponse), message, contextsOffset, contextsLength)),
        };
    }
}

/// <summary>CLOSE flags.</summary>
[Flags]
public enum CloseFlags : ushort
{
    None = 0,

    /// <summary>Return the file attributes in the response.</summary>
    PostQueryAttributes = 0x0001,
}

/// <summary>SMB2 CLOSE Request ([MS-SMB2] 2.2.15).</summary>
public sealed record CloseRequest : RequestBody
{
    public const ushort StructureSize = 24;

    public override Command Command => Command.Close;

    public CloseFlags Flags { get; init; }

    public FileId FileId { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian((ushort)Flags);
        writer.WriteUInt32LittleEndian(0);
        FileId.Encode(writer);
    }

    internal static CloseRequest DecodeBody(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(CloseRequest), StructureSize);
        var flags = (CloseFlags)reader.ReadUInt16LittleEndian();
        reader.Skip(4);
        return new CloseRequest { Flags = flags, FileId = FileId.Decode(ref reader) };
    }
}

/// <summary>SMB2 CLOSE Response ([MS-SMB2] 2.2.16).</summary>
public sealed record CloseResponse : ResponseBody
{
    public const ushort StructureSize = 60;

    public CloseFlags Flags { get; init; }

    public FileTime CreationTime { get; init; }

    public FileTime LastAccessTime { get; init; }

    public FileTime LastWriteTime { get; init; }

    public FileTime ChangeTime { get; init; }

    public ulong AllocationSize { get; init; }

    public ulong EndOfFile { get; init; }

    public FileAttributes FileAttributes { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian((ushort)Flags);
        writer.WriteUInt32LittleEndian(0);
        writer.WriteUInt64LittleEndian(CreationTime.Value);
        writer.WriteUInt64LittleEndian(LastAccessTime.Value);
        writer.WriteUInt64LittleEndian(LastWriteTime.Value);
        writer.WriteUInt64LittleEndian(ChangeTime.Value);
        writer.WriteUInt64LittleEndian(AllocationSize);
        writer.WriteUInt64LittleEndian(EndOfFile);
        writer.WriteUInt32LittleEndian((uint)FileAttributes);
    }

    internal static CloseResponse DecodeBody(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(CloseResponse), StructureSize);
        var flags = (CloseFlags)reader.ReadUInt16LittleEndian();
        reader.Skip(4);
        return new CloseResponse
        {
            Flags = flags,
            CreationTime = new FileTime(reader.ReadUInt64LittleEndian()),
            LastAccessTime = new FileTime(reader.ReadUInt64LittleEndian()),
            LastWriteTime = new FileTime(reader.ReadUInt64LittleEndian()),
            ChangeTime = new FileTime(reader.ReadUInt64LittleEndian()),
            AllocationSize = reader.ReadUInt64LittleEndian(),
            EndOfFile = reader.ReadUInt64LittleEndian(),
            FileAttributes = (FileAttributes)reader.ReadUInt32LittleEndian(),
        };
    }
}

/// <summary>SMB2 FLUSH Request ([MS-SMB2] 2.2.17).</summary>
public sealed record FlushRequest : RequestBody
{
    public const ushort StructureSize = 24;

    public override Command Command => Command.Flush;

    public FileId FileId { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteZeros(6);
        FileId.Encode(writer);
    }

    internal static FlushRequest DecodeBody(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(FlushRequest), StructureSize);
        reader.Skip(6);
        return new FlushRequest { FileId = FileId.Decode(ref reader) };
    }
}

/// <summary>SMB2 FLUSH Response ([MS-SMB2] 2.2.18).</summary>
public sealed record FlushResponse : ResponseBody
{
    internal override void EncodeBody(WireWriter writer) => EmptyBody.Encode(writer);
}
