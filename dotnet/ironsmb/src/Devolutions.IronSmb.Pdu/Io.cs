using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>READ request flags.</summary>
[Flags]
public enum ReadFlags : byte
{
    None = 0,

    /// <summary><c>SMB2_READFLAG_READ_UNBUFFERED</c>.</summary>
    Unbuffered = 0x01,

    /// <summary>
    /// <c>SMB2_READFLAG_REQUEST_COMPRESSED</c>: the server is asked to compress the response (3.1.1).
    /// </summary>
    RequestCompressed = 0x02,
}

/// <summary>SMB2 READ Request ([MS-SMB2] 2.2.19).</summary>
public sealed record ReadRequest : RequestBody
{
    public const ushort StructureSize = 49;

    public override Command Command => Command.Read;

    public override uint PayloadSize => Length;

    public byte Padding { get; init; }

    public ReadFlags Flags { get; init; }

    public uint Length { get; init; }

    public ulong Offset { get; init; }

    public FileId FileId { get; init; }

    public uint MinimumCount { get; init; }

    public uint RemainingBytes { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteByte(Padding);
        writer.WriteByte((byte)Flags);
        writer.WriteUInt32LittleEndian(Length);
        writer.WriteUInt64LittleEndian(Offset);
        FileId.Encode(writer);
        writer.WriteUInt32LittleEndian(MinimumCount);
        writer.WriteUInt32LittleEndian(0); // Channel
        writer.WriteUInt32LittleEndian(RemainingBytes);
        writer.WriteUInt16LittleEndian(0); // ReadChannelInfoOffset
        writer.WriteUInt16LittleEndian(0); // ReadChannelInfoLength
        writer.WriteByte(0); // Buffer
    }

    internal static ReadRequest DecodeBody(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(ReadRequest), StructureSize);
        var request = new ReadRequest
        {
            Padding = reader.ReadByte(),
            Flags = (ReadFlags)reader.ReadByte(),
            Length = reader.ReadUInt32LittleEndian(),
            Offset = reader.ReadUInt64LittleEndian(),
            FileId = FileId.Decode(ref reader),
            MinimumCount = reader.ReadUInt32LittleEndian(),
        };
        reader.Skip(4);
        return request with { RemainingBytes = reader.ReadUInt32LittleEndian() };
    }
}

/// <summary>SMB2 READ Response ([MS-SMB2] 2.2.20).</summary>
public sealed record ReadResponse : ResponseBody
{
    public const ushort StructureSize = 17;

    public uint DataRemaining { get; init; }

    public ReadOnlyMemory<byte> Data { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteByte(checked((byte)(writer.Length + 14)));
        writer.WriteByte(0);
        writer.WriteUInt32LittleEndian((uint)Data.Length);
        writer.WriteUInt32LittleEndian(DataRemaining);
        writer.WriteUInt32LittleEndian(0);
        Body.WriteVariable(writer, Data.Span);
    }

    internal static ReadResponse DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(ReadResponse), StructureSize);
        var offset = reader.ReadByte();
        reader.Skip(1);
        var length = reader.ReadUInt32LittleEndian();
        return new ReadResponse
        {
            DataRemaining = reader.ReadUInt32LittleEndian(),
            Data = Body.SliceAt(nameof(ReadResponse), message, offset, length),
        };
    }
}

/// <summary>WRITE request flags.</summary>
[Flags]
public enum WriteFlags : uint
{
    None = 0,
    WriteThrough = 0x0000_0001,
    WriteUnbuffered = 0x0000_0002,
}

/// <summary>SMB2 WRITE Request ([MS-SMB2] 2.2.21).</summary>
public sealed record WriteRequest : RequestBody
{
    public const ushort StructureSize = 49;

    public override Command Command => Command.Write;

    public override uint PayloadSize => (uint)Data.Length;

    public ulong Offset { get; init; }

    public FileId FileId { get; init; }

    public uint RemainingBytes { get; init; }

    public WriteFlags Flags { get; init; }

    public ReadOnlyMemory<byte> Data { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(WriteRequest), writer.Length + 46));
        writer.WriteUInt32LittleEndian((uint)Data.Length);
        writer.WriteUInt64LittleEndian(Offset);
        FileId.Encode(writer);
        writer.WriteUInt32LittleEndian(0); // Channel
        writer.WriteUInt32LittleEndian(RemainingBytes);
        writer.WriteUInt16LittleEndian(0); // WriteChannelInfoOffset
        writer.WriteUInt16LittleEndian(0); // WriteChannelInfoLength
        writer.WriteUInt32LittleEndian((uint)Flags);
        Body.WriteVariable(writer, Data.Span);
    }

    internal static WriteRequest DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(WriteRequest), StructureSize);
        var dataOffset = reader.ReadUInt16LittleEndian();
        var length = reader.ReadUInt32LittleEndian();
        var offset = reader.ReadUInt64LittleEndian();
        var fileId = FileId.Decode(ref reader);
        reader.Skip(4);
        var remaining = reader.ReadUInt32LittleEndian();
        reader.Skip(4);
        return new WriteRequest
        {
            Offset = offset,
            FileId = fileId,
            RemainingBytes = remaining,
            Flags = (WriteFlags)reader.ReadUInt32LittleEndian(),
            Data = Body.SliceAt(nameof(WriteRequest), message, dataOffset, length),
        };
    }
}

/// <summary>SMB2 WRITE Response ([MS-SMB2] 2.2.22).</summary>
public sealed record WriteResponse : ResponseBody
{
    public const ushort StructureSize = 17;

    public uint Count { get; init; }

    public uint Remaining { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian(0);
        writer.WriteUInt32LittleEndian(Count);
        writer.WriteUInt32LittleEndian(Remaining);
        writer.WriteUInt32LittleEndian(0);
    }

    internal static WriteResponse DecodeBody(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(WriteResponse), StructureSize);
        reader.Skip(2);
        return new WriteResponse
        {
            Count = reader.ReadUInt32LittleEndian(),
            Remaining = reader.ReadUInt32LittleEndian(),
        };
    }
}

/// <summary>Flags of a lock element.</summary>
[Flags]
public enum LockFlags : uint
{
    None = 0,
    SharedLock = 0x0000_0001,
    ExclusiveLock = 0x0000_0002,
    Unlock = 0x0000_0004,
    FailImmediately = 0x0000_0010,
}

/// <summary>A byte range to lock or unlock.</summary>
public readonly record struct LockElement(ulong Offset, ulong Length, LockFlags Flags);

/// <summary>SMB2 LOCK Request ([MS-SMB2] 2.2.26).</summary>
public sealed record LockRequest : RequestBody
{
    public const ushort StructureSize = 48;

    public override Command Command => Command.Lock;

    public uint LockSequence { get; init; }

    public FileId FileId { get; init; }

    public IReadOnlyList<LockElement> Locks { get; init; } = [];

    /// <summary>The request that gives back the ranges that this one takes, if any.</summary>
    public LockRequest? Undo()
    {
        var held = Locks
            .Where(range => (range.Flags & LockFlags.Unlock) == 0)
            .Select(range => range with { Flags = LockFlags.Unlock })
            .ToArray();
        return held.Length == 0 ? null : new LockRequest { FileId = FileId, Locks = held };
    }

    internal override void EncodeBody(WireWriter writer)
    {
        if (Locks.Count == 0)
        {
            throw new ArgumentException("a LOCK request has at least one lock");
        }

        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(LockRequest), Locks.Count));
        writer.WriteUInt32LittleEndian(LockSequence);
        FileId.Encode(writer);
        foreach (var element in Locks)
        {
            writer.WriteUInt64LittleEndian(element.Offset);
            writer.WriteUInt64LittleEndian(element.Length);
            writer.WriteUInt32LittleEndian((uint)element.Flags);
            writer.WriteUInt32LittleEndian(0);
        }
    }

    internal static LockRequest DecodeBody(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(LockRequest), StructureSize);
        var count = reader.ReadUInt16LittleEndian();
        if (count == 0)
        {
            throw Body.Invalid(nameof(LockRequest), "LockCount", "zero");
        }

        var sequence = reader.ReadUInt32LittleEndian();
        var fileId = FileId.Decode(ref reader);
        var elements = new WireReader(reader.ReadBytes(count * 24));
        var locks = new LockElement[count];
        for (var i = 0; i < locks.Length; i++)
        {
            locks[i] = new LockElement(
                elements.ReadUInt64LittleEndian(),
                elements.ReadUInt64LittleEndian(),
                (LockFlags)elements.ReadUInt32LittleEndian());
            elements.Skip(4);
        }

        return new LockRequest { LockSequence = sequence, FileId = fileId, Locks = locks };
    }
}

/// <summary>SMB2 LOCK Response ([MS-SMB2] 2.2.27).</summary>
public sealed record LockResponse : ResponseBody
{
    internal override void EncodeBody(WireWriter writer) => EmptyBody.Encode(writer);
}
