using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>What a lease lets the client cache.</summary>
[Flags]
public enum LeaseState : uint
{
    None = 0,
    Read = 0x01,
    Handle = 0x02,
    Write = 0x04,
    ReadHandle = Read | Handle,
    ReadWrite = Read | Write,
    ReadWriteHandle = Read | Write | Handle,
}

/// <summary>Flags of the lease create contexts.</summary>
[Flags]
public enum LeaseFlags : uint
{
    None = 0,

    /// <summary>In a response: a break of the lease is in progress.</summary>
    BreakInProgress = 0x02,

    /// <summary>Version 2: <see cref="LeaseContext.ParentKey"/> is set.</summary>
    ParentLeaseKeySet = 0x04,
}

/// <summary>
/// SMB2_CREATE_REQUEST_LEASE(_V2) and SMB2_CREATE_RESPONSE_LEASE(_V2) ([MS-SMB2] 2.2.13.2.8, 2.2.13.2.10,
/// 2.2.14.2.10, 2.2.14.2.11): the same layout in both directions. Version 1 (SMB 2.1) has no parent key or epoch.
/// </summary>
public sealed record LeaseContext
{
    public const int V1Size = 32;
    public const int V2Size = 52;

    /// <summary>Identifies the owner of the lease; opens with the same key share the lease.</summary>
    public Guid Key { get; init; }

    public LeaseState State { get; init; }

    public LeaseFlags Flags { get; init; }

    /// <summary>Version 2 (SMB 3.x).</summary>
    public bool IsV2 { get; init; }

    public Guid ParentKey { get; init; }

    public ushort Epoch { get; init; }

    public byte[] Encode()
    {
        var writer = new WireWriter(V2Size);
        writer.WriteGuid(Key);
        writer.WriteUInt32LittleEndian((uint)State);
        writer.WriteUInt32LittleEndian((uint)Flags);
        writer.WriteUInt64LittleEndian(0);
        if (IsV2)
        {
            writer.WriteGuid(ParentKey);
            writer.WriteUInt16LittleEndian(Epoch);
            writer.WriteUInt16LittleEndian(0);
        }

        return writer.ToArray();
    }

    public static LeaseContext Decode(ReadOnlySpan<byte> data)
    {
        if (data.Length is not (V1Size or V2Size))
        {
            throw Body.Invalid(nameof(LeaseContext), "length", "neither 32 nor 52 bytes");
        }

        var reader = new WireReader(data);
        var context = new LeaseContext
        {
            Key = reader.ReadGuid(),
            State = (LeaseState)reader.ReadUInt32LittleEndian(),
            Flags = (LeaseFlags)reader.ReadUInt32LittleEndian(),
        };
        reader.Skip(8);
        return data.Length == V1Size
            ? context
            : context with { IsV2 = true, ParentKey = reader.ReadGuid(), Epoch = reader.ReadUInt16LittleEndian() };
    }
}

/// <summary>Oplock Break Acknowledgment ([MS-SMB2] 2.2.24.1).</summary>
public sealed record OplockBreakAcknowledgment(OplockLevel OplockLevel, FileId FileId) : RequestBody
{
    public override Command Command => Command.OplockBreak;

    internal override void EncodeBody(WireWriter writer) => OplockBreaks.EncodeOplock(writer, OplockLevel, FileId);
}

/// <summary>Lease Break Acknowledgment ([MS-SMB2] 2.2.24.2).</summary>
public sealed record LeaseBreakAcknowledgment(Guid LeaseKey, LeaseState State) : RequestBody
{
    public override Command Command => Command.OplockBreak;

    internal override void EncodeBody(WireWriter writer) => OplockBreaks.EncodeLease(writer, LeaseKey, State);
}

/// <summary>
/// Oplock Break Notification (with <see cref="Header.UnsolicitedMessageId"/>) or Response ([MS-SMB2] 2.2.23.1,
/// 2.2.25.1).
/// </summary>
public sealed record OplockBreakResponse(OplockLevel OplockLevel, FileId FileId) : ResponseBody
{
    internal override void EncodeBody(WireWriter writer) => OplockBreaks.EncodeOplock(writer, OplockLevel, FileId);
}

/// <summary>Lease Break Response ([MS-SMB2] 2.2.25.2).</summary>
public sealed record LeaseBreakResponse(Guid LeaseKey, LeaseState State) : ResponseBody
{
    internal override void EncodeBody(WireWriter writer) => OplockBreaks.EncodeLease(writer, LeaseKey, State);
}

/// <summary>Lease Break Notification ([MS-SMB2] 2.2.23.2).</summary>
public sealed record LeaseBreakNotification : ResponseBody
{
    public const ushort StructureSize = 44;

    public ushort NewEpoch { get; init; }

    /// <summary><c>SMB2_NOTIFY_BREAK_LEASE_FLAG_ACK_REQUIRED</c>.</summary>
    public bool AckRequired { get; init; }

    public Guid LeaseKey { get; init; }

    public LeaseState CurrentState { get; init; }

    public LeaseState NewState { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian(NewEpoch);
        writer.WriteUInt32LittleEndian(AckRequired ? 1u : 0);
        writer.WriteGuid(LeaseKey);
        writer.WriteUInt32LittleEndian((uint)CurrentState);
        writer.WriteUInt32LittleEndian((uint)NewState);
        writer.WriteZeros(12);
    }

    internal static LeaseBreakNotification DecodeBody(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(LeaseBreakNotification), StructureSize);
        return new LeaseBreakNotification
        {
            NewEpoch = reader.ReadUInt16LittleEndian(),
            AckRequired = (reader.ReadUInt32LittleEndian() & 1) != 0,
            LeaseKey = reader.ReadGuid(),
            CurrentState = (LeaseState)reader.ReadUInt32LittleEndian(),
            NewState = (LeaseState)reader.ReadUInt32LittleEndian(),
        };
    }
}

/// <summary>
/// The OPLOCK_BREAK bodies, told apart by their structure size. Those of oplocks are the same 24-byte structure in both
/// directions, those of lease acknowledgments and responses the same 36-byte structure.
/// </summary>
internal static class OplockBreaks
{
    private const ushort OplockSize = 24;
    private const ushort LeaseSize = 36;

    public static void EncodeOplock(WireWriter writer, OplockLevel level, FileId fileId)
    {
        writer.WriteUInt16LittleEndian(OplockSize);
        writer.WriteByte((byte)level);
        writer.WriteZeros(5);
        fileId.Encode(writer);
    }

    public static void EncodeLease(WireWriter writer, Guid key, LeaseState state)
    {
        writer.WriteUInt16LittleEndian(LeaseSize);
        writer.WriteZeros(6);
        writer.WriteGuid(key);
        writer.WriteUInt32LittleEndian((uint)state);
        writer.WriteUInt64LittleEndian(0);
    }

    public static RequestBody DecodeRequest(ref WireReader reader)
    {
        if (PeekSize(reader) == LeaseSize)
        {
            var (key, state) = DecodeLease(ref reader);
            return new LeaseBreakAcknowledgment(key, state);
        }

        var (level, fileId) = DecodeOplock(ref reader);
        return new OplockBreakAcknowledgment(level, fileId);
    }

    public static ResponseBody DecodeResponse(ref WireReader reader)
    {
        switch (PeekSize(reader))
        {
            case LeaseBreakNotification.StructureSize:
                return LeaseBreakNotification.DecodeBody(ref reader);
            case LeaseSize:
                var (key, state) = DecodeLease(ref reader);
                return new LeaseBreakResponse(key, state);
            default:
                var (level, fileId) = DecodeOplock(ref reader);
                return new OplockBreakResponse(level, fileId);
        }
    }

    private static ushort PeekSize(WireReader reader) => reader.ReadUInt16LittleEndian();

    private static (OplockLevel Level, FileId FileId) DecodeOplock(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, "OplockBreak", OplockSize);
        var level = (OplockLevel)reader.ReadByte();
        reader.Skip(5);
        return (level, FileId.Decode(ref reader));
    }

    private static (Guid Key, LeaseState State) DecodeLease(ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, "LeaseBreakAck", LeaseSize);
        reader.Skip(6);
        return (reader.ReadGuid(), (LeaseState)reader.ReadUInt32LittleEndian());
    }
}
