using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Pdu;

/// <summary>The body of a request PDU (C706 12.6.4.9, MS-RPCE 2.2.2.6).</summary>
public sealed class Request : PduBody
{
    public override PacketType PacketType => PacketType.Request;

    /// <summary>The total stub data of the call from this fragment on, or 0.</summary>
    public uint AllocHint { get; init; }

    /// <summary>The presentation context, which selects the interface and the transfer syntax.</summary>
    public ushort ContextId { get; init; }

    /// <summary>The operation number in the interface.</summary>
    public ushort Opnum { get; init; }

    /// <summary>
    /// The object UUID (a DCOM IPID, for example). Encoding sets or clears <see cref="PfcFlags.ObjectUuid"/> to match.
    /// </summary>
    public Guid? Object { get; init; }

    /// <summary>
    /// The stub data of this fragment, followed by the authentication padding when the PDU is authenticated.
    /// </summary>
    public byte[] StubData { get; init; } = [];

    internal override byte[] PaddedStub => StubData;

    internal static Request Decode(ref WireReader reader, bool hasObject) => new()
    {
        AllocHint = reader.ReadUInt32LittleEndian(),
        ContextId = reader.ReadUInt16LittleEndian(),
        Opnum = reader.ReadUInt16LittleEndian(),
        Object = hasObject ? reader.ReadGuid() : null,
        StubData = reader.ReadBytes(reader.Remaining).ToArray(),
    };

    internal override void Encode(WireWriter writer)
    {
        writer.WriteUInt32LittleEndian(AllocHint);
        writer.WriteUInt16LittleEndian(ContextId);
        writer.WriteUInt16LittleEndian(Opnum);
        if (Object is { } uuid)
        {
            writer.WriteGuid(uuid);
        }

        writer.WriteBytes(StubData);
    }
}

/// <summary>The body of a response PDU (C706 12.6.4.10).</summary>
public sealed class Response : PduBody
{
    public override PacketType PacketType => PacketType.Response;

    public uint AllocHint { get; init; }

    public ushort ContextId { get; init; }

    /// <summary>The number of cancels the server received for the call.</summary>
    public byte CancelCount { get; init; }

    /// <summary>
    /// The stub data of this fragment, followed by the authentication padding when the PDU is authenticated.
    /// </summary>
    public byte[] StubData { get; init; } = [];

    internal override byte[] PaddedStub => StubData;

    internal static Response Decode(ref WireReader reader)
    {
        var allocHint = reader.ReadUInt32LittleEndian();
        var contextId = reader.ReadUInt16LittleEndian();
        var cancelCount = reader.ReadByte();
        reader.Skip(1);
        return new Response
        {
            AllocHint = allocHint,
            ContextId = contextId,
            CancelCount = cancelCount,
            StubData = reader.ReadBytes(reader.Remaining).ToArray(),
        };
    }

    internal override void Encode(WireWriter writer)
    {
        writer.WriteUInt32LittleEndian(AllocHint);
        writer.WriteUInt16LittleEndian(ContextId);
        writer.WriteByte(CancelCount);
        writer.WriteByte(0);
        writer.WriteBytes(StubData);
    }
}

/// <summary>The body of a fault PDU (C706 12.6.4.7, MS-RPCE 2.2.2.8).</summary>
public sealed class Fault : PduBody
{
    /// <summary>Size of the fault header: the common header and the fields before the stub data.</summary>
    public const int HeaderSize = 32;

    public override PacketType PacketType => PacketType.Fault;

    public uint AllocHint { get; init; }

    public ushort ContextId { get; init; }

    public byte CancelCount { get; init; }

    /// <summary>Extended error information (MS-EERR) follows in the stub data (bit 0 of the reserved octet).</summary>
    public bool HasExtendedError { get; init; }

    /// <summary>The error: an <c>nca_s_*</c> code (<see cref="RpcStatus"/>) or a Win32 error code.</summary>
    public uint Status { get; init; }

    /// <summary>Extended error information, when <see cref="HasExtendedError"/>; ignored otherwise.</summary>
    public byte[] StubData { get; init; } = [];

    internal override byte[] PaddedStub => StubData;

    internal static Fault Decode(ref WireReader reader)
    {
        var allocHint = reader.ReadUInt32LittleEndian();
        var contextId = reader.ReadUInt16LittleEndian();
        var cancelCount = reader.ReadByte();
        var flags = reader.ReadByte();
        var status = reader.ReadUInt32LittleEndian();

        // Some implementations omit the reserved field.
        if (reader.Remaining >= 4)
        {
            reader.Skip(4);
        }

        return new Fault
        {
            AllocHint = allocHint,
            ContextId = contextId,
            CancelCount = cancelCount,
            HasExtendedError = (flags & 1) != 0,
            Status = status,
            StubData = reader.ReadBytes(reader.Remaining).ToArray(),
        };
    }

    internal override void Encode(WireWriter writer)
    {
        writer.WriteUInt32LittleEndian(AllocHint);
        writer.WriteUInt16LittleEndian(ContextId);
        writer.WriteByte(CancelCount);
        writer.WriteByte(HasExtendedError ? (byte)1 : (byte)0);
        writer.WriteUInt32LittleEndian(Status);
        writer.WriteUInt32LittleEndian(0);
        writer.WriteBytes(StubData);
    }
}
