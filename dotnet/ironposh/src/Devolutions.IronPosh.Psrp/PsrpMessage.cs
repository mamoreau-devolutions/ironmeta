using System.Buffers.Binary;

namespace Devolutions.IronPosh.Psrp;

/// <summary>For whom a message is.</summary>
public enum PsrpDestination
{
    Client = 1,
    Server = 2,
}

/// <summary>The types of messages (MS-PSRP 2.2.1).</summary>
public enum PsrpMessageType : uint
{
    SessionCapability = 0x00010002,
    InitRunspacePool = 0x00010004,
    PublicKey = 0x00010005,
    EncryptedSessionKey = 0x00010006,
    PublicKeyRequest = 0x00010007,
    ConnectRunspacePool = 0x00010008,
    RunspacePoolInitData = 0x0002100B,
    ResetRunspaceState = 0x0002100C,
    SetMaxRunspaces = 0x00021002,
    SetMinRunspaces = 0x00021003,
    RunspaceAvailability = 0x00021004,
    RunspacePoolState = 0x00021005,
    CreatePipeline = 0x00021006,
    GetAvailableRunspaces = 0x00021007,
    UserEvent = 0x00021008,
    ApplicationPrivateData = 0x00021009,
    GetCommandMetadata = 0x0002100A,
    RunspacePoolHostCall = 0x00021100,
    RunspacePoolHostResponse = 0x00021101,
    PipelineInput = 0x00041002,
    EndOfPipelineInput = 0x00041003,
    PipelineOutput = 0x00041004,
    ErrorRecord = 0x00041005,
    PipelineState = 0x00041006,
    DebugRecord = 0x00041007,
    VerboseRecord = 0x00041008,
    WarningRecord = 0x00041009,
    ProgressRecord = 0x00041010,
    InformationRecord = 0x00041011,
    PipelineHostCall = 0x00041100,
    PipelineHostResponse = 0x00041101,
}

/// <summary>What a message is about, besides its header.</summary>
public interface IPsrpBody
{
    /// <summary>The value the data of the message is made of.</summary>
    PsValue ToValue();
}

/// <summary>A message (MS-PSRP 2.2.1): a header of 40 bytes, and CLIXML.</summary>
/// <param name="Destination">For whom it is.</param>
/// <param name="Type">The type. It may be one that is not in the enumeration.</param>
/// <param name="PoolId">The runspace pool (RPID).</param>
/// <param name="PipelineId">The pipeline (PID); empty for a message of the pool.</param>
/// <param name="Data">The CLIXML, in UTF-8.</param>
public sealed record PsrpMessage(
    PsrpDestination Destination, PsrpMessageType Type, Guid PoolId, Guid PipelineId, ReadOnlyMemory<byte> Data)
{
    public const int HeaderSize = 40;

    /// <param name="destination">For whom it is.</param>
    /// <param name="type">The type.</param>
    /// <param name="poolId">The runspace pool.</param>
    /// <param name="pipelineId">The pipeline; empty for a message of the pool.</param>
    /// <param name="value">The data; null for a message without any, as END_OF_PIPELINE_INPUT is.</param>
    /// <param name="key">The session key, which data with a <see cref="PsSecureString"/> in it needs.</param>
    /// <param name="maxSize">
    /// The largest size of the data. A value that was received may take far more than it did: the same object may be in it
    /// many times.
    /// </param>
    /// <exception cref="PsrpException">The data is larger.</exception>
    public static PsrpMessage Create(
        PsrpDestination destination, PsrpMessageType type, Guid poolId, Guid pipelineId, PsValue? value,
        SessionKey? key = null, int maxSize = int.MaxValue) => new(
            destination, type, poolId, pipelineId,
            value is null ? default(ReadOnlyMemory<byte>) : ClixmlWriter.WriteBytes(value, key, maxSize));

    /// <summary>Whether there is a secure string in it, for which <see cref="ReadValue"/> needs the session key.</summary>
    public bool HasSecureString =>
        Data.Span.IndexOf("<SS>"u8) >= 0 || Data.Span.IndexOf("<SS "u8) >= 0;

    /// <summary>Reads the data.</summary>
    /// <param name="key">The session key, for the secure strings in it.</param>
    /// <param name="maxElements">The most elements and attributes to read.</param>
    /// <exception cref="PsrpException">The data is not CLIXML.</exception>
    public PsValue ReadValue(SessionKey? key = null, int maxElements = ClixmlReader.DefaultMaxElements) =>
        Data.IsEmpty ? PsValue.Null : ClixmlReader.Read(Data, key, maxElements);

    public byte[] Encode()
    {
        var bytes = new byte[HeaderSize + Data.Length];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, (int)Destination);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4), (uint)Type);
        PoolId.TryWriteBytes(bytes.AsSpan(8));
        PipelineId.TryWriteBytes(bytes.AsSpan(24));
        Data.CopyTo(bytes.AsMemory(HeaderSize));
        return bytes;
    }

    /// <exception cref="PsrpException">It is shorter than a header, or for nobody.</exception>
    public static PsrpMessage Decode(ReadOnlyMemory<byte> bytes)
    {
        if (bytes.Length < HeaderSize)
        {
            throw new PsrpException($"a message has {bytes.Length} bytes, less than its header");
        }

        var header = bytes.Span;
        var destination = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (destination is not (1 or 2))
        {
            throw new PsrpException($"a message has the unknown destination {destination}");
        }

        return new PsrpMessage(
            (PsrpDestination)destination,
            (PsrpMessageType)BinaryPrimitives.ReadUInt32LittleEndian(header[4..]),
            new Guid(header.Slice(8, 16)),
            new Guid(header.Slice(24, 16)),
            bytes[HeaderSize..]);
    }

    /// <summary>The header only: the data may have secrets in it.</summary>
    public override string ToString() => $"{Type} ({Data.Length} bytes) for the {Destination}, pipeline {PipelineId}";
}
