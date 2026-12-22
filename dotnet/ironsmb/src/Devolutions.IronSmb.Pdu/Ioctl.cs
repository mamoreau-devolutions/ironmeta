using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>IOCTL flags.</summary>
[Flags]
public enum IoctlFlags : uint
{
    None = 0,

    /// <summary>The request is an FSCTL (otherwise an IOCTL).</summary>
    IsFsctl = 0x0000_0001,
}

/// <summary>FSCTL and IOCTL codes used by SMB2 clients.</summary>
public enum ControlCode : uint
{
    DfsGetReferrals = 0x0006_0194,
    DfsGetReferralsEx = 0x0006_01B0,
    SetReparsePoint = 0x0009_00A4,
    GetReparsePoint = 0x0009_00A8,
    FileLevelTrim = 0x0009_8208,
    PipeWait = 0x0011_0018,
    PipePeek = 0x0011_400C,
    PipeTransceive = 0x0011_C017,
    SrvRequestResumeKey = 0x0014_0078,
    LmrRequestResiliency = 0x0014_01D4,
    QueryNetworkInterfaceInfo = 0x0014_01FC,
    ValidateNegotiateInfo = 0x0014_0204,
    SrvEnumerateSnapshots = 0x0014_4064,
    SrvCopyChunk = 0x0014_40F2,
    SrvReadHash = 0x0014_41BB,
    SrvCopyChunkWrite = 0x0014_80F2,
}

/// <summary>SMB2 IOCTL Request ([MS-SMB2] 2.2.31).</summary>
public sealed record IoctlRequest : RequestBody
{
    public const ushort StructureSize = 57;

    public override Command Command => Command.Ioctl;

    public override uint PayloadSize => Math.Max((uint)Input.Length, MaxOutputResponse);

    public ControlCode ControlCode { get; init; }

    public FileId FileId { get; init; }

    public ReadOnlyMemory<byte> Input { get; init; }

    public uint MaxInputResponse { get; init; }

    public uint MaxOutputResponse { get; init; }

    public IoctlFlags Flags { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian(0);
        writer.WriteUInt32LittleEndian((uint)ControlCode);
        FileId.Encode(writer);
        writer.WriteUInt32LittleEndian(Input.IsEmpty ? 0 : (uint)writer.Length + 32);
        writer.WriteUInt32LittleEndian((uint)Input.Length);
        writer.WriteUInt32LittleEndian(MaxInputResponse);
        writer.WriteUInt32LittleEndian(0); // OutputOffset
        writer.WriteUInt32LittleEndian(0); // OutputCount
        writer.WriteUInt32LittleEndian(MaxOutputResponse);
        writer.WriteUInt32LittleEndian((uint)Flags);
        writer.WriteUInt32LittleEndian(0);
        Body.WriteVariable(writer, Input.Span);
    }

    internal static IoctlRequest DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(IoctlRequest), StructureSize);
        reader.Skip(2);
        var code = (ControlCode)reader.ReadUInt32LittleEndian();
        var fileId = FileId.Decode(ref reader);
        var inputOffset = reader.ReadUInt32LittleEndian();
        var inputCount = reader.ReadUInt32LittleEndian();
        var maxInput = reader.ReadUInt32LittleEndian();
        reader.Skip(8);
        return new IoctlRequest
        {
            ControlCode = code,
            FileId = fileId,
            Input = Body.SliceAt(nameof(IoctlRequest), message, inputOffset, inputCount),
            MaxInputResponse = maxInput,
            MaxOutputResponse = reader.ReadUInt32LittleEndian(),
            Flags = (IoctlFlags)reader.ReadUInt32LittleEndian(),
        };
    }
}

/// <summary>SMB2 IOCTL Response ([MS-SMB2] 2.2.32).</summary>
public sealed record IoctlResponse : ResponseBody
{
    public const ushort StructureSize = 49;

    public ControlCode ControlCode { get; init; }

    public FileId FileId { get; init; }

    public ReadOnlyMemory<byte> Input { get; init; }

    public ReadOnlyMemory<byte> Output { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian(0);
        writer.WriteUInt32LittleEndian((uint)ControlCode);
        FileId.Encode(writer);
        var inputOffset = writer.Length + 24;
        var outputOffset = Body.AlignUp(inputOffset + Input.Length, 8);
        writer.WriteUInt32LittleEndian((uint)inputOffset);
        writer.WriteUInt32LittleEndian((uint)Input.Length);
        writer.WriteUInt32LittleEndian((uint)outputOffset);
        writer.WriteUInt32LittleEndian((uint)Output.Length);
        writer.WriteUInt32LittleEndian(0); // Flags
        writer.WriteUInt32LittleEndian(0);
        writer.WriteBytes(Input.Span);
        writer.WriteZeros(outputOffset - writer.Length);
        writer.WriteBytes(Output.Span);
    }

    internal static IoctlResponse DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(IoctlResponse), StructureSize);
        reader.Skip(2);
        var code = (ControlCode)reader.ReadUInt32LittleEndian();
        var fileId = FileId.Decode(ref reader);
        var inputOffset = reader.ReadUInt32LittleEndian();
        var inputCount = reader.ReadUInt32LittleEndian();
        var outputOffset = reader.ReadUInt32LittleEndian();
        var outputCount = reader.ReadUInt32LittleEndian();
        return new IoctlResponse
        {
            ControlCode = code,
            FileId = fileId,
            Input = Body.SliceAt(nameof(IoctlResponse), message, inputOffset, inputCount),
            Output = Body.SliceAt(nameof(IoctlResponse), message, outputOffset, outputCount),
        };
    }
}

/// <summary>Input of FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 2.2.31.4).</summary>
public sealed record ValidateNegotiateInfoRequest
{
    public Capabilities Capabilities { get; init; }

    public Guid Guid { get; init; }

    public SecurityMode SecurityMode { get; init; }

    public IReadOnlyList<Dialect> Dialects { get; init; } = [];

    public byte[] Encode()
    {
        var writer = new WireWriter(64);
        writer.WriteUInt32LittleEndian((uint)Capabilities);
        writer.WriteGuid(Guid);
        writer.WriteUInt16LittleEndian((ushort)SecurityMode);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(ValidateNegotiateInfoRequest), Dialects.Count));
        foreach (var dialect in Dialects)
        {
            writer.WriteUInt16LittleEndian((ushort)dialect);
        }

        return writer.ToArray();
    }

    public static ValidateNegotiateInfoRequest Decode(ReadOnlySpan<byte> bytes)
    {
        var reader = new WireReader(bytes);
        return new ValidateNegotiateInfoRequest
        {
            Capabilities = (Capabilities)reader.ReadUInt32LittleEndian(),
            Guid = reader.ReadGuid(),
            SecurityMode = (SecurityMode)reader.ReadUInt16LittleEndian(),
            Dialects = Array.ConvertAll(
                NegotiateContext.ReadIds(ref reader, reader.ReadUInt16LittleEndian()), id => (Dialect)id),
        };
    }
}

/// <summary>Output of FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 2.2.32.6).</summary>
public sealed record ValidateNegotiateInfoResponse
{
    public Capabilities Capabilities { get; init; }

    public Guid Guid { get; init; }

    public SecurityMode SecurityMode { get; init; }

    public Dialect Dialect { get; init; }

    public byte[] Encode()
    {
        var writer = new WireWriter(24);
        writer.WriteUInt32LittleEndian((uint)Capabilities);
        writer.WriteGuid(Guid);
        writer.WriteUInt16LittleEndian((ushort)SecurityMode);
        writer.WriteUInt16LittleEndian((ushort)Dialect);
        return writer.ToArray();
    }

    public static ValidateNegotiateInfoResponse Decode(ReadOnlySpan<byte> bytes)
    {
        var reader = new WireReader(bytes);
        return new ValidateNegotiateInfoResponse
        {
            Capabilities = (Capabilities)reader.ReadUInt32LittleEndian(),
            Guid = reader.ReadGuid(),
            SecurityMode = (SecurityMode)reader.ReadUInt16LittleEndian(),
            Dialect = (Dialect)reader.ReadUInt16LittleEndian(),
        };
    }
}
