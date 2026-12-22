using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>
/// SMB2 ERROR Response ([MS-SMB2] 2.2.2), sent with an error status (and for interim <c>STATUS_PENDING</c> responses).
/// </summary>
public sealed record ErrorResponse : ResponseBody
{
    public const ushort StructureSize = 9;

    public byte ErrorContextCount { get; init; }

    /// <summary>
    /// Error contexts for 3.1.1, or a single structure such as the symbolic link error response.
    /// </summary>
    public ReadOnlyMemory<byte> ErrorData { get; init; }

    internal override void EncodeBody(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteByte(ErrorContextCount);
        writer.WriteByte(0);
        writer.WriteUInt32LittleEndian((uint)ErrorData.Length);
        Body.WriteVariable(writer, ErrorData.Span);
    }

    internal static ErrorResponse DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(ErrorResponse), StructureSize);
        var count = reader.ReadByte();
        reader.Skip(1);

        // Some servers send fewer bytes than ByteCount announces (or omit the padding byte).
        var length = (int)Math.Min(reader.ReadUInt32LittleEndian(), (uint)reader.Remaining);
        return new ErrorResponse
        {
            ErrorContextCount = count,
            ErrorData = message.Slice(reader.Position, length),
        };
    }
}
