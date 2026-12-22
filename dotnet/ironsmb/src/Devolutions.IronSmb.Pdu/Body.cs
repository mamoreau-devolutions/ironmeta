using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>Helpers shared by the message body codecs.</summary>
internal static class Body
{
    /// <summary>Reads <c>StructureSize</c> and checks it.</summary>
    public static void ReadStructureSize(ref WireReader reader, string context, ushort expected)
    {
        var size = reader.ReadUInt16LittleEndian();
        if (size != expected)
        {
            throw Invalid(context, "StructureSize", $"expected {expected}, got {size}");
        }
    }

    public static WireFormatException Invalid(string context, string field, string reason) =>
        new($"[{context}] invalid `{field}`: {reason}");

    public static WireFormatException Unsupported(string context, string what) =>
        new($"[{context}] unsupported: {what}");

    /// <summary>
    /// The <paramref name="length"/> bytes at <paramref name="offset"/> of <paramref name="message"/> (offsets in SMB2
    /// are relative to the start of the header).
    /// </summary>
    public static ReadOnlyMemory<byte> SliceAt(
        string context, ReadOnlyMemory<byte> message, long offset, long length)
    {
        if (length == 0)
        {
            return ReadOnlyMemory<byte>.Empty;
        }

        if (offset + length > message.Length)
        {
            throw Invalid(
                context, "offset", $"buffer [{offset}..{offset + length}] outside of a {message.Length}-byte message");
        }

        return message.Slice((int)offset, (int)length);
    }

    public static ushort UInt16(string context, int value) =>
        value is >= 0 and <= ushort.MaxValue
            ? (ushort)value
            : throw new ArgumentException($"[{context}] a length, count or offset of {value} does not fit in 16 bits");

    /// <summary>
    /// Writes the variable part of a body whose <c>StructureSize</c> counts one byte of it: when there is no data, a
    /// padding byte is written so the message has the advertised size.
    /// </summary>
    public static void WriteVariable(WireWriter writer, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            writer.WriteByte(0);
        }
        else
        {
            writer.WriteBytes(data);
        }
    }

    /// <summary>Rounds up to the next multiple of <paramref name="alignment"/> (a power of two).</summary>
    public static int AlignUp(int value, int alignment) => (value + alignment - 1) & ~(alignment - 1);

    public static void Align(WireWriter writer, int alignment) =>
        writer.WriteZeros(AlignUp(writer.Length, alignment) - writer.Length);

    public static void PatchUInt16(WireWriter writer, int offset, ushort value) =>
        BinaryPrimitives.WriteUInt16LittleEndian(writer.Patch(offset, 2), value);

    public static void PatchUInt32(WireWriter writer, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(writer.Patch(offset, 4), value);
}

/// <summary>
/// UTF-16LE strings. Unpaired surrogates, which Windows allows in file names, are kept in both directions.
/// </summary>
public static class Utf16
{
    /// <summary>Encodes without a terminator.</summary>
    public static byte[] GetBytes(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var bytes = new byte[value.Length * 2];
        for (var i = 0; i < value.Length; i++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(i * 2), value[i]);
        }

        return bytes;
    }

    public static string GetString(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length % 2 != 0)
        {
            throw new WireFormatException("odd UTF-16 byte length");
        }

        if (BitConverter.IsLittleEndian)
        {
            return new string(MemoryMarshal.Cast<byte, char>(bytes));
        }

        var chars = new char[bytes.Length / 2];
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = (char)BinaryPrimitives.ReadUInt16LittleEndian(bytes[(i * 2)..]);
        }

        return new string(chars);
    }
}
