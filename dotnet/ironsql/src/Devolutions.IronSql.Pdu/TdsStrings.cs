using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>
/// The string and byte-stream grammar rules of [MS-TDS] 2.2.5.1: a count of characters or bytes on 1 (<c>B_</c>), 2
/// (<c>US_</c>) or 4 (<c>L_</c>) bytes, then the characters (UTF-16LE) or bytes.
/// </summary>
public static class TdsStrings
{
    /// <summary>The string as UTF-16LE, unpaired surrogates included, as SQL Server stores them.</summary>
    public static byte[] Utf16Bytes(ReadOnlySpan<char> text)
    {
        var bytes = new byte[checked(text.Length * 2)];
        WriteUtf16(text, bytes);
        return bytes;
    }

    /// <summary>Decodes UTF-16LE, unpaired surrogates included.</summary>
    public static string DecodeUtf16(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length % 2 != 0)
        {
            throw new WireFormatException("UTF-16 string: odd number of bytes");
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

    public static string ReadUtf16(ref this TdsReader reader, int chars) => DecodeUtf16(reader.ReadBytes(chars * 2));

    public static string ReadBVarChar(ref this TdsReader reader) => reader.ReadUtf16(reader.ReadByte());

    public static string ReadUsVarChar(ref this TdsReader reader) => reader.ReadUtf16(reader.ReadUInt16());

    public static ReadOnlySpan<byte> ReadBVarByte(ref this TdsReader reader) => reader.ReadBytes((int)reader.ReadByte());

    public static ReadOnlySpan<byte> ReadUsVarByte(ref this TdsReader reader) =>
        reader.ReadBytes((int)reader.ReadUInt16());

    public static ReadOnlySpan<byte> ReadLVarByte(ref this TdsReader reader) => reader.ReadBytes(reader.ReadUInt32());

    /// <summary>Writes the characters alone, without a count.</summary>
    public static void WriteUtf16(this WireWriter writer, ReadOnlySpan<char> text)
    {
        var length = checked(text.Length * 2);
        WriteUtf16(text, writer.GetSpan(length));
        writer.Advance(length);
    }

    public static void WriteBVarChar(this WireWriter writer, string text, string context)
    {
        if (text.Length > byte.MaxValue)
        {
            throw EncodeException.Field(context, "B_VARCHAR", "longer than 255 characters");
        }

        writer.WriteByte((byte)text.Length);
        writer.WriteUtf16(text);
    }

    public static void WriteUsVarChar(this WireWriter writer, string text, string context)
    {
        writer.WriteUInt16LittleEndian(ToUInt16(text.Length, context, "US_VARCHAR"));
        writer.WriteUtf16(text);
    }

    public static void WriteBVarByte(this WireWriter writer, ReadOnlySpan<byte> bytes, string context)
    {
        if (bytes.Length > byte.MaxValue)
        {
            throw EncodeException.Field(context, "B_VARBYTE", "longer than 255 bytes");
        }

        writer.WriteByte((byte)bytes.Length);
        writer.WriteBytes(bytes);
    }

    public static void WriteUsVarByte(this WireWriter writer, ReadOnlySpan<byte> bytes, string context)
    {
        writer.WriteUInt16LittleEndian(ToUInt16(bytes.Length, context, "US_VARBYTE"));
        writer.WriteBytes(bytes);
    }

    public static void WriteLVarByte(this WireWriter writer, ReadOnlySpan<byte> bytes)
    {
        writer.WriteUInt32LittleEndian((uint)bytes.Length);
        writer.WriteBytes(bytes);
    }

    internal static ushort ToUInt16(int value, string context, string field) =>
        value is >= 0 and <= ushort.MaxValue
            ? (ushort)value
            : throw EncodeException.Field(context, field, $"{value} does not fit in 16 bits");

    /// <summary>Fills the 16-bit length at <paramref name="start"/> with the size of what follows it.</summary>
    internal static void PatchLength16(this WireWriter writer, int start, string context) =>
        BinaryPrimitives.WriteUInt16LittleEndian(
            writer.Patch(start, 2),
            ToUInt16(writer.Length - start - 2, context, "Length"));

    /// <summary>Writes a 32-bit field written earlier.</summary>
    internal static void Patch32(this WireWriter writer, int offset, int value) =>
        BinaryPrimitives.WriteInt32LittleEndian(writer.Patch(offset, 4), value);

    private static void WriteUtf16(ReadOnlySpan<char> text, Span<byte> destination)
    {
        if (BitConverter.IsLittleEndian)
        {
            MemoryMarshal.AsBytes(text).CopyTo(destination);
            return;
        }

        for (var i = 0; i < text.Length; i++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(destination[(i * 2)..], text[i]);
        }
    }
}
