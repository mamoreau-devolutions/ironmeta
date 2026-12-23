using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi;

/// <summary>
/// UTF-16LE as Windows has it: any 16-bit values. <see cref="System.Text.Encoding.Unicode"/> would replace a surrogate
/// without its other half, and with it the password or the name.
/// </summary>
internal static class Utf16
{
    internal static byte[] GetBytes(ReadOnlySpan<char> text)
    {
        var bytes = new byte[checked(text.Length * sizeof(char))];
        for (var i = 0; i < text.Length; i++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(i * sizeof(char)), text[i]);
        }

        return bytes;
    }

    internal static string GetString(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length % sizeof(char) != 0)
        {
            throw new WireFormatException("a UTF-16 text has an odd size");
        }

        var text = new char[bytes.Length / sizeof(char)];
        for (var i = 0; i < text.Length; i++)
        {
            text[i] = (char)BinaryPrimitives.ReadUInt16LittleEndian(bytes[(i * sizeof(char))..]);
        }

        return new string(text);
    }
}
