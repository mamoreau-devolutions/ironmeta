using System.Buffers.Binary;

namespace Devolutions.IronMsrpc.Interfaces;

/// <summary>
/// The characters of a password in UTF-16, as they are. An encoding would replace half of a pair, which Windows takes as a
/// character, and the account would have another password than the one asked for.
/// </summary>
internal static class PasswordText
{
    /// <summary>Writes a password at the start of <paramref name="bytes"/>, which has room for it.</summary>
    public static void Write(string password, Span<byte> bytes)
    {
        for (var i = 0; i < password.Length; i++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(bytes[(i * sizeof(char))..], password[i]);
        }
    }

    public static string Read(ReadOnlySpan<byte> bytes)
    {
        var characters = new char[bytes.Length / sizeof(char)];
        for (var i = 0; i < characters.Length; i++)
        {
            characters[i] = (char)BinaryPrimitives.ReadUInt16LittleEndian(bytes[(i * sizeof(char))..]);
        }

        var password = new string(characters);
        characters.AsSpan().Clear();
        return password;
    }
}
