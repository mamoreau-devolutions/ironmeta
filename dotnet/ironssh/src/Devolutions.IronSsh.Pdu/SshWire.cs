using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>
/// The SSH data types (RFC 4251 section 5) over the shared cursors. SSH integers are big-endian.
/// </summary>
public static class SshWire
{
    /// <summary>UTF-8 that refuses what is not valid, instead of replacing it.</summary>
    internal static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Reads a <c>boolean</c>: every non-zero value is true.</summary>
    public static bool ReadSshBoolean(this scoped ref WireReader reader) => reader.ReadByte() != 0;

    /// <summary>Reads a <c>string</c> of arbitrary bytes. The result borrows the input.</summary>
    public static ReadOnlySpan<byte> ReadSshBytes(this scoped ref WireReader reader)
    {
        var length = reader.ReadUInt32BigEndian();
        if (length > int.MaxValue)
        {
            throw new WireFormatException($"string of {length} bytes");
        }

        return reader.ReadBytes((int)length);
    }

    /// <summary>Reads a <c>string</c> holding UTF-8 text; anything else is an error.</summary>
    public static string ReadSshString(this scoped ref WireReader reader)
    {
        var bytes = reader.ReadSshBytes();
        try
        {
            return StrictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException e)
        {
            throw new WireFormatException("string is not UTF-8", e);
        }
    }

    /// <summary>
    /// Reads a <c>string</c> meant for people (a banner, an error description), replacing what is not UTF-8: servers
    /// send Latin-1 banners, and text must not end the connection.
    /// </summary>
    public static string ReadSshText(this scoped ref WireReader reader) => Encoding.UTF8.GetString(reader.ReadSshBytes());

    /// <summary>Reads a <c>name-list</c>.</summary>
    public static NameList ReadNameList(this scoped ref WireReader reader) => NameList.Parse(reader.ReadSshBytes());

    /// <summary>Reads an <c>mpint</c>, rejecting encodings that are not minimal.</summary>
    public static Mpint ReadMpint(this scoped ref WireReader reader) => Mpint.Parse(reader.ReadSshBytes());

    /// <summary>Reads all the bytes left.</summary>
    public static ReadOnlySpan<byte> ReadToEnd(this scoped ref WireReader reader) => reader.ReadBytes(reader.Remaining);

    public static void WriteSshBoolean(this WireWriter writer, bool value) => writer.WriteByte(value ? (byte)1 : (byte)0);

    /// <summary>Writes a <c>string</c> of arbitrary bytes.</summary>
    public static void WriteSshBytes(this WireWriter writer, ReadOnlySpan<byte> bytes)
    {
        writer.WriteUInt32BigEndian((uint)bytes.Length);
        writer.WriteBytes(bytes);
    }

    /// <summary>Writes a <c>string</c> holding UTF-8 text.</summary>
    public static void WriteSshString(this WireWriter writer, string text)
    {
        var length = StrictUtf8.GetByteCount(text);
        writer.WriteUInt32BigEndian((uint)length);
        StrictUtf8.GetBytes(text, writer.GetSpan(length));
        writer.Advance(length);
    }

    /// <summary>Writes a <c>name-list</c>, checking that every name is valid.</summary>
    public static void WriteNameList(this WireWriter writer, NameList list)
    {
        list.Validate();
        writer.WriteSshString(list.ToString());
    }

    public static void WriteMpint(this WireWriter writer, Mpint value) => writer.WriteSshBytes(value.TwosComplement);

    internal static void ExpectNumber(this scoped ref WireReader reader, byte expected)
    {
        var number = reader.ReadByte();
        if (number != expected)
        {
            throw new WireFormatException($"message {expected} expected, got {number}");
        }
    }
}
