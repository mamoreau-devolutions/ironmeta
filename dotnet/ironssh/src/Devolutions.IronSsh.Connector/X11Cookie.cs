using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Connector;

/// <summary>
/// An X11 authorization cookie, as <c>xauth list</c> shows it. A client sends the server a made-up one (RFC 4254 section
/// 6.3), and replaces it with the real one in the connection setup of each X client, so that the real cookie never reaches
/// the server.
/// </summary>
/// <param name="Protocol">The authorization protocol, <see cref="MitMagicCookie"/>.</param>
/// <param name="Data">The secret, which <see cref="ToString"/> does not show.</param>
public sealed record X11Cookie(string Protocol, byte[] Data)
{
    public const string MitMagicCookie = "MIT-MAGIC-COOKIE-1";

    /// <summary>The longest authorization name or data accepted in a connection setup.</summary>
    private const int MaxFieldLength = 1024;

    private const int HeaderLength = 12;

    /// <summary>The data in hexadecimal, as <c>x11-req</c> and <c>xauth</c> carry it.</summary>
    public string DataText => Convert.ToHexString(Data).ToLowerInvariant();

    /// <summary>A random cookie of 16 bytes, to send in <c>x11-req</c>.</summary>
    public static X11Cookie CreateRandom() => new(MitMagicCookie, RandomNumberGenerator.GetBytes(16));

    /// <summary>
    /// Replaces the cookie in what an X client sent so far on its channel. Fails when it is not <paramref name="fake"/>:
    /// close the channel then.
    /// </summary>
    /// <param name="input">What the X client sent so far.</param>
    /// <param name="fake">The cookie sent to the server.</param>
    /// <param name="real">The cookie of the local display, or null for no authorization.</param>
    /// <param name="setup">The connection setup to send to the display.</param>
    /// <param name="consumed">The bytes of <paramref name="input"/> it replaces; those after pass unchanged.</param>
    /// <returns>False until the setup is whole.</returns>
    public static bool TryRewriteSetup(
        ReadOnlySpan<byte> input,
        X11Cookie fake,
        X11Cookie? real,
        out byte[] setup,
        out int consumed)
    {
        setup = [];
        consumed = 0;
        if (input.Length < HeaderLength)
        {
            return false;
        }

        var bigEndian = input[0] switch
        {
            (byte)'B' => true,
            (byte)'l' => false,
            _ => throw SshConnectionException.Protocol("bad X11 byte order"),
        };
        var nameLength = ReadUInt16(input[6..], bigEndian);
        var dataLength = ReadUInt16(input[8..], bigEndian);
        if (nameLength > MaxFieldLength || dataLength > MaxFieldLength)
        {
            throw SshConnectionException.Protocol("X11 authorization too long");
        }

        var dataStart = HeaderLength + Padded(nameLength);
        var length = dataStart + Padded(dataLength);
        if (input.Length < length)
        {
            return false;
        }

        if (!input.Slice(HeaderLength, nameLength).SequenceEqual(Encoding.UTF8.GetBytes(fake.Protocol))
            || !CryptographicOperations.FixedTimeEquals(input.Slice(dataStart, dataLength), fake.Data))
        {
            throw SshConnectionException.Protocol("X11 connection with another authorization than the forwarded one");
        }

        setup = WriteSetup(input[..HeaderLength], bigEndian, real);
        consumed = length;
        return true;
    }

    /// <summary>What an X client sends first with this cookie (little-endian, protocol 11.0), for tests.</summary>
    public byte[] CreateSetup() => WriteSetup([(byte)'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0], false, this);

    public override string ToString() => Protocol;

    private static byte[] WriteSetup(ReadOnlySpan<byte> header, bool bigEndian, X11Cookie? cookie)
    {
        byte[] name = cookie is null ? [] : Encoding.UTF8.GetBytes(cookie.Protocol);
        var data = cookie?.Data ?? [];
        var writer = new WireWriter();
        writer.WriteBytes(header[..6]);
        WriteUInt16(writer, checked((ushort)name.Length), bigEndian);
        WriteUInt16(writer, checked((ushort)data.Length), bigEndian);
        writer.WriteBytes(header[10..12]);
        foreach (var field in (byte[][])[name, data])
        {
            writer.WriteBytes(field);
            writer.WriteZeros(Padded(field.Length) - field.Length);
        }

        return writer.ToArray();
    }

    private static int Padded(int length) => (length + 3) & ~3;

    private static ushort ReadUInt16(ReadOnlySpan<byte> bytes, bool bigEndian) => bigEndian
        ? BinaryPrimitives.ReadUInt16BigEndian(bytes)
        : BinaryPrimitives.ReadUInt16LittleEndian(bytes);

    private static void WriteUInt16(WireWriter writer, ushort value, bool bigEndian)
    {
        if (bigEndian)
        {
            writer.WriteUInt16BigEndian(value);
        }
        else
        {
            writer.WriteUInt16LittleEndian(value);
        }
    }
}
