using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// The password of a local administrator that Windows LAPS manages: the text of <c>msLAPS-Password</c>, and of what
/// <see cref="LapsEncryptedPassword"/> decrypts to.
/// </summary>
public sealed record LapsPassword
{
    /// <summary>The attribute that holds it in clear, for those who may read it.</summary>
    public const string AttributeName = "msLAPS-Password";

    /// <summary>The local account.</summary>
    public required string AccountName { get; init; }

    public required string Password { get; init; }

    /// <summary>When the password was set; null when the text does not say.</summary>
    public DateTimeOffset? UpdateTime { get; init; }

    /// <summary>Reads the JSON text of the attribute (MS-ADA2 2.64).</summary>
    /// <exception cref="LdapFormatException">It is something else.</exception>
    public static LapsPassword Parse(ReadOnlySpan<byte> json)
    {
        string? account = null;
        string? password = null;
        DateTimeOffset? time = null;
        try
        {
            var reader = new Utf8JsonReader(json);
            _ = reader.Read() && reader.TokenType == JsonTokenType.StartObject ? true : throw new JsonException();
            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                var name = reader.GetString();
                reader.Read();
                switch (name)
                {
                    case "n":
                        account = reader.GetString();
                        break;
                    case "p":
                        password = reader.GetString();
                        break;
                    case "t":
                        time = long.TryParse(
                            reader.GetString(),
                            NumberStyles.AllowHexSpecifier,
                            CultureInfo.InvariantCulture,
                            out var ticks)
                            ? ActiveDirectory.FromFileTime(ticks)
                            : null;
                        break;
                    default:
                        reader.Skip();
                        break;
                }
            }

            // Throws when something follows the object.
            _ = reader.Read();
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
            // Not the text of the error, which can quote the password.
            throw new LdapFormatException("a LAPS password is not the JSON expected");
        }

        return new LapsPassword
        {
            AccountName = account ?? throw new LdapFormatException("a LAPS password without an account"),
            Password = password ?? throw new LdapFormatException("a LAPS password without a password"),
            UpdateTime = time,
        };
    }

    /// <summary>
    /// Reads what decrypting <see cref="LapsEncryptedPassword.Blob"/> gives: the same JSON, in UTF-16 with a null
    /// behind.
    /// </summary>
    /// <exception cref="LdapFormatException">It is something else.</exception>
    public static LapsPassword ParseDecrypted(ReadOnlySpan<byte> plaintext) =>
        ActiveDirectory.DecodeUtf16(plaintext)?.TrimEnd('\0') is { } text
            ? Parse(System.Text.Encoding.UTF8.GetBytes(text))
            : throw new LdapFormatException("a decrypted LAPS password is not UTF-16");

    /// <summary>The account only.</summary>
    public override string ToString() => $"LapsPassword {{ AccountName = {AccountName} }}";
}

/// <summary>
/// A value of <c>msLAPS-EncryptedPassword</c>, or of its history and the attributes of the recovery mode password of
/// domain controllers (MS-ADA2 2.66).
/// </summary>
/// <param name="UpdateTime">When the password was set; null when the value is no date.</param>
/// <param name="Blob">
/// The encrypted password, for DPAPI-NG: <see cref="LapsPassword.ParseDecrypted"/> reads the result.
/// </param>
public sealed record LapsEncryptedPassword(DateTimeOffset? UpdateTime, byte[] Blob)
{
    public const string AttributeName = "msLAPS-EncryptedPassword";

    private const int HeaderLength = 16;

    /// <exception cref="LdapFormatException">The value is malformed.</exception>
    public static LapsEncryptedPassword Decode(ReadOnlySpan<byte> value)
    {
        if (value.Length < HeaderLength
            || BinaryPrimitives.ReadUInt32LittleEndian(value[8..]) is var length
                && length != value.Length - HeaderLength)
        {
            throw new LdapFormatException("an encrypted LAPS password does not have the size it says");
        }

        // The high half of the time comes first.
        var ticks = ((long)BinaryPrimitives.ReadUInt32LittleEndian(value) << 32)
            | BinaryPrimitives.ReadUInt32LittleEndian(value[4..]);
        return new LapsEncryptedPassword(ActiveDirectory.FromFileTime(ticks), value[HeaderLength..].ToArray());
    }
}

/// <summary>
/// The passwords of a group managed service account: the value of <c>msDS-ManagedPassword</c>
/// (<c>MSDS-MANAGEDPASSWORD_BLOB</c>, MS-ADTS 2.2.19), which a domain controller gives to those allowed to use the
/// account, over an encrypted connection.
/// </summary>
/// <remarks>
/// The passwords are 256 random bytes, seldom valid text: they are the UTF-16LE code units, for hashing or for
/// Windows functions, and must not go through a <see cref="string"/>.
/// </remarks>
public sealed class ManagedPassword
{
    public const string AttributeName = "msDS-ManagedPassword";

    private const int HeaderLength = 16;

    private ManagedPassword(byte[] current, byte[]? previous, TimeSpan queryInterval, TimeSpan unchangedInterval)
    {
        Current = current;
        Previous = previous;
        QueryInterval = queryInterval;
        UnchangedInterval = unchangedInterval;
    }

    /// <summary>The password, without the null that ends it.</summary>
    public byte[] Current { get; }

    /// <summary>The one before, which may still be in use; null when there is none.</summary>
    public byte[]? Previous { get; }

    /// <summary>After how long to read the password again.</summary>
    public TimeSpan QueryInterval { get; }

    /// <summary>
    /// For how long the password stays the same. Longer than <see cref="QueryInterval"/> in the last minutes of a password,
    /// when <see cref="Current"/> is already the next one.
    /// </summary>
    public TimeSpan UnchangedInterval { get; }

    /// <summary>
    /// The passwords, in the order to try them: in its last minutes, the one in use is <see cref="Previous"/> (MS-ADTS
    /// 3.1.1.4.5.39).
    /// </summary>
    public IEnumerable<byte[]> InOrder()
    {
        if (Previous is null)
        {
            return [Current];
        }

        return UnchangedInterval > QueryInterval ? [Previous, Current] : [Current, Previous];
    }

    /// <summary>Clears the passwords.</summary>
    public void Clear()
    {
        CryptographicOperations.ZeroMemory(Current);
        CryptographicOperations.ZeroMemory(Previous);
    }

    /// <exception cref="LdapFormatException">The value is malformed.</exception>
    public static ManagedPassword Decode(ReadOnlySpan<byte> value)
    {
        if (value.Length < HeaderLength
            || BinaryPrimitives.ReadUInt16LittleEndian(value) != 1
            || BinaryPrimitives.ReadUInt32LittleEndian(value[4..]) != value.Length)
        {
            throw new LdapFormatException("not a managed password of version 1");
        }

        var current = BinaryPrimitives.ReadUInt16LittleEndian(value[8..]);
        var previous = BinaryPrimitives.ReadUInt16LittleEndian(value[10..]);
        return new ManagedPassword(
            Password(value, current),
            previous == 0 ? null : Password(value, previous),
            Interval(value, BinaryPrimitives.ReadUInt16LittleEndian(value[12..])),
            Interval(value, BinaryPrimitives.ReadUInt16LittleEndian(value[14..])));
    }

    private static byte[] Password(ReadOnlySpan<byte> value, int offset)
    {
        for (var end = offset; offset >= HeaderLength && end + 1 < value.Length; end += 2)
        {
            if (value[end] == 0 && value[end + 1] == 0)
            {
                return value[offset..end].ToArray();
            }
        }

        throw new LdapFormatException("a managed password has no end");
    }

    private static TimeSpan Interval(ReadOnlySpan<byte> value, int offset) =>
        offset >= HeaderLength && offset <= value.Length - 8
            ? TimeSpan.FromTicks(BinaryPrimitives.ReadInt64LittleEndian(value[offset..]))
            : throw new LdapFormatException("an interval of a managed password is out of bounds");
}
