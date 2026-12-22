using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Accounts;

/// <summary>
/// <c>SAMPR_ENCRYPTED_PASSWORD_AES</c> (MS-SAMR 2.2.6.32): a password, encrypted with AEAD-AES-256-CBC-HMAC-SHA512 (3.2.2.4)
/// under the session key of SMB.
/// </summary>
public sealed class EncryptedPassword
{
    /// <summary><c>SAM_MAX_PASSWORD_LENGTH</c>, in characters.</summary>
    public const int MaxLength = 256;

    internal static readonly NdrType<EncryptedPassword> Ndr = Struct<EncryptedPassword>()
        .Field(FixedBytes(HMACSHA512.HashSizeInBytes), p => p.AuthData, (p, v) => p.AuthData = v)
        .Field(FixedBytes(SaltSize), p => p.Salt, (p, v) => p.Salt = v)
        .Field(U32, p => (uint)(p.Cipher?.Length ?? 0), (_, _) => { })
        .Field(Unique(ConformantBytes), p => p.Cipher, (p, v) => p.Cipher = v)
        .Field(U64, p => p.Pbkdf2Iterations, (p, v) => p.Pbkdf2Iterations = v);

    private const int SaltSize = 16;

    /// <summary><c>SAMPR_USER_PASSWORD_AES</c>: the length of the password, then its buffer.</summary>
    private const int ClearSize = sizeof(ushort) + (sizeof(char) * MaxLength);

    /// <summary><c>versionbyte</c>, and its length.</summary>
    private const byte Version = 1;
    private const byte VersionLength = 1;

    private static ReadOnlySpan<byte> EncryptionKeyLabel =>
        "Microsoft SAM encryption key AEAD-AES-256-CBC-HMAC-SHA512 16\0"u8;

    private static ReadOnlySpan<byte> MacKeyLabel => "Microsoft SAM MAC key AEAD-AES-256-CBC-HMAC-SHA512 16\0"u8;

    /// <summary>The code that authenticates the rest.</summary>
    public byte[] AuthData { get; set; } = new byte[HMACSHA512.HashSizeInBytes];

    /// <summary>The initialization vector.</summary>
    public byte[] Salt { get; set; } = new byte[SaltSize];

    public byte[]? Cipher { get; set; }

    /// <summary>Not used here: the key does not come from a password.</summary>
    public ulong Pbkdf2Iterations { get; set; }

    /// <summary>Encrypts a password.</summary>
    /// <param name="password">The password, of <see cref="MaxLength"/> characters at most.</param>
    /// <param name="sessionKey">The session key of SMB: see <see cref="RpcClient.GetSessionKey"/>.</param>
    public static EncryptedPassword Encrypt(string password, ReadOnlySpan<byte> sessionKey)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (password.Length > MaxLength)
        {
            throw new ArgumentException($"a password has at most {MaxLength} characters");
        }

        // Random bytes after the password.
        var clear = RandomNumberGenerator.GetBytes(ClearSize);
        var (encryptionKey, macKey) = DeriveKeys(sessionKey);
        try
        {
            BinaryPrimitives.WriteUInt16LittleEndian(clear, (ushort)(sizeof(char) * password.Length));
            Encoding.Unicode.GetBytes(password, clear.AsSpan(sizeof(ushort)));
            using var aes = Aes.Create();
            aes.Key = encryptionKey;
            var salt = RandomNumberGenerator.GetBytes(SaltSize);
            var cipher = aes.EncryptCbc(clear, salt);
            return new EncryptedPassword { AuthData = Authenticate(macKey, salt, cipher), Salt = salt, Cipher = cipher };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    /// <summary>The password; null if it was altered, or encrypted with another key.</summary>
    public string? Decrypt(ReadOnlySpan<byte> sessionKey)
    {
        var (encryptionKey, macKey) = DeriveKeys(sessionKey);
        byte[]? clear = null;
        try
        {
            if (Cipher is null
                || !CryptographicOperations.FixedTimeEquals(Authenticate(macKey, Salt, Cipher), AuthData))
            {
                return null;
            }

            using var aes = Aes.Create();
            aes.Key = encryptionKey;
            clear = aes.DecryptCbc(Cipher, Salt);
            if (clear.Length != ClearSize)
            {
                return null;
            }

            var length = BinaryPrimitives.ReadUInt16LittleEndian(clear);
            return length % sizeof(char) == 0 && length <= ClearSize - sizeof(ushort)
                ? Encoding.Unicode.GetString(clear, sizeof(ushort), length)
                : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static (byte[] EncryptionKey, byte[] MacKey) DeriveKeys(ReadOnlySpan<byte> sessionKey)
    {
        var full = HMACSHA512.HashData(sessionKey, EncryptionKeyLabel);
        var encryptionKey = full[..32];
        CryptographicOperations.ZeroMemory(full);
        return (encryptionKey, HMACSHA512.HashData(sessionKey, MacKeyLabel));
    }

    private static byte[] Authenticate(byte[] macKey, byte[] salt, byte[] cipher) =>
        HMACSHA512.HashData(macKey, (byte[])[Version, .. salt, .. cipher, VersionLength]);
}

/// <summary><c>SAMPR_USER_INTERNAL7_INFORMATION</c>: the password to give to a user.</summary>
public sealed class UserPassword
{
    internal static readonly NdrType<UserPassword> Ndr = Struct<UserPassword>()
        .Field(EncryptedPassword.Ndr, p => p.Password, (p, v) => p.Password = v)
        .Field(Bool, p => p.IsExpired, (p, v) => p.IsExpired = v);

    public EncryptedPassword Password { get; set; } = new();

    /// <summary>Whether the user has to change it at the next logon.</summary>
    public bool IsExpired { get; set; }
}
