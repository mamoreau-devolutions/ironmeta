using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Devolutions.IronMsrpc.Interfaces.Accounts;

/// <summary>
/// The passwords in <c>SamrUnicodeChangePasswordUser2</c> (MS-SAMR 3.1.5.10.3, 2.2.6.21, 3.2.2.1), for servers without the
/// call with AES. The protocol prescribes RC4 and DES, with hashes in MD4 as the keys: all are broken.
/// </summary>
public sealed class LegacyEncryptedPassword
{
    internal const int HashSize = Md4.HashLength;

    /// <summary><c>SAMPR_ENCRYPTED_USER_PASSWORD</c>: the characters at the end of a buffer, then their length.</summary>
    internal const int PasswordSize = BufferSize + sizeof(uint);
    private const int BufferSize = sizeof(char) * EncryptedPassword.MaxLength;

    /// <summary><c>NewPasswordEncryptedWithOldNt</c>: with RC4.</summary>
    public byte[]? NewPassword { get; set; }

    /// <summary><c>OldNtOwfPasswordEncryptedWithNewNt</c>: with DES.</summary>
    public byte[]? OldHash { get; set; }

    /// <summary>Encrypts a new password with the hash of the old one, and that hash with the new one.</summary>
    /// <param name="password">The new password, of <see cref="EncryptedPassword.MaxLength"/> characters at most.</param>
    /// <param name="oldPassword">The old password.</param>
    public static LegacyEncryptedPassword Encrypt(string password, string oldPassword)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(oldPassword);
        if (password.Length > EncryptedPassword.MaxLength)
        {
            throw new ArgumentException($"a password has at most {EncryptedPassword.MaxLength} characters");
        }

        // Encrypted in place: nothing of the password stays there.
        var buffer = RandomNumberGenerator.GetBytes(PasswordSize);
        var length = sizeof(char) * password.Length;
        PasswordText.Write(password, buffer.AsSpan(BufferSize - length));
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(BufferSize), length);
        var oldHash = HashOf(oldPassword);
        try
        {
            using var rc4 = new Rc4(oldHash);
            rc4.Process(buffer);
            return new LegacyEncryptedPassword
            {
                NewPassword = buffer,
                OldHash = CryptHash(oldHash, password, isEncrypting: true),
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(oldHash);
        }
    }

    /// <summary>The new password; null if the old one is another.</summary>
    public string? Decrypt(string oldPassword)
    {
        ArgumentNullException.ThrowIfNull(oldPassword);
        if (NewPassword is not { Length: PasswordSize } || OldHash is not { Length: HashSize })
        {
            return null;
        }

        var hash = HashOf(oldPassword);
        var clear = (byte[])NewPassword.Clone();
        byte[]? sent = null;
        try
        {
            using var rc4 = new Rc4(hash);
            rc4.Process(clear);
            var length = BinaryPrimitives.ReadUInt32LittleEndian(clear.AsSpan(BufferSize));
            if (length > BufferSize || length % sizeof(char) != 0)
            {
                return null;
            }

            var password = PasswordText.Read(clear.AsSpan(BufferSize - (int)length, (int)length));
            sent = CryptHash(OldHash, password, isEncrypting: false);
            return CryptographicOperations.FixedTimeEquals(sent, hash) ? password : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(sent);
        }
    }

    /// <summary><c>NTOWFv1</c>: MD4 over the characters of the password.</summary>
    internal static byte[] HashOf(string password)
    {
        var bytes = new byte[sizeof(char) * password.Length];
        PasswordText.Write(password, bytes);
        try
        {
            return Md4.HashData(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// <c>ENCRYPTED_NT_OWF_PASSWORD</c>: a hash, each half of which is encrypted with 7 bytes of the hash of a password.
    /// </summary>
    private static byte[] CryptHash(byte[] hash, string password, bool isEncrypting)
    {
        var keys = HashOf(password);
        try
        {
            return [.. CryptBlock(hash.AsSpan(0, 8), keys.AsSpan(0, 7), isEncrypting),
                .. CryptBlock(hash.AsSpan(8, 8), keys.AsSpan(7, 7), isEncrypting)];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    /// <summary>
    /// DES of a block, with a key of 7 bytes, each 7 bits of which are a byte of the DES key, whose parity bits DES ignores.
    /// </summary>
    internal static byte[] CryptBlock(ReadOnlySpan<byte> block, ReadOnlySpan<byte> part, bool isEncrypting)
    {
        var bits = 0UL;
        foreach (var value in part)
        {
            bits = (bits << 8) | value;
        }

        var key = new byte[8];
        for (var i = 0; i < key.Length; i++)
        {
            key[i] = (byte)(((bits >> (7 * (7 - i))) & 0x7F) << 1);
        }

#pragma warning disable CA5351 // DES is what the protocol prescribes.
        using var des = DES.Create();
#pragma warning restore CA5351
        try
        {
            des.Key = key;
            return isEncrypting ? des.EncryptEcb(block, PaddingMode.None) : des.DecryptEcb(block, PaddingMode.None);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
