using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Devolutions.IronMsrpc.Interfaces.Services;

/// <summary>
/// <c>encrypt_secret</c> and <c>decrypt_secret</c> (MS-LSAD 5.1.2): what hides the password of a service over a named pipe,
/// with the session key of SMB.
/// </summary>
internal static class ServiceSecret
{
    public const int KeySize = 16;

    private const int BlockSize = 8;

    /// <summary>The bytes of the session key that make a DES key.</summary>
    private const int KeyPartSize = 7;

    /// <summary>The length and the version, then the secret padded with zeros.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> sessionKey)
    {
        var clear = new byte[BlockSize + ((secret.Length + BlockSize - 1) / BlockSize * BlockSize)];
        try
        {
            BinaryPrimitives.WriteInt32LittleEndian(clear, secret.Length);
            BinaryPrimitives.WriteInt32LittleEndian(clear.AsSpan(4), 1);
            secret.CopyTo(clear.AsSpan(BlockSize));
            return Transform(clear, sessionKey, isEncrypting: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }
    }

    /// <summary>Null if the version or the length is wrong, as with another key.</summary>
    public static byte[]? Decrypt(ReadOnlySpan<byte> encrypted, ReadOnlySpan<byte> sessionKey)
    {
        if (encrypted.Length < BlockSize || encrypted.Length % BlockSize != 0)
        {
            return null;
        }

        var clear = Transform(encrypted, sessionKey, isEncrypting: false);
        var length = BinaryPrimitives.ReadUInt32LittleEndian(clear);
        var version = BinaryPrimitives.ReadUInt32LittleEndian(clear.AsSpan(4));
        return version == 1 && length <= clear.Length - BlockSize ? clear[BlockSize..(BlockSize + (int)length)] : null;
    }

    private static byte[] Transform(ReadOnlySpan<byte> data, ReadOnlySpan<byte> sessionKey, bool isEncrypting)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(sessionKey.Length, KeySize);
#pragma warning disable CA5351 // The protocol has no other cipher here. Packet privacy is what protects the password.
        using var des = DES.Create();
#pragma warning restore CA5351
        var result = new byte[data.Length];
        var key = new byte[BlockSize];
        var position = 0;
        for (var offset = 0; offset < data.Length; offset += BlockSize)
        {
            ExpandKey(sessionKey.Slice(position, KeyPartSize), key);
            des.Key = key;
            var block = data.Slice(offset, BlockSize);
            var output = result.AsSpan(offset, BlockSize);
            _ = isEncrypting
                ? des.EncryptEcb(block, output, PaddingMode.None)
                : des.DecryptEcb(block, output, PaddingMode.None);
            position = Advance(position);
        }

        CryptographicOperations.ZeroMemory(key);
        return result;
    }

    /// <summary>
    /// <c>des_ecb_lm</c> (MS-LSAD 5.1.3): 56 bits, 7 in each byte of the DES key, whose parity bits DES ignores.
    /// </summary>
    private static void ExpandKey(ReadOnlySpan<byte> part, Span<byte> key)
    {
        var bits = 0UL;
        foreach (var value in part)
        {
            bits = (bits << 8) | value;
        }

        for (var i = 0; i < key.Length; i++)
        {
            key[i] = (byte)(((bits >> (7 * (7 - i))) & 0x7F) << 1);
        }
    }

    /// <summary><c>AdvanceKey</c>: the parts wrap once the next one would go past the end of the key.</summary>
    private static int Advance(int position)
    {
        position += KeyPartSize;
        var overrun = position + KeyPartSize - KeySize;
        return overrun > 0 ? KeyPartSize - overrun : position;
    }
}
