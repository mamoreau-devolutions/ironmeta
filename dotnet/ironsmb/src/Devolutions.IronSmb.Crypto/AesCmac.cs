using System.Security.Cryptography;

namespace Devolutions.IronSmb.Crypto;

/// <summary>
/// AES-CMAC ([RFC 4493], NIST SP 800-38B), which .NET does not have: CBC-MAC over AES from .NET, with the last block
/// masked by a subkey.
/// </summary>
internal static class AesCmac
{
    public const int TagSize = 16;

    private const int BlockSize = 16;
    private const int ChunkSize = 4096;

    /// <summary>The tag of <paramref name="first"/> followed by <paramref name="second"/>.</summary>
    public static void Compute(
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, Span<byte> tag)
    {
        using var aes = Aes.Create();
        aes.Key = key.ToArray();
        Span<byte> buffer = stackalloc byte[ChunkSize];
        Span<byte> state = stackalloc byte[BlockSize];
        state.Clear();

        var filled = Absorb(aes, first, buffer, 0, state);
        filled = Absorb(aes, second, buffer, filled, state);

        // At least one byte is left in the buffer, unless the message is empty.
        var last = Math.Max((filled - 1) / BlockSize, 0) * BlockSize;
        if (last > 0)
        {
            Encrypt(aes, buffer[..last], state);
        }

        Span<byte> block = stackalloc byte[BlockSize];
        block.Clear();
        buffer[last..filled].CopyTo(block);

        Span<byte> subkey = stackalloc byte[BlockSize];
        subkey.Clear();
        aes.EncryptEcb(subkey, subkey, PaddingMode.None);
        Double(subkey);
        if (filled - last < BlockSize)
        {
            block[filled - last] = 0x80;
            Double(subkey);
        }

        for (var i = 0; i < BlockSize; i++)
        {
            block[i] ^= (byte)(subkey[i] ^ state[i]);
        }

        aes.EncryptEcb(block, tag, PaddingMode.None);
        CryptographicOperations.ZeroMemory(subkey);
    }

    /// <summary>Fills the buffer, and processes it when it is full and more data follows.</summary>
    private static int Absorb(Aes aes, ReadOnlySpan<byte> data, Span<byte> buffer, int filled, Span<byte> state)
    {
        while (!data.IsEmpty)
        {
            if (filled == buffer.Length)
            {
                Encrypt(aes, buffer, state);
                filled = 0;
            }

            var count = Math.Min(data.Length, buffer.Length - filled);
            data[..count].CopyTo(buffer[filled..]);
            data = data[count..];
            filled += count;
        }

        return filled;
    }

    /// <summary>Continues the CBC chain over whole blocks, keeping its last block.</summary>
    private static void Encrypt(Aes aes, ReadOnlySpan<byte> blocks, Span<byte> state)
    {
        Span<byte> output = stackalloc byte[ChunkSize];
        var written = aes.EncryptCbc(blocks, state, output, PaddingMode.None);
        output.Slice(written - BlockSize, BlockSize).CopyTo(state);
    }

    /// <summary>Multiplies by x in GF(2^128).</summary>
    private static void Double(Span<byte> block)
    {
        var carry = 0;
        for (var i = BlockSize - 1; i >= 0; i--)
        {
            var value = (block[i] << 1) | carry;
            carry = value >> 8;
            block[i] = (byte)value;
        }

        block[^1] ^= (byte)(carry * 0x87);
    }
}
