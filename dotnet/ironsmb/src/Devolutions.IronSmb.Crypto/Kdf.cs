using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Devolutions.IronSmb.Crypto;

/// <summary>
/// SP800-108 key derivation in counter mode with HMAC-SHA256 and <c>r = 32</c> ([MS-SMB2] 3.1.4.2).
/// </summary>
public static class Kdf
{
    /// <summary>
    /// Derives <paramref name="outputLength"/> bytes. <paramref name="label"/> and <paramref name="context"/> must
    /// include their terminating NUL where the specification counts it.
    /// </summary>
    public static byte[] Derive(
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, int outputLength)
    {
        // Counter || label || 0 || context || L: the counter is replaced for each block.
        var input = new byte[4 + label.Length + 1 + context.Length + 4];
        label.CopyTo(input.AsSpan(4));
        context.CopyTo(input.AsSpan(4 + label.Length + 1));
        BinaryPrimitives.WriteUInt32BigEndian(input.AsSpan(input.Length - 4), checked((uint)outputLength * 8));

        var output = new byte[outputLength];
        Span<byte> block = stackalloc byte[HMACSHA256.HashSizeInBytes];
        uint counter = 1;
        for (var rest = output.AsSpan(); !rest.IsEmpty; counter++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(input, counter);
            HMACSHA256.HashData(key, input, block);
            var count = Math.Min(rest.Length, block.Length);
            block[..count].CopyTo(rest);
            rest = rest[count..];
        }

        CryptographicOperations.ZeroMemory(block);
        return output;
    }
}
