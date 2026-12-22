using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// The MIC tokens of Kerberos (<c>GSS_GetMIC</c>, RFC 4121 4.2.6.1), which the native library cannot make: it only encrypts.
/// For the AES types of RFC 3962 only, the others that the library has being obsolete.
/// </summary>
internal static class KerberosSignature
{
    /// <summary>The header, and a HMAC-SHA1 cut to 96 bits.</summary>
    internal const int TokenLength = HeaderLength + ChecksumLength;

    private const int HeaderLength = 16;
    private const int ChecksumLength = 12;
    private const int BlockLength = 16;

    private const byte SentByAcceptor = 1;
    private const byte Sealed = 2;
    private const byte AcceptorSubkey = 4;

    private const int AcceptorSignUsage = 23;
    private const int InitiatorSignUsage = 25;

    /// <summary>
    /// The token of one side. The key is the acceptor's subkey (<paramref name="hasAcceptorSubkey"/>), unless the client did not
    /// ask for mutual authentication.
    /// </summary>
    internal static byte[] Sign(
        ReadOnlySpan<byte> sessionKey,
        ulong sequenceNumber,
        ReadOnlySpan<byte> data,
        bool isServer = false,
        bool hasAcceptorSubkey = true)
    {
        var token = new byte[TokenLength];
        var flags = (byte)((isServer ? SentByAcceptor : 0) | (hasAcceptorSubkey ? AcceptorSubkey : 0));
        ReadOnlySpan<byte> start = [4, 4, flags, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        start.CopyTo(token);
        BinaryPrimitives.WriteUInt64BigEndian(token.AsSpan(8), sequenceNumber);
        ComputeChecksum(
            sessionKey,
            isServer ? AcceptorSignUsage : InitiatorSignUsage,
            data,
            token.AsSpan(0, HeaderLength),
            token.AsSpan(HeaderLength));
        return token;
    }

    /// <summary>
    /// Whether a token of the peer's, the server unless <paramref name="isServer"/>, is right for the data. Its sequence number
    /// is for the caller to check. Our clients always ask for mutual authentication, so their server's key is its subkey. Other
    /// clients may not: both flags are right for a server, which has only one key anyway.
    /// </summary>
    internal static bool Verify(
        ReadOnlySpan<byte> sessionKey,
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> token,
        bool isServer = false)
    {
        if (token.Length != TokenLength
            || token[0] != 4
            || token[1] != 4
            || (token[2] & (SentByAcceptor | Sealed)) != (isServer ? 0 : SentByAcceptor)
            || (!isServer && (token[2] & AcceptorSubkey) == 0)
            || token[3..8].ContainsAnyExcept((byte)0xFF))
        {
            return false;
        }

        Span<byte> expected = stackalloc byte[ChecksumLength];
        ComputeChecksum(
            sessionKey, isServer ? InitiatorSignUsage : AcceptorSignUsage, data, token[..HeaderLength], expected);
        return CryptographicOperations.FixedTimeEquals(expected, token[HeaderLength..]);
    }

    /// <summary>The key derivation of RFC 3961 5.1 for AES: <c>DK(key, constant)</c>.</summary>
    internal static byte[] DeriveKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> constant)
    {
        if (key.Length is not (16 or 32))
        {
            throw new NotSupportedException("Kerberos signatures are only supported with AES session keys");
        }

        using var aes = Aes.Create();
        var keyCopy = key.ToArray();
        try
        {
            aes.Key = keyCopy;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }

        // Each block is the encryption of the one before, which makes a single block of CBC with no IV: ECB.
        var derived = new byte[key.Length];
        Span<byte> block = stackalloc byte[BlockLength];
        Fold(constant, block);
        for (var offset = 0; offset < derived.Length; offset += BlockLength)
        {
            aes.EncryptEcb(block, derived.AsSpan(offset, BlockLength), PaddingMode.None);
            derived.AsSpan(offset, BlockLength).CopyTo(block);
        }

        CryptographicOperations.ZeroMemory(block);
        return derived;
    }

    /// <summary>
    /// <c>n-fold</c> (RFC 3961 5.1): the ones' complement sum of the output-sized pieces of the input, repeated with a
    /// rotation of 13 more bits each time until both sizes divide the length.
    /// </summary>
    internal static void Fold(ReadOnlySpan<byte> input, Span<byte> output)
    {
        var length = input.Length / (int)BigInteger.GreatestCommonDivisor(input.Length, output.Length) * output.Length;
        var bits = input.Length * 8;
        output.Clear();
        var carry = 0;
        for (var i = length - 1; i >= 0; i--)
        {
            // Byte i of the repetition: its copy is rotated right by 13 bits for each copy before it.
            var start = ((i % input.Length * 8) - (13 * (i / input.Length) % bits) + bits) % bits;
            var value = (((input[start / 8] << 8) | input[((start / 8) + 1) % input.Length]) >> (8 - (start % 8))) & 0xFF;
            carry += output[i % output.Length] + value;
            output[i % output.Length] = (byte)carry;
            carry >>= 8;
        }

        for (var i = output.Length - 1; carry != 0; i = i == 0 ? output.Length - 1 : i - 1)
        {
            carry += output[i];
            output[i] = (byte)carry;
            carry >>= 8;
        }
    }

    private static void ComputeChecksum(
        ReadOnlySpan<byte> sessionKey, int usage, ReadOnlySpan<byte> data, ReadOnlySpan<byte> header, Span<byte> checksum)
    {
        Span<byte> constant = stackalloc byte[5];
        BinaryPrimitives.WriteInt32BigEndian(constant, usage);
        constant[4] = 0x99;
        var key = DeriveKey(sessionKey, constant);
        try
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, key);
            hmac.AppendData(data);
            hmac.AppendData(header);
            Span<byte> hash = stackalloc byte[HMACSHA1.HashSizeInBytes];
            _ = hmac.GetHashAndReset(hash);
            hash[..ChecksumLength].CopyTo(checksum);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
