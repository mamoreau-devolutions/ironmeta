using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Devolutions.IronMsrpc.Interfaces.Netlogon;

/// <summary>
/// The cryptography of the secure channel (MS-NRPC 3.1.4), only with AES-128 and HMAC-SHA256: DES, RC4 and the session key
/// of MD5 are not here.
/// </summary>
internal static class NetlogonCryptography
{
    public const int CredentialSize = 8;

    /// <summary>
    /// Whether the first 5 bytes are all the same, such as zeros: with the fixed initialization vector of the credentials,
    /// one of 256 keys encrypts zeros to zeros, so that such a challenge can be answered without the key (3.1.4.1).
    /// </summary>
    public static bool IsWeak(ReadOnlySpan<byte> credential) => !credential[1..5].ContainsAnyExcept(credential[0]);

    /// <summary>A random challenge that is not weak.</summary>
    public static byte[] CreateChallenge()
    {
        byte[] challenge;
        do
        {
            challenge = RandomNumberGenerator.GetBytes(CredentialSize);
        }
        while (IsWeak(challenge));

        return challenge;
    }

    /// <summary><c>ComputeSessionKey</c> with AES (3.1.4.3.1).</summary>
    public static byte[] SessionKey(byte[] passwordHash, byte[] client, byte[] server)
    {
        var hash = HMACSHA256.HashData(passwordHash, (byte[])[.. client, .. server]);
        var key = hash[..16];
        CryptographicOperations.ZeroMemory(hash);
        return key;
    }

    /// <summary><c>ComputeNetlogonCredential</c> with AES (3.1.4.4.1).</summary>
    public static byte[] Credential(byte[] key, ReadOnlySpan<byte> input)
    {
        var output = input.ToArray();
        Encrypt(key, new byte[16], output);
        return output;
    }

    /// <summary>AES-128 in 8-bit CFB mode, in place.</summary>
    public static void Encrypt(byte[] key, ReadOnlySpan<byte> vector, Span<byte> data)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.EncryptCfb(data, vector, data, PaddingMode.None, feedbackSizeInBits: 8);
    }

    /// <inheritdoc cref="Encrypt"/>
    public static void Decrypt(byte[] key, ReadOnlySpan<byte> vector, Span<byte> data)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.DecryptCfb(data, vector, data, PaddingMode.None, feedbackSizeInBits: 8);
    }
}

/// <summary>
/// The credential that both sides keep, and change with each call that has an authenticator (MS-NRPC 3.1.4.5).
/// </summary>
/// <param name="key">The session key.</param>
/// <param name="client">The credential of the client from the start of the channel.</param>
internal sealed class CredentialChain(byte[] key, byte[] client)
{
    private byte[] _stored = [.. client];

    /// <summary>The authenticator of a call. The answer goes to <see cref="IsAnswer"/> before the next call.</summary>
    public NetlogonAuthenticator Next(uint timestamp)
    {
        _stored = Add(_stored, timestamp);
        return new() { Credential = NetlogonCryptography.Credential(key, _stored), Timestamp = timestamp };
    }

    /// <summary>
    /// Whether the server knows the key, and saw all the calls. Otherwise the channel is of no more use.
    /// </summary>
    public bool IsAnswer(NetlogonAuthenticator answer)
    {
        _stored = Add(_stored, 1);
        return CryptographicOperations.FixedTimeEquals(
            NetlogonCryptography.Credential(key, _stored), answer.Credential);
    }

    /// <summary>
    /// For a server: the authenticator of its answer, or null for a call that it must deny, and that leaves the chain as it
    /// was.
    /// </summary>
    public NetlogonAuthenticator? Accept(NetlogonAuthenticator authenticator)
    {
        var next = Add(_stored, authenticator.Timestamp);
        var expected = NetlogonCryptography.Credential(key, next);
        if (NetlogonCryptography.IsWeak(expected)
            || !CryptographicOperations.FixedTimeEquals(expected, authenticator.Credential))
        {
            return null;
        }

        _stored = Add(next, 1);
        return new() { Credential = NetlogonCryptography.Credential(key, _stored) };
    }

    /// <summary>Only the first 4 bytes count, without a carry.</summary>
    private static byte[] Add(byte[] credential, uint number)
    {
        byte[] sum = [.. credential];
        BinaryPrimitives.WriteUInt32LittleEndian(sum, unchecked(BinaryPrimitives.ReadUInt32LittleEndian(sum) + number));
        return sum;
    }
}
