using System.Security.Cryptography;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Crypto;

/// <summary>The sizes of the keys of one direction, set by its cipher and MAC.</summary>
public readonly record struct PacketKeySizes(int Iv, int EncryptionKey, int IntegrityKey);

/// <summary>The keys of one direction, cleared when disposed of.</summary>
public sealed class DirectionKeys(byte[] iv, byte[] encryptionKey, byte[] integrityKey) : IDisposable
{
    public byte[] Iv => iv;

    public byte[] EncryptionKey => encryptionKey;

    public byte[] IntegrityKey => integrityKey;

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(iv);
        CryptographicOperations.ZeroMemory(encryptionKey);
        CryptographicOperations.ZeroMemory(integrityKey);
    }
}

/// <summary>The key derivation of RFC 4253 section 7.2.</summary>
public static class SessionKeys
{
    /// <summary>Derives the client to server keys: the letters A, C and E.</summary>
    public static DirectionKeys ClientToServer(KexOutput output, ReadOnlySpan<byte> sessionId, PacketKeySizes sizes) =>
        Derive(output, sessionId, sizes, 'A');

    /// <summary>Derives the server to client keys: the letters B, D and F.</summary>
    public static DirectionKeys ServerToClient(KexOutput output, ReadOnlySpan<byte> sessionId, PacketKeySizes sizes) =>
        Derive(output, sessionId, sizes, 'B');

    /// <summary>
    /// <c>K1 = HASH(K || H || letter || session_id)</c>, <c>Kn = HASH(K || H || K1 || ... || Kn-1)</c>, and the key is the
    /// start of <c>K1 || K2 || ...</c>.
    /// </summary>
    public static byte[] DeriveKey(KexOutput output, char letter, ReadOnlySpan<byte> sessionId, int length)
    {
        var key = new byte[length];
        var input = new WireWriter(512);
        var written = 0;
        while (written < length)
        {
            input.Clear();
            input.WriteBytes(output.Secret.Encoded);
            input.WriteBytes(output.ExchangeHash);
            if (written == 0)
            {
                input.WriteByte((byte)letter);
                input.WriteBytes(sessionId);
            }
            else
            {
                input.WriteBytes(key.AsSpan(0, written));
            }

            var digest = SshHash.HashData(output.Hash, input.WrittenSpan);
            var count = Math.Min(digest.Length, length - written);
            digest.AsSpan(0, count).CopyTo(key.AsSpan(written));
            written += count;
            CryptographicOperations.ZeroMemory(digest);
        }

        input.Clear();
        return key;
    }

    private static DirectionKeys Derive(KexOutput output, ReadOnlySpan<byte> sessionId, PacketKeySizes sizes, char first) => new(
        DeriveKey(output, first, sessionId, sizes.Iv),
        DeriveKey(output, (char)(first + 2), sessionId, sizes.EncryptionKey),
        DeriveKey(output, (char)(first + 4), sessionId, sizes.IntegrityKey));
}
