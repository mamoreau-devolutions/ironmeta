using System.Security.Cryptography;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>A key, with what is derived from it for each use (RFC 3961 5.3).</summary>
internal sealed class KerberosKey : IDisposable
{
    private readonly byte[] _value;
    private readonly Dictionary<int, UsageKeys> _keys = [];
    private readonly Dictionary<int, byte[]> _checksumKeys = [];

    /// <summary>Takes the array, and clears it in the end.</summary>
    internal KerberosKey(EncryptionType type, byte[] value)
    {
        if (value.Length != type.KeyLength)
        {
            CryptographicOperations.ZeroMemory(value);
            throw SspiError.InvalidToken("a key does not have the size of its encryption type");
        }

        Type = type;
        _value = value;
    }

    internal EncryptionType Type { get; }

    /// <summary>The random block that messages start with, and the MAC that they end with.</summary>
    internal int Overhead => EncryptionType.BlockLength + Type.MacLength;

    internal ReadOnlySpan<byte> Value => _value;

    internal static KerberosKey Generate(EncryptionType type) =>
        new(type, RandomNumberGenerator.GetBytes(type.KeyLength));

    /// <summary>The first bytes of the HMAC of all the parts.</summary>
    internal byte[] ComputeChecksum(int usage, ReadOnlySpan<byte> data, ReadOnlySpan<byte> more = default)
    {
        if (!_checksumKeys.TryGetValue(usage, out var key))
        {
            key = Type.DeriveChecksumKey(_value, usage);
            _checksumKeys.Add(usage, key);
        }

        using var mac = Type.CreateMac(key);
        mac.AppendData(data);
        mac.AppendData(more);
        return Finish(mac);
    }

    internal bool VerifyChecksum(
        int usage, ReadOnlySpan<byte> checksum, ReadOnlySpan<byte> data, ReadOnlySpan<byte> more = default) =>
        CryptographicOperations.FixedTimeEquals(ComputeChecksum(usage, data, more), checksum);

    /// <summary>A random block and the data, encrypted, then the MAC.</summary>
    internal byte[] Encrypt(int usage, ReadOnlySpan<byte> data)
    {
        var message = new byte[checked(Overhead + data.Length)];
        data.CopyTo(message.AsSpan(EncryptionType.BlockLength));
        Encrypt(usage, message, default, 0, default);
        return message;
    }

    /// <summary>
    /// Encrypts a message in place: it has room for the random block, the data, then room for the MAC. The MAC also
    /// covers what is before and after the first <paramref name="partLength"/> bytes of data, and is sent apart.
    /// </summary>
    internal void Encrypt(
        int usage, Span<byte> message, ReadOnlySpan<byte> prefix, int partLength, ReadOnlySpan<byte> suffix)
    {
        var keys = GetKeys(usage);
        var clear = message[..^Type.MacLength];
        RandomNumberGenerator.Fill(clear[..EncryptionType.BlockLength]);
        var mac = Type.IsEncryptThenMac ? null : ComputeMac(keys, clear, prefix, partLength, suffix);
        CipherTextStealing.Encrypt(keys.Aes, clear);
        mac ??= ComputeMac(keys, clear, prefix, partLength, suffix);
        mac.CopyTo(message[clear.Length..]);
    }

    /// <summary>
    /// The data of a message, or a <see cref="Devolutions.IronMeta.Security.SecurityContextException"/>.
    /// </summary>
    internal byte[] Decrypt(int usage, ReadOnlySpan<byte> message)
    {
        var copy = message.ToArray();
        try
        {
            return Decrypt(usage, copy, default, 0, default).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    /// <summary>
    /// Decrypts a message in place, and returns the part of it that is the data. The other parameters are those of
    /// <see cref="Encrypt(int, Span{byte}, ReadOnlySpan{byte}, int, ReadOnlySpan{byte})"/>.
    /// </summary>
    /// <remarks>After a failure, the message is of no use, and may have data that is not authentic.</remarks>
    internal Span<byte> Decrypt(
        int usage, Span<byte> message, ReadOnlySpan<byte> prefix, int partLength, ReadOnlySpan<byte> suffix)
    {
        if (message.Length < Overhead || message.Length - Overhead < partLength)
        {
            throw SspiError.MessageAltered("an encrypted message is too short");
        }

        var keys = GetKeys(usage);
        var text = message[..^Type.MacLength];
        if (!Type.IsEncryptThenMac)
        {
            CipherTextStealing.Decrypt(keys.Aes, text);
        }

        var mac = ComputeMac(keys, text, prefix, partLength, suffix);
        if (!CryptographicOperations.FixedTimeEquals(mac, message[text.Length..]))
        {
            throw SspiError.MessageAltered("an encrypted message was altered, or is for another key");
        }

        if (Type.IsEncryptThenMac)
        {
            CipherTextStealing.Decrypt(keys.Aes, text);
        }

        return text[EncryptionType.BlockLength..];
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_value);
        foreach (var keys in _keys.Values)
        {
            keys.Aes.Dispose();
            CryptographicOperations.ZeroMemory(keys.Integrity);
        }

        foreach (var key in _checksumKeys.Values)
        {
            CryptographicOperations.ZeroMemory(key);
        }

        _keys.Clear();
        _checksumKeys.Clear();
    }

    /// <param name="text">The random block and the data, encrypted or not as the type has it.</param>
    private byte[] ComputeMac(
        UsageKeys keys, ReadOnlySpan<byte> text, ReadOnlySpan<byte> prefix, int partLength, ReadOnlySpan<byte> suffix)
    {
        using var mac = Type.CreateMac(keys.Integrity);
        if (Type.IsEncryptThenMac)
        {
            // The initial state of the cipher.
            mac.AppendData(stackalloc byte[EncryptionType.BlockLength]);
        }

        mac.AppendData(text[..EncryptionType.BlockLength]);
        mac.AppendData(prefix);
        mac.AppendData(text.Slice(EncryptionType.BlockLength, partLength));
        mac.AppendData(suffix);
        mac.AppendData(text[(EncryptionType.BlockLength + partLength)..]);
        return Finish(mac);
    }

    private byte[] Finish(IncrementalHash mac)
    {
        Span<byte> hash = stackalloc byte[mac.HashLengthInBytes];
        _ = mac.GetHashAndReset(hash);
        return hash[..Type.MacLength].ToArray();
    }

    private UsageKeys GetKeys(int usage)
    {
        if (!_keys.TryGetValue(usage, out var keys))
        {
            var encryption = Type.DeriveEncryptionKey(_value, usage);
            keys = new UsageKeys(EncryptionType.CreateAes(encryption), Type.DeriveIntegrityKey(_value, usage));
            CryptographicOperations.ZeroMemory(encryption);
            _keys.Add(usage, keys);
        }

        return keys;
    }

    private readonly record struct UsageKeys(Aes Aes, byte[] Integrity);
}

/// <summary>
/// AES in CBC mode with the ciphertext stealing of RFC 3962 5 (CBC-CS3), and an IV of zeros: the last two blocks change
/// places, and what the padding added to the data is left out.
/// </summary>
internal static class CipherTextStealing
{
    private const int BlockLength = EncryptionType.BlockLength;

    private static readonly byte[] s_iv = new byte[BlockLength];

    /// <param name="data">At least one block, encrypted in place.</param>
    internal static void Encrypt(Aes aes, Span<byte> data)
    {
        if (data.Length == BlockLength)
        {
            _ = aes.EncryptCbc(data, s_iv, data, PaddingMode.None);
            return;
        }

        // All blocks but the last, which is made of the rest of the data and padding.
        var last = GetLastLength(data.Length);
        var head = data[..^last];
        _ = aes.EncryptCbc(head, s_iv, head, PaddingMode.None);
        Span<byte> before = stackalloc byte[BlockLength];
        head[^BlockLength..].CopyTo(before);
        Span<byte> block = stackalloc byte[BlockLength];
        block.Clear();
        data[^last..].CopyTo(block);
        Xor(block, before);
        _ = aes.EncryptEcb(block, head[^BlockLength..], PaddingMode.None);
        before[..last].CopyTo(data[^last..]);
        CryptographicOperations.ZeroMemory(block);
    }

    internal static void Decrypt(Aes aes, Span<byte> data)
    {
        if (data.Length == BlockLength)
        {
            _ = aes.DecryptCbc(data, s_iv, data, PaddingMode.None);
            return;
        }

        var last = GetLastLength(data.Length);
        var head = data[..^last];
        Span<byte> block = stackalloc byte[BlockLength];
        _ = aes.DecryptEcb(head[^BlockLength..], block, PaddingMode.None);

        // The padding was zeros, so the end of this block is that of the one before, encrypted.
        Span<byte> before = stackalloc byte[BlockLength];
        block.CopyTo(before);
        data[^last..].CopyTo(before);
        Xor(block, before);
        before.CopyTo(head[^BlockLength..]);
        _ = aes.DecryptCbc(head, s_iv, head, PaddingMode.None);
        block[..last].CopyTo(data[^last..]);
        CryptographicOperations.ZeroMemory(block);
    }

    private static int GetLastLength(int length) => length % BlockLength is var rest and not 0 ? rest : BlockLength;

    private static void Xor(Span<byte> block, ReadOnlySpan<byte> other)
    {
        for (var i = 0; i < block.Length; i++)
        {
            block[i] ^= other[i];
        }
    }
}
