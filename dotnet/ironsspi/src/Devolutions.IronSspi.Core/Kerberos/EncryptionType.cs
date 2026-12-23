using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>
/// The encryption types that are supported: AES with the HMAC-SHA1 of RFC 3962, or the HMAC-SHA2 of RFC 8009. Those
/// with DES, 3DES and RC4 are obsolete.
/// </summary>
internal sealed class EncryptionType
{
    internal const int BlockLength = 16;

    /// <summary>
    /// The most hashes that a password goes through. The KDC says how many, before anything proves that it is the KDC.
    /// </summary>
    private const int MaxIterations = 1_000_000;

    /// <summary>The purposes of a derived key, which follow the usage number (RFC 3961 5.3, RFC 8009 5).</summary>
    private const byte ChecksumPurpose = 0x99;
    private const byte EncryptionPurpose = 0xAA;
    private const byte IntegrityPurpose = 0x55;

    private readonly string _name;
    private readonly HashAlgorithmName _hash;
    private readonly int _defaultIterations;

    /// <summary>In bytes, of the keys for HMAC.</summary>
    private readonly int _macKeyLength;

    private EncryptionType(int id, string name, int keyLength, int checksumType)
    {
        Id = id;
        _name = name;
        KeyLength = keyLength;
        ChecksumType = checksumType;
        MacLength = 12;
        _macKeyLength = keyLength;
        _hash = HashAlgorithmName.SHA1;
        _defaultIterations = 4096;
    }

    private EncryptionType(int id, string name, int keyLength, int checksumType, HashAlgorithmName hash, int macLength)
        : this(id, name, keyLength, checksumType)
    {
        MacLength = macLength;
        _macKeyLength = macLength;
        _hash = hash;
        _defaultIterations = 32768;
        IsEncryptThenMac = true;
    }

    internal static EncryptionType Aes128Sha1 { get; } = new(17, "aes128-cts-hmac-sha1-96", 16, 15);

    internal static EncryptionType Aes256Sha1 { get; } = new(18, "aes256-cts-hmac-sha1-96", 32, 16);

    internal static EncryptionType Aes128Sha256 { get; } =
        new(19, "aes128-cts-hmac-sha256-128", 16, 19, HashAlgorithmName.SHA256, 16);

    internal static EncryptionType Aes256Sha384 { get; } =
        new(20, "aes256-cts-hmac-sha384-192", 32, 20, HashAlgorithmName.SHA384, 24);

    /// <summary>What a client offers, the best first.</summary>
    internal static IReadOnlyList<EncryptionType> All { get; } = [Aes256Sha384, Aes256Sha1, Aes128Sha256, Aes128Sha1];

    internal int Id { get; }

    internal int KeyLength { get; }

    /// <summary>The type of the checksums that a key of this type makes.</summary>
    internal int ChecksumType { get; }

    internal int MacLength { get; }

    /// <summary>
    /// Whether the MAC is over the encrypted data, as in RFC 8009. In RFC 3962, it is over the data before its
    /// encryption.
    /// </summary>
    internal bool IsEncryptThenMac { get; }

    internal static EncryptionType? Find(int id) => All.FirstOrDefault(type => type.Id == id);

    public override string ToString() => _name;

    /// <summary>The key of a password.</summary>
    /// <param name="parameters">Those of the KDC (<c>s2kparams</c>): how many times to hash.</param>
    internal KerberosKey DeriveKey(string password, string salt, ReadOnlySpan<byte> parameters)
    {
        var iterations = _defaultIterations;
        if (!parameters.IsEmpty)
        {
            // Fewer than the default would help who eavesdrops to guess the password.
            var value = parameters.Length == sizeof(uint) ? BinaryPrimitives.ReadUInt32BigEndian(parameters) : 0;
            if (value < _defaultIterations || value > MaxIterations)
            {
                throw SspiError.InvalidToken("the KDC asks for a way to derive the key of the password that is not accepted");
            }

            iterations = (int)value;
        }

        return DeriveKey(password, Encoding.UTF8.GetBytes(salt), iterations);
    }

    internal KerberosKey DeriveKey(string password, byte[] salt, int iterations)
    {
        var secret = Encoding.UTF8.GetBytes(password);
        byte[] seed = [];
        try
        {
            byte[] fullSalt = IsEncryptThenMac ? [.. Encoding.ASCII.GetBytes(_name), 0, .. salt] : salt;
            seed = Rfc2898DeriveBytes.Pbkdf2(secret, fullSalt, iterations, _hash, KeyLength);
            return new KerberosKey(this, Derive(seed, "kerberos"u8, KeyLength));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>The key of a secret that both sides agreed on (<c>octetstring2key</c>, RFC 4556 3.2.3.1).</summary>
    internal KerberosKey DeriveAgreedKey(ReadOnlySpan<byte> secret)
    {
        var key = new byte[KeyLength];
        Span<byte> block = stackalloc byte[SHA1.HashSizeInBytes];
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        for (var (offset, count) = (0, (byte)0); offset < key.Length; offset += block.Length, count++)
        {
            hash.AppendData([count]);
            hash.AppendData(secret);
            _ = hash.GetHashAndReset(block);
            block[..Math.Min(block.Length, key.Length - offset)].CopyTo(key.AsSpan(offset));
        }

        CryptographicOperations.ZeroMemory(block);
        return new KerberosKey(this, key);
    }

    internal byte[] DeriveChecksumKey(ReadOnlySpan<byte> key, int usage) =>
        Derive(key, usage, ChecksumPurpose, _macKeyLength);

    internal byte[] DeriveEncryptionKey(ReadOnlySpan<byte> key, int usage) => Derive(key, usage, EncryptionPurpose, KeyLength);

    internal byte[] DeriveIntegrityKey(ReadOnlySpan<byte> key, int usage) =>
        Derive(key, usage, IntegrityPurpose, _macKeyLength);

    internal IncrementalHash CreateMac(ReadOnlySpan<byte> key) => IncrementalHash.CreateHMAC(_hash, key);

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

    private byte[] Derive(ReadOnlySpan<byte> key, int usage, byte purpose, int length)
    {
        Span<byte> label = stackalloc byte[sizeof(int) + 1];
        BinaryPrimitives.WriteInt32BigEndian(label, usage);
        label[^1] = purpose;
        return Derive(key, label, length);
    }

    private byte[] Derive(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label, int length) =>
        IsEncryptThenMac ? DeriveWithHmac(key, label, length) : DeriveWithAes(key, label, length);

    /// <summary><c>KDF-HMAC-SHA2</c> (RFC 8009 3), whose one block is enough for all the keys.</summary>
    private byte[] DeriveWithHmac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label, int length)
    {
        Span<byte> number = stackalloc byte[sizeof(int)];
        using var hmac = CreateMac(key);
        BinaryPrimitives.WriteInt32BigEndian(number, 1);
        hmac.AppendData(number);
        hmac.AppendData(label);
        hmac.AppendData([0]);
        BinaryPrimitives.WriteInt32BigEndian(number, length * 8);
        hmac.AppendData(number);
        Span<byte> hash = stackalloc byte[hmac.HashLengthInBytes];
        _ = hmac.GetHashAndReset(hash);
        var derived = hash[..length].ToArray();
        CryptographicOperations.ZeroMemory(hash);
        return derived;
    }

    /// <summary><c>DK</c> (RFC 3961 5.1).</summary>
    private static byte[] DeriveWithAes(ReadOnlySpan<byte> key, ReadOnlySpan<byte> label, int length)
    {
        using var aes = CreateAes(key);

        // Each block is the encryption of the one before, which makes a single block of CBC with no IV: ECB.
        var derived = new byte[length];
        Span<byte> block = stackalloc byte[BlockLength];
        if (label.Length == BlockLength)
        {
            label.CopyTo(block);
        }
        else
        {
            Fold(label, block);
        }

        for (var offset = 0; offset < derived.Length; offset += BlockLength)
        {
            aes.EncryptEcb(block, derived.AsSpan(offset, BlockLength), PaddingMode.None);
            derived.AsSpan(offset, BlockLength).CopyTo(block);
        }

        CryptographicOperations.ZeroMemory(block);
        return derived;
    }

    internal static Aes CreateAes(ReadOnlySpan<byte> key)
    {
        var aes = Aes.Create();
        var copy = key.ToArray();
        aes.Key = copy;
        CryptographicOperations.ZeroMemory(copy);
        return aes;
    }
}
