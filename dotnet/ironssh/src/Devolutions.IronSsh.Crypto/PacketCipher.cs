using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Crypto;

/// <summary>
/// Protects the packets of one direction, in place. Derive from it, and from <see cref="CipherAlgorithm"/>, to add a cipher
/// that .NET lacks, such as <c>chacha20-poly1305@openssh.com</c>.
/// </summary>
public abstract class PacketCipher : IDisposable
{
    /// <summary>The framing of the packets.</summary>
    public abstract Framing Framing { get; }

    /// <summary>No protection: the state before the first <c>NEWKEYS</c>.</summary>
    public static PacketCipher None { get; } = new NoCipher();

    /// <summary>
    /// Encrypts a packet, length field included. Its last <see cref="Framing.MacLength"/> bytes receive the MAC.
    /// </summary>
    public abstract void Seal(uint sequenceNumber, Span<byte> packet);

    /// <summary>
    /// The <c>packet_length</c> of the packet that starts with these 4 bytes. Changes nothing: it may be called again.
    /// </summary>
    public abstract uint ReadLength(uint sequenceNumber, ReadOnlySpan<byte> first);

    /// <summary>
    /// Authenticates and decrypts a packet with its MAC. Throws <see cref="SshCryptoException"/> when it was altered.
    /// </summary>
    public abstract void Open(uint sequenceNumber, Span<byte> packet);

    public abstract void Dispose();

    protected static SshCryptoException AuthenticationFailed(Exception? inner = null)
    {
        const string message = "packet authentication failed";
        return inner is null
            ? new SshCryptoException(SshCryptoError.PacketAuthentication, message)
            : new SshCryptoException(SshCryptoError.PacketAuthentication, message, inner);
    }

    private sealed class NoCipher : PacketCipher
    {
        public override Framing Framing => Framing.Initial;

        public override void Seal(uint sequenceNumber, Span<byte> packet)
        {
        }

        public override uint ReadLength(uint sequenceNumber, ReadOnlySpan<byte> first) =>
            BinaryPrimitives.ReadUInt32BigEndian(first);

        public override void Open(uint sequenceNumber, Span<byte> packet)
        {
        }

        public override void Dispose()
        {
        }
    }
}

/// <summary>A packet cipher to negotiate.</summary>
public abstract class CipherAlgorithm
{
    protected CipherAlgorithm(string name, bool isAead)
    {
        Name = name;
        IsAead = isAead;
    }

    public string Name { get; }

    /// <summary>Whether the cipher authenticates the packets itself, so that the negotiated MAC is not used.</summary>
    public bool IsAead { get; }

    public virtual bool IsSupported => true;

    /// <summary><c>aes128-gcm@openssh.com</c>, <c>aes256-gcm@openssh.com</c> (RFC 5647 with OpenSSH's names).</summary>
    public static CipherAlgorithm Gcm(int keyBits) => new AesGcmAlgorithm($"aes{keyBits}-gcm@openssh.com", keyBits / 8);

    /// <summary><c>aes128-ctr</c>, <c>aes192-ctr</c>, <c>aes256-ctr</c> (RFC 4344).</summary>
    public static CipherAlgorithm Ctr(int keyBits) => new AesCtrAlgorithm($"aes{keyBits}-ctr", keyBits / 8);

    /// <summary>The keys to derive.</summary>
    public abstract PacketKeySizes GetKeySizes(MacAlgorithm? mac);

    /// <summary>Creates the protection of one direction. The keys are copied.</summary>
    public abstract PacketCipher Create(DirectionKeys keys, MacAlgorithm? mac);

    public override string ToString() => Name;
}

/// <summary>A MAC, for the ciphers that are not AEAD.</summary>
/// <param name="Name">The name to negotiate.</param>
/// <param name="Hash">The hash function of the HMAC.</param>
/// <param name="Length">The length of the key and of the MAC.</param>
/// <param name="IsEncryptThenMac">
/// Whether the length stays in the clear and the MAC covers the ciphertext, rather than the MAC the plaintext.
/// </param>
public sealed record MacAlgorithm(string Name, HashAlgorithmName Hash, int Length, bool IsEncryptThenMac)
{
    public static readonly MacAlgorithm HmacSha256Etm =
        new("hmac-sha2-256-etm@openssh.com", HashAlgorithmName.SHA256, 32, true);

    public static readonly MacAlgorithm HmacSha512Etm =
        new("hmac-sha2-512-etm@openssh.com", HashAlgorithmName.SHA512, 64, true);

    public static readonly MacAlgorithm HmacSha256 = new("hmac-sha2-256", HashAlgorithmName.SHA256, 32, false);

    public static readonly MacAlgorithm HmacSha512 = new("hmac-sha2-512", HashAlgorithmName.SHA512, 64, false);
}

internal sealed class AesGcmAlgorithm(string name, int keyLength) : CipherAlgorithm(name, true)
{
    public override bool IsSupported => System.Security.Cryptography.AesGcm.IsSupported;

    public override PacketKeySizes GetKeySizes(MacAlgorithm? mac) => new(12, keyLength, 0);

    public override PacketCipher Create(DirectionKeys keys, MacAlgorithm? mac) => new Cipher(keys);

    /// <summary>
    /// The length is sent in the clear as additional data. The nonce is the derived IV, whose last 8 bytes count packets.
    /// </summary>
    private sealed class Cipher(DirectionKeys keys) : PacketCipher
    {
        private const int TagLength = 16;

        private readonly AesGcm _aes = new(keys.EncryptionKey, TagLength);
        private readonly byte[] _nonce = (byte[])keys.Iv.Clone();

        public override Framing Framing => new(16, TagLength, false);

        public override void Seal(uint sequenceNumber, Span<byte> packet)
        {
            var body = packet[Framing.LengthSize..^TagLength];
            _aes.Encrypt(_nonce, body, body, packet[^TagLength..], packet[..Framing.LengthSize]);
            NextNonce();
        }

        public override uint ReadLength(uint sequenceNumber, ReadOnlySpan<byte> first) =>
            BinaryPrimitives.ReadUInt32BigEndian(first);

        public override void Open(uint sequenceNumber, Span<byte> packet)
        {
            var body = packet[Framing.LengthSize..^TagLength];
            try
            {
                _aes.Decrypt(_nonce, body, packet[^TagLength..], body, packet[..Framing.LengthSize]);
            }
            catch (CryptographicException e)
            {
                throw AuthenticationFailed(e);
            }

            NextNonce();
        }

        public override void Dispose() => _aes.Dispose();

        private void NextNonce()
        {
            var counter = _nonce.AsSpan(4);
            BinaryPrimitives.WriteUInt64BigEndian(counter, unchecked(BinaryPrimitives.ReadUInt64BigEndian(counter) + 1));
        }
    }
}

internal sealed class AesCtrAlgorithm(string name, int keyLength) : CipherAlgorithm(name, false)
{
    public override PacketKeySizes GetKeySizes(MacAlgorithm? mac) => new(16, keyLength, mac?.Length ?? 0);

    public override PacketCipher Create(DirectionKeys keys, MacAlgorithm? mac) =>
        new Cipher(keys, mac ?? throw new ArgumentNullException(nameof(mac), "a CTR cipher needs a MAC"));

    private sealed class Cipher(DirectionKeys keys, MacAlgorithm mac) : PacketCipher
    {
        private readonly AesCtr _aes = new(keys.EncryptionKey, keys.Iv);
        private readonly IncrementalHash _mac = IncrementalHash.CreateHMAC(mac.Hash, keys.IntegrityKey);

        public override Framing Framing => new(AesCtr.BlockSize, mac.Length, !mac.IsEncryptThenMac);

        public override void Seal(uint sequenceNumber, Span<byte> packet)
        {
            var body = packet[..^mac.Length];
            if (mac.IsEncryptThenMac)
            {
                _aes.Transform(body[Framing.LengthSize..]);
                ComputeMac(sequenceNumber, body, packet[^mac.Length..]);
            }
            else
            {
                ComputeMac(sequenceNumber, body, packet[^mac.Length..]);
                _aes.Transform(body);
            }
        }

        public override uint ReadLength(uint sequenceNumber, ReadOnlySpan<byte> first)
        {
            // Without encrypt-then-MAC, the length is the start of the packet's key stream.
            var length = BinaryPrimitives.ReadUInt32BigEndian(first);
            return mac.IsEncryptThenMac ? length : length ^ _aes.PeekKeyStream();
        }

        public override void Open(uint sequenceNumber, Span<byte> packet)
        {
            var body = packet[..^mac.Length];
            if (!mac.IsEncryptThenMac)
            {
                _aes.Transform(body);
            }

            Span<byte> expected = stackalloc byte[mac.Length];
            ComputeMac(sequenceNumber, body, expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, packet[^mac.Length..]))
            {
                throw AuthenticationFailed();
            }

            if (mac.IsEncryptThenMac)
            {
                _aes.Transform(body[Framing.LengthSize..]);
            }
        }

        public override void Dispose()
        {
            _aes.Dispose();
            _mac.Dispose();
        }

        private void ComputeMac(uint sequenceNumber, ReadOnlySpan<byte> data, Span<byte> destination)
        {
            Span<byte> number = stackalloc byte[sizeof(uint)];
            BinaryPrimitives.WriteUInt32BigEndian(number, sequenceNumber);
            _mac.AppendData(number);
            _mac.AppendData(data);
            _mac.GetHashAndReset(destination);
        }
    }
}

/// <summary>AES in counter mode, which .NET lacks: AES over a 128-bit big-endian counter. Whole blocks only.</summary>
internal sealed class AesCtr : IDisposable
{
    public const int BlockSize = 16;

    private readonly Aes _aes;
    private readonly ICryptoTransform _encryptor;
    private readonly byte[] _counters = new byte[256 * BlockSize];
    private readonly byte[] _keyStream = new byte[256 * BlockSize];
    private UInt128 _counter;

    public AesCtr(byte[] key, ReadOnlySpan<byte> counter)
    {
        _aes = Aes.Create();
        _aes.Mode = CipherMode.ECB;
        _aes.Padding = PaddingMode.None;
        _encryptor = _aes.CreateEncryptor(key, null);
        _counter = BinaryPrimitives.ReadUInt128BigEndian(counter);
    }

    /// <summary>Encrypts or decrypts whole blocks in place, and moves the counter past them.</summary>
    public void Transform(Span<byte> data)
    {
        if (data.Length % BlockSize != 0)
        {
            throw new ArgumentException("not a whole number of blocks", nameof(data));
        }

        while (!data.IsEmpty)
        {
            var length = Math.Min(data.Length, _counters.Length);
            FillKeyStream(length);
            Xor(data[..length], _keyStream);
            _counter = unchecked(_counter + (uint)(length / BlockSize));
            data = data[length..];
        }
    }

    /// <summary>The next 4 bytes of the key stream, without moving.</summary>
    public uint PeekKeyStream()
    {
        FillKeyStream(BlockSize);
        return BinaryPrimitives.ReadUInt32BigEndian(_keyStream);
    }

    public void Dispose()
    {
        _encryptor.Dispose();
        _aes.Dispose();
        CryptographicOperations.ZeroMemory(_keyStream);
    }

    private void FillKeyStream(int length)
    {
        var counter = _counter;
        for (var offset = 0; offset < length; offset += BlockSize)
        {
            BinaryPrimitives.WriteUInt128BigEndian(_counters.AsSpan(offset), counter);
            counter = unchecked(counter + 1);
        }

        _encryptor.TransformBlock(_counters, 0, length, _keyStream, 0);
    }

    private static void Xor(Span<byte> data, ReadOnlySpan<byte> keyStream)
    {
        var vectors = MemoryMarshal.Cast<byte, Vector<byte>>(data);
        var streams = MemoryMarshal.Cast<byte, Vector<byte>>(keyStream);
        for (var i = 0; i < vectors.Length; i++)
        {
            vectors[i] ^= streams[i];
        }

        for (var i = vectors.Length * Vector<byte>.Count; i < data.Length; i++)
        {
            data[i] ^= keyStream[i];
        }
    }
}
