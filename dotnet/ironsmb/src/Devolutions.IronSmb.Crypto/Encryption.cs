using System.Buffers.Binary;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Crypto;

/// <summary>An encryption cipher.</summary>
public enum Cipher
{
    Aes128Ccm,
    Aes128Gcm,
    Aes256Ccm,
    Aes256Gcm,
}

public static class Ciphers
{
    /// <summary>Ciphers in the order this library prefers them.</summary>
    public static IReadOnlyList<Cipher> Preference { get; } =
        [Cipher.Aes128Gcm, Cipher.Aes128Ccm, Cipher.Aes256Gcm, Cipher.Aes256Ccm];

    public static CipherId Id(this Cipher cipher) => cipher switch
    {
        Cipher.Aes128Ccm => CipherId.Aes128Ccm,
        Cipher.Aes128Gcm => CipherId.Aes128Gcm,
        Cipher.Aes256Ccm => CipherId.Aes256Ccm,
        Cipher.Aes256Gcm => CipherId.Aes256Gcm,
        _ => throw new ArgumentOutOfRangeException(nameof(cipher)),
    };

    public static Cipher? FromId(CipherId id) => id switch
    {
        CipherId.Aes128Ccm => Cipher.Aes128Ccm,
        CipherId.Aes128Gcm => Cipher.Aes128Gcm,
        CipherId.Aes256Ccm => Cipher.Aes256Ccm,
        CipherId.Aes256Gcm => Cipher.Aes256Gcm,
        _ => null,
    };

    public static bool Is256(this Cipher cipher) => cipher is Cipher.Aes256Ccm or Cipher.Aes256Gcm;

    public static int KeyLength(this Cipher cipher) => cipher.Is256() ? 32 : 16;

    internal static bool IsCcm(this Cipher cipher) => cipher is Cipher.Aes128Ccm or Cipher.Aes256Ccm;

    internal static int NonceLength(this Cipher cipher) => cipher.IsCcm() ? 11 : 12;
}

/// <summary>
/// A key that encrypts or decrypts messages with the transform header ([MS-SMB2] 3.1.4.3, 3.2.5.1.1.1). Safe to use
/// from several threads.
/// </summary>
public sealed class EncryptionKey : IDisposable
{
    private const int TagSize = 16;

    private readonly SecretKey _key;

    public EncryptionKey(Cipher cipher, ReadOnlySpan<byte> key)
    {
        if (key.Length != cipher.KeyLength())
        {
            throw new ArgumentException("invalid key length", nameof(key));
        }

        Cipher = cipher;
        _key = new SecretKey(key.ToArray());
    }

    public Cipher Cipher { get; }

    internal ReadOnlySpan<byte> Key => _key.Bytes;

    /// <summary>Session id of a transform header; <see langword="null"/> when the bytes are too short.</summary>
    public static ulong? TransformSessionId(ReadOnlySpan<byte> transform) =>
        transform.Length < TransformHeader.Size
            ? null
            : BinaryPrimitives.ReadUInt64LittleEndian(transform[TransformHeader.SessionIdOffset..]);

    /// <summary>
    /// Encrypts <paramref name="message"/> (an SMB2 message or compound chain) into a transform header followed by the
    /// ciphertext, with a random nonce.
    /// </summary>
    public byte[] Encrypt(ulong sessionId, ReadOnlySpan<byte> message)
    {
        Span<byte> nonce = stackalloc byte[Cipher.NonceLength()];
        RandomNumberGenerator.Fill(nonce);
        return Encrypt(sessionId, message, nonce);
    }

    /// <summary>
    /// Encrypts with the given nonce, of 11 (CCM) or 12 (GCM) bytes, which must never repeat for a key.
    /// </summary>
    internal byte[] Encrypt(ulong sessionId, ReadOnlySpan<byte> message, ReadOnlySpan<byte> nonce)
    {
        var output = new byte[TransformHeader.Size + message.Length];
        TransformHeader.ProtocolId.CopyTo(output);
        nonce.CopyTo(output.AsSpan(TransformHeader.AadOffset));
        BinaryPrimitives.WriteUInt32LittleEndian(
            output.AsSpan(TransformHeader.OriginalMessageSizeOffset), (uint)message.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(
            output.AsSpan(TransformHeader.OriginalMessageSizeOffset + 6), TransformHeader.FlagEncrypted);
        BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(TransformHeader.SessionIdOffset), sessionId);

        var tag = output.AsSpan(TransformHeader.SignatureOffset, TagSize);
        var aad = output.AsSpan(TransformHeader.AadOffset, TransformHeader.Size - TransformHeader.AadOffset);
        var body = output.AsSpan(TransformHeader.Size);
        if (Cipher.IsCcm())
        {
            using var aes = new AesCcm(_key.Bytes);
            aes.Encrypt(nonce, message, body, tag, aad);
        }
        else
        {
            using var aes = new AesGcm(_key.Bytes, TagSize);
            aes.Encrypt(nonce, message, body, tag, aad);
        }

        _key.ThrowIfCleared(this);
        return output;
    }

    /// <summary>
    /// Decrypts a transform message (header included) and returns the SMB2 message or compound chain.
    /// </summary>
    /// <exception cref="DecryptionFailedException">The message is not authentic.</exception>
    /// <exception cref="WireFormatException">The transform header is malformed.</exception>
    public byte[] Decrypt(ReadOnlySpan<byte> transform)
    {
        if (transform.Length < TransformHeader.Size || !transform.StartsWith(TransformHeader.ProtocolId))
        {
            throw new WireFormatException("not a transform header");
        }

        var size = BinaryPrimitives.ReadUInt32LittleEndian(transform[TransformHeader.OriginalMessageSizeOffset..]);
        if (size != transform.Length - TransformHeader.Size)
        {
            throw new WireFormatException("OriginalMessageSize does not match the payload");
        }

        var tag = transform.Slice(TransformHeader.SignatureOffset, TagSize);
        var nonce = transform.Slice(TransformHeader.AadOffset, Cipher.NonceLength());
        var aad = transform[TransformHeader.AadOffset..TransformHeader.Size];
        var message = new byte[size];
        try
        {
            if (Cipher.IsCcm())
            {
                using var aes = new AesCcm(_key.Bytes);
                aes.Decrypt(nonce, transform[TransformHeader.Size..], tag, message, aad);
            }
            else
            {
                using var aes = new AesGcm(_key.Bytes, TagSize);
                aes.Decrypt(nonce, transform[TransformHeader.Size..], tag, message, aad);
            }
        }
        catch (AuthenticationTagMismatchException)
        {
            _key.ThrowIfCleared(this);
            throw new DecryptionFailedException();
        }

        _key.ThrowIfCleared(this);
        return message;
    }

    public void Dispose() => _key.Clear();

    public override string ToString() => $"EncryptionKey({Cipher})";
}
