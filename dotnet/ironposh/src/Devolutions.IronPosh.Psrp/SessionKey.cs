using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Devolutions.IronPosh.Psrp;

/// <summary>
/// The key that protects <see cref="PsSecureString"/> values (MS-PSRP 2.2.5.1.24): AES-256 in CBC mode, with an
/// initialization vector of zeros. It hides them from a reader of the messages; it does not authenticate them, which is
/// up to the transport.
/// </summary>
public sealed class SessionKey : IDisposable
{
    public const int Size = 32;

    private readonly byte[] _key;

    /// <param name="key">The 32 bytes, which are copied.</param>
    public SessionKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != Size)
        {
            throw new ArgumentException($"a session key has {Size} bytes", nameof(key));
        }

        _key = key.ToArray();
    }

    /// <summary>A new random key, which the server makes.</summary>
    public static SessionKey Generate()
    {
        Span<byte> key = stackalloc byte[Size];
        RandomNumberGenerator.Fill(key);
        var result = new SessionKey(key);
        CryptographicOperations.ZeroMemory(key);
        return result;
    }

    /// <summary>The key encrypted for the client, as an ENCRYPTED_SESSION_KEY message has it.</summary>
    /// <param name="publicKey">What the PUBLIC_KEY message had.</param>
    /// <exception cref="PsrpException">That is not an RSA public key.</exception>
    public string EncryptFor(string publicKey)
    {
        using var rsa = PublicKeyBlob.Read(publicKey);
        return EncryptedKeyBlob.Write(rsa.Encrypt(_key, RSAEncryptionPadding.Pkcs1));
    }

    internal byte[] Encrypt(PsSecureString value)
    {
        using var aes = Create();
        return aes.EncryptCbc(value.PlainText, stackalloc byte[16]);
    }

    /// <exception cref="PsrpException">It was not encrypted with this key.</exception>
    internal PsSecureString Decrypt(ReadOnlySpan<byte> bytes)
    {
        // An empty string may come with nothing to decrypt.
        if (bytes.IsEmpty)
        {
            return PsSecureString.FromPlainText([]);
        }

        try
        {
            using var aes = Create();
            var text = aes.DecryptCbc(bytes, stackalloc byte[16]);
            return text.Length % sizeof(char) == 0
                ? PsSecureString.FromPlainText(text)
                : throw new PsrpException("a secure string is not in UTF-16");
        }
        catch (CryptographicException e)
        {
            throw new PsrpException("a secure string was not encrypted with the session key", e);
        }
    }

    private Aes Create()
    {
        var aes = Aes.Create();
        aes.Key = _key;
        return aes;
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(_key);
}

/// <summary>
/// The client's side of the exchange of a <see cref="SessionKey"/> (MS-PSRP 3.1.5.4.3): it makes an RSA key pair, sends
/// the public half, and decrypts the session key that comes back.
/// </summary>
public sealed class SessionKeyExchange : IDisposable
{
    private readonly RSA _rsa;

    public SessionKeyExchange()
        : this(RSA.Create(PublicKeyBlob.KeyBits))
    {
    }

    /// <summary>For tests: with a known key pair, which this disposes of.</summary>
    internal SessionKeyExchange(RSA rsa) => _rsa = rsa;

    /// <summary>What the PUBLIC_KEY message has.</summary>
    public string PublicKey => PublicKeyBlob.Write(_rsa);

    /// <summary>Reads what the ENCRYPTED_SESSION_KEY message has.</summary>
    /// <exception cref="PsrpException">It is not a session key for this public key.</exception>
    public SessionKey Decrypt(string encryptedKey)
    {
        try
        {
            var key = _rsa.Decrypt(EncryptedKeyBlob.Read(encryptedKey), RSAEncryptionPadding.Pkcs1);
            var result = key.Length == SessionKey.Size
                ? new SessionKey(key)
                : throw new PsrpException($"the session key has {key.Length} bytes, not {SessionKey.Size}");
            CryptographicOperations.ZeroMemory(key);
            return result;
        }
        catch (CryptographicException e)
        {
            throw new PsrpException("the session key cannot be decrypted", e);
        }
    }

    public void Dispose() => _rsa.Dispose();
}

/// <summary>The PUBLICKEYBLOB of the Windows CryptoAPI, in base64: numbers are little-endian.</summary>
internal static class PublicKeyBlob
{
    public const int KeyBits = 2048;

    /// <summary>The key's size, after which come the exponent in 4 bytes and the modulus.</summary>
    private const int SizeOffset = 12;

    private const int ExponentOffset = 16;
    private const int ModulusOffset = 20;

    /// <summary>PUBLICKEYBLOB, version 2, CALG_RSA_KEYX, "RSA1".</summary>
    private static ReadOnlySpan<byte> Header => [0x06, 0x02, 0, 0, 0x00, 0xA4, 0, 0, (byte)'R', (byte)'S', (byte)'A', (byte)'1'];

    public static string Write(RSA rsa)
    {
        var key = rsa.ExportParameters(includePrivateParameters: false);
        var blob = new byte[ModulusOffset + key.Modulus!.Length];
        Header.CopyTo(blob);
        BinaryPrimitives.WriteInt32LittleEndian(blob.AsSpan(SizeOffset), key.Modulus.Length * 8);
        key.Exponent!.CopyTo(blob, ExponentOffset);
        blob.AsSpan(ExponentOffset, key.Exponent.Length).Reverse();
        key.Modulus.CopyTo(blob, ModulusOffset);
        blob.AsSpan(ModulusOffset).Reverse();
        return Convert.ToBase64String(blob);
    }

    public static RSA Read(string text)
    {
        var blob = Blob.FromBase64(text, "public key");
        if (blob.Length < ModulusOffset || !blob.AsSpan().StartsWith(Header)
            || BinaryPrimitives.ReadInt32LittleEndian(blob.AsSpan(SizeOffset)) != KeyBits
            || blob.Length != ModulusOffset + (KeyBits / 8))
        {
            throw new PsrpException($"the public key is not an RSA key of {KeyBits} bits");
        }

        blob.AsSpan(ExponentOffset, 4).Reverse();
        blob.AsSpan(ModulusOffset).Reverse();
        var rsa = RSA.Create();
        try
        {
            rsa.ImportParameters(new RSAParameters
            {
                Exponent = [.. blob.AsSpan(ExponentOffset, 4).TrimStart((byte)0)],
                Modulus = blob[ModulusOffset..],
            });
            return rsa;
        }
        catch (CryptographicException e)
        {
            rsa.Dispose();
            throw new PsrpException("the public key is not valid", e);
        }
    }
}

/// <summary>The SIMPLEBLOB of the Windows CryptoAPI, in base64: a key encrypted with RSA, little-endian.</summary>
internal static class EncryptedKeyBlob
{
    /// <summary>SIMPLEBLOB, version 2, CALG_AES_256, CALG_RSA_KEYX.</summary>
    private static ReadOnlySpan<byte> Header => [0x01, 0x02, 0, 0, 0x10, 0x66, 0, 0, 0x00, 0xA4, 0, 0];

    public static string Write(byte[] cipherText)
    {
        var blob = new byte[Header.Length + cipherText.Length];
        Header.CopyTo(blob);
        cipherText.CopyTo(blob, Header.Length);
        blob.AsSpan(Header.Length).Reverse();
        return Convert.ToBase64String(blob);
    }

    public static byte[] Read(string text)
    {
        var blob = Blob.FromBase64(text, "session key");
        if (!blob.AsSpan().StartsWith(Header))
        {
            throw new PsrpException("the session key is not one for AES-256, encrypted with RSA");
        }

        var cipherText = blob[Header.Length..];
        cipherText.AsSpan().Reverse();
        return cipherText;
    }
}

file static class Blob
{
    public static byte[] FromBase64(string text, string what)
    {
        try
        {
            return Convert.FromBase64String(text);
        }
        catch (FormatException e)
        {
            throw new PsrpException($"the {what} is not in base64", e);
        }
    }
}
