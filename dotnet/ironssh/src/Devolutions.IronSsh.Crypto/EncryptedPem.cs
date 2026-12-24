using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

namespace Devolutions.IronSsh.Crypto;

#pragma warning disable CA5350, CA5351 // The formats of the files.

/// <summary>
/// Private keys in the old encrypted PEM form (RFC 1421 headers, <c>Proc-Type: 4,ENCRYPTED</c>), which <c>ssh-keygen -m PEM</c>
/// and OpenSSL still write, and encrypted PKCS#8 files with a key of a type that .NET lacks. .NET opens neither.
/// </summary>
internal static class EncryptedPem
{
    private const string Begin = "-----BEGIN ";
    private const string Dashes = "-----";

    /// <summary>More than any tool uses: a damaged number would take hours.</summary>
    public const int MaxIterations = 10_000_000;

    /// <summary>
    /// Finds a file of this form. The label is that of the key; <paramref name="cipher"/> and <paramref name="iv"/> come from
    /// <c>DEK-Info</c>.
    /// </summary>
    public static bool TryFind(string text, out string label, out string cipher, out byte[] iv, out byte[] data)
    {
        (label, cipher, iv, data) = ("", "", [], []);
        var lines = text.Split('\n', StringSplitOptions.TrimEntries);
        var first = Array.FindIndex(lines, line => line.StartsWith(Begin, StringComparison.Ordinal) && line.EndsWith(Dashes, StringComparison.Ordinal));
        if (first < 0 || lines[first].Length < Begin.Length + Dashes.Length)
        {
            return false;
        }

        label = lines[first][Begin.Length..^Dashes.Length];
        var end = Array.IndexOf(lines, $"-----END {label}-----", first);
        var blank = Array.IndexOf(lines, "", first);
        if (end < 0 || blank < 0 || blank > end)
        {
            return false;
        }

        var headers = lines[(first + 1)..blank];
        if (!headers.Any(line => line.Replace(" ", "", StringComparison.Ordinal) == "Proc-Type:4,ENCRYPTED")
            || headers.FirstOrDefault(line => line.StartsWith("DEK-Info:", StringComparison.Ordinal)) is not { } info
            || info["DEK-Info:".Length..].Split(',', StringSplitOptions.TrimEntries) is not [var name, var hex])
        {
            return false;
        }

        cipher = name;
        iv = Convert.FromHexString(hex);
        data = Convert.FromBase64String(string.Concat(lines[(blank + 1)..end]));
        return true;
    }

    /// <summary>Decrypts the DER of the key. A wrong passphrase mostly shows in the padding, otherwise in the DER.</summary>
    /// <exception cref="CryptographicException">The passphrase is wrong, or the file is damaged.</exception>
    public static byte[] Decrypt(string cipher, byte[] iv, byte[] data, string passphrase)
    {
        var secret = Encoding.UTF8.GetBytes(passphrase);
        var (algorithm, keyLength) = cipher.ToUpperInvariant() switch
        {
            "AES-128-CBC" => ((SymmetricAlgorithm)Aes.Create(), 16),
            "AES-192-CBC" => (Aes.Create(), 24),
            "AES-256-CBC" => (Aes.Create(), 32),
            "DES-EDE3-CBC" => (TripleDES.Create(), 24),
            _ => throw SshCryptoException.Unsupported($"a private key encrypted with `{cipher}`"),
        };
        using (algorithm)
        {
            if (iv.Length != algorithm.BlockSize / 8)
            {
                throw new CryptographicException("the initialization vector has another length than the block");
            }

            var key = DeriveKey(secret, iv.AsSpan(0, 8), keyLength);
            try
            {
                algorithm.Key = key;
                return algorithm.DecryptCbc(data, iv);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
                CryptographicOperations.ZeroMemory(key);
            }
        }
    }

    /// <summary>Encrypts the DER of a key with AES-256-CBC, the best that this form has.</summary>
    public static byte[] Encrypt(byte[] der, string passphrase, out byte[] iv)
    {
        iv = RandomNumberGenerator.GetBytes(16);
        var secret = Encoding.UTF8.GetBytes(passphrase);
        var key = DeriveKey(secret, iv.AsSpan(0, 8), 32);
        using var aes = Aes.Create();
        aes.Key = key;
        CryptographicOperations.ZeroMemory(secret);
        CryptographicOperations.ZeroMemory(key);
        return aes.EncryptCbc(der, iv);
    }

    /// <summary>
    /// Decrypts a PKCS#8 file that uses PBES2 with PBKDF2 (RFC 8018), as every current tool does. Null for the other schemes.
    /// </summary>
    /// <exception cref="CryptographicException">The passphrase is wrong, or the file is damaged.</exception>
    public static byte[]? DecryptPkcs8(byte[] file, string passphrase)
    {
        try
        {
            var info = new AsnReader(file, AsnEncodingRules.BER).ReadSequence();
            var scheme = info.ReadSequence();
            var data = info.ReadOctetString();
            if (scheme.ReadObjectIdentifier() != "1.2.840.113549.1.5.13")
            {
                return null;
            }

            var parameters = scheme.ReadSequence();
            var derivation = parameters.ReadSequence();
            var encryption = parameters.ReadSequence();
            if (derivation.ReadObjectIdentifier() != "1.2.840.113549.1.5.12")
            {
                return null;
            }

            var pbkdf2 = derivation.ReadSequence();
            var salt = pbkdf2.ReadOctetString();
            if (!pbkdf2.TryReadInt32(out var iterations) || iterations is < 1 or > MaxIterations)
            {
                return null;
            }

            if (pbkdf2.HasData && pbkdf2.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
            {
                // The length, which the cipher tells.
                pbkdf2.ReadInteger();
            }

            var hash = (pbkdf2.HasData ? pbkdf2.ReadSequence().ReadObjectIdentifier() : "1.2.840.113549.2.7") switch
            {
                "1.2.840.113549.2.7" => HashAlgorithmName.SHA1,
                "1.2.840.113549.2.9" => HashAlgorithmName.SHA256,
                "1.2.840.113549.2.10" => HashAlgorithmName.SHA384,
                "1.2.840.113549.2.11" => HashAlgorithmName.SHA512,
                _ => default,
            };
            var (algorithm, keyLength) = encryption.ReadObjectIdentifier() switch
            {
                "2.16.840.1.101.3.4.1.2" => ((SymmetricAlgorithm?)Aes.Create(), 16),
                "2.16.840.1.101.3.4.1.22" => (Aes.Create(), 24),
                "2.16.840.1.101.3.4.1.42" => (Aes.Create(), 32),
                "1.2.840.113549.3.7" => (TripleDES.Create(), 24),
                _ => (null, 0),
            };
            if (hash.Name is null || algorithm is null)
            {
                return null;
            }

            var iv = encryption.ReadOctetString();
            using (algorithm)
            {
                var key = Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, iterations, hash, keyLength);
                try
                {
                    algorithm.Key = key;
                    return algorithm.DecryptCbc(data, iv);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(key);
                }
            }
        }
        catch (Exception e) when (e is AsnContentException or ArgumentException)
        {
            throw new CryptographicException("the file is damaged", e);
        }
    }

    /// <summary>OpenSSL's <c>EVP_BytesToKey</c> with one round of MD5: <c>D(i) = MD5(D(i-1) || passphrase || salt)</c>.</summary>
    private static byte[] DeriveKey(ReadOnlySpan<byte> passphrase, ReadOnlySpan<byte> salt, int length)
    {
        var key = new byte[length];
        var digest = Array.Empty<byte>();
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        for (var at = 0; at < length; at += digest.Length)
        {
            md5.AppendData(digest);
            md5.AppendData(passphrase);
            md5.AppendData(salt);
            CryptographicOperations.ZeroMemory(digest);
            digest = md5.GetHashAndReset();
            digest.AsSpan(0, Math.Min(digest.Length, length - at)).CopyTo(key.AsSpan(at));
        }

        CryptographicOperations.ZeroMemory(digest);
        return key;
    }
}
