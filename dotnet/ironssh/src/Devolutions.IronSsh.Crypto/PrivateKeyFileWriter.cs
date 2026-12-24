using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Crypto;

#pragma warning disable CA5350, CA5351 // The formats of the files.

/// <summary>A form of private key file, for <see cref="UserKey.Export"/>.</summary>
public enum KeyFileFormat
{
    /// <summary>
    /// OpenSSH's own. A passphrase goes through bcrypt and AES-256-CTR, with
    /// <see cref="SshAlgorithms.PrivateKeyEncrypter"/>.
    /// </summary>
    OpenSsh,

    /// <summary>
    /// PKCS#8. A passphrase goes through PBKDF2 with HMAC-SHA-256, 600,000 rounds by default, and AES-256-CBC (PBES2).
    /// </summary>
    Pkcs8,

    /// <summary>
    /// PKCS#1 for RSA and SEC1 for ECDSA, not for Ed25519. The encryption is the old one of PEM (AES-256-CBC, one round of
    /// MD5): a passphrase that can be guessed does not protect the file.
    /// </summary>
    Pem,

    /// <summary>
    /// PuTTY's PPK, version 2, which every PuTTY reads. The passphrase goes through one round of SHA-1, with the same
    /// weakness.
    /// </summary>
    Putty,

    /// <summary>
    /// PuTTY's PPK, version 3, for PuTTY 0.75 and later: Argon2 and AES-256-CBC, with
    /// <see cref="SshAlgorithms.PrivateKeyEncrypter"/>. It is for keys with a passphrase.
    /// </summary>
    Putty3,
}

/// <summary>Writes the private key files that .NET can make by itself. The callers clear what it returns.</summary>
internal static class PrivateKeyFileWriter
{
    private const int DefaultIterations = 600_000;
    private const string Ed25519 = "ssh-ed25519";
    private static readonly Asn1Tag s_curve = new(TagClass.ContextSpecific, 0, true);
    private static readonly Asn1Tag s_point = new(TagClass.ContextSpecific, 1, true);

    /// <param name="type">The type of the key.</param>
    /// <param name="fields">Its fields, as <see cref="SigningKey.WritePrivateKey"/> writes them.</param>
    /// <param name="passphrase">Not empty; null for none.</param>
    /// <param name="iterations">Null for the default.</param>
    public static string WritePkcs8(string type, ReadOnlySpan<byte> fields, string? passphrase, int? iterations)
    {
        byte[]? key = null;
        byte[]? file = null;
        try
        {
            key = type switch
            {
                "ssh-rsa" => EncodeRsa(fields),
                Ed25519 => EncodeSeed(fields),
                _ => EncodeEcdsa(type, fields, false),
            };
            var writer = new AsnWriter(AsnEncodingRules.DER, 2048);
            using (writer.PushSequence())
            {
                writer.WriteInteger(0);
                using (writer.PushSequence())
                {
                    switch (type)
                    {
                        case "ssh-rsa":
                            writer.WriteObjectIdentifier("1.2.840.113549.1.1.1");
                            writer.WriteNull();
                            break;
                        case Ed25519:
                            writer.WriteObjectIdentifier("1.3.101.112");
                            break;
                        default:
                            writer.WriteObjectIdentifier("1.2.840.10045.2.1");
                            writer.WriteObjectIdentifier(GetCurve(type).Oid);
                            break;
                    }
                }

                writer.WriteOctetString(key);
            }

            file = writer.Encode();
            writer.Reset(); // clears its buffer
            return passphrase is null
                ? PemEncoding.WriteString("PRIVATE KEY", file) + "\n"
                : PemEncoding.WriteString(
                    "ENCRYPTED PRIVATE KEY", EncryptPkcs8(file, passphrase, iterations ?? DefaultIterations)) + "\n";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(file);
        }
    }

    /// <summary>PKCS#1 or SEC1.</summary>
    public static string WritePem(string type, ReadOnlySpan<byte> fields, string? passphrase)
    {
        if (type == Ed25519)
        {
            throw SshCryptoException.Unsupported("an Ed25519 key in this format");
        }

        var (label, file) = type == "ssh-rsa"
            ? ("RSA PRIVATE KEY", EncodeRsa(fields))
            : ("EC PRIVATE KEY", EncodeEcdsa(type, fields, true));
        try
        {
            if (passphrase is null)
            {
                return PemEncoding.WriteString(label, file) + "\n";
            }

            var data = EncryptedPem.Encrypt(file, passphrase, out var iv);
            var body = PemEncoding.WriteString(label, data);
            var start = body.IndexOf('\n', StringComparison.Ordinal) + 1;
            return $"{body[..start]}Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,{Convert.ToHexString(iv)}\n\n{body[start..]}\n";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(file);
        }
    }

    /// <summary>PuTTY's version 2.</summary>
    public static string WritePutty(
        string type, ReadOnlySpan<byte> fields, ReadOnlySpan<byte> publicKey, string comment, string? passphrase)
    {
        // It is one line of the file.
        comment = string.Concat(comment.Select(c => char.IsControl(c) ? ' ' : c));
        var secret = new WireWriter(2048);
        var covered = new WireWriter(4096);
        var phrase = Encoding.UTF8.GetBytes(passphrase ?? "");
        byte[]? data = null;
        byte[]? key = null;
        byte[]? macKey = null;
        try
        {
            var reader = new WireReader(fields);
            switch (type)
            {
                case "ssh-rsa":
                    // From n, e, d, the inverse of q, p, q.
                    reader.ReadSshBytes();
                    reader.ReadSshBytes();
                    var d = reader.ReadSshBytes();
                    var inverse = reader.ReadSshBytes();
                    secret.WriteSshBytes(d);
                    secret.WriteSshBytes(reader.ReadSshBytes());
                    secret.WriteSshBytes(reader.ReadSshBytes());
                    secret.WriteSshBytes(inverse);
                    break;
                case Ed25519:
                    reader.ReadSshBytes();
                    secret.WriteSshBytes(reader.ReadSshBytes()[..32]);
                    break;
                default:
                    reader.ReadSshBytes();
                    reader.ReadSshBytes();
                    secret.WriteSshBytes(reader.ReadSshBytes());
                    break;
            }

            var encryption = "none";
            if (passphrase is not null)
            {
                // Filled up with its own hash.
                encryption = "aes256-cbc";
                var filler = SHA1.HashData(secret.WrittenSpan);
                secret.WriteBytes(filler.AsSpan(0, (16 - (secret.Length % 16)) % 16));
            }

            data = secret.ToArray();
            covered.WriteSshString(type);
            covered.WriteSshString(encryption);
            covered.WriteSshString(comment);
            covered.WriteSshBytes(publicKey);
            covered.WriteSshBytes(data);
            macKey = SHA1.HashData([.. "putty-private-key-file-mac-key"u8, .. phrase]);
            var mac = HMACSHA1.HashData(macKey, covered.WrittenSpan);
            if (passphrase is not null)
            {
                key = [.. SHA1.HashData([0, 0, 0, 0, .. phrase]), .. SHA1.HashData([0, 0, 0, 1, .. phrase]).AsSpan(0, 12)];
                using var aes = Aes.Create();
                aes.Key = key;
                var encrypted = aes.EncryptCbc(data, new byte[16], PaddingMode.None);
                CryptographicOperations.ZeroMemory(data);
                data = encrypted;
            }

            var file = new StringBuilder();
            file.Append($"PuTTY-User-Key-File-2: {type}\nEncryption: {encryption}\nComment: {comment}\n");
            AppendLines(file, "Public-Lines", publicKey);
            AppendLines(file, "Private-Lines", data);
            return file.Append($"Private-MAC: {Convert.ToHexString(mac).ToLowerInvariant()}\n").ToString();
        }
        finally
        {
            secret.Clear();
            covered.Clear();
            CryptographicOperations.ZeroMemory(phrase);
            CryptographicOperations.ZeroMemory(data);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static void AppendLines(StringBuilder file, string name, ReadOnlySpan<byte> data)
    {
        var lines = Convert.ToBase64String(data).Chunk(64).ToArray();
        file.Append($"{name}: {lines.Length}\n");
        foreach (var line in lines)
        {
            file.Append(line).Append('\n');
        }
    }

    private static byte[] EncryptPkcs8(byte[] file, string passphrase, int iterations)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var iv = RandomNumberGenerator.GetBytes(16);
        var key = Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, iterations, HashAlgorithmName.SHA256, 32);
        using var aes = Aes.Create();
        aes.Key = key;
        CryptographicOperations.ZeroMemory(key);
        var data = aes.EncryptCbc(file, iv);

        var writer = new AsnWriter(AsnEncodingRules.DER, data.Length + 256);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("1.2.840.113549.1.5.13");
                using (writer.PushSequence())
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.2.840.113549.1.5.12");
                        using (writer.PushSequence())
                        {
                            writer.WriteOctetString(salt);
                            writer.WriteInteger(iterations);
                            using (writer.PushSequence())
                            {
                                writer.WriteObjectIdentifier("1.2.840.113549.2.9");
                                writer.WriteNull();
                            }
                        }
                    }

                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("2.16.840.1.101.3.4.1.42");
                        writer.WriteOctetString(iv);
                    }
                }
            }

            writer.WriteOctetString(data);
        }

        return writer.Encode();
    }

    private static byte[] EncodeRsa(ReadOnlySpan<byte> fields)
    {
        var reader = new WireReader(fields);
        var n = ReadUnsigned(ref reader);
        var e = ReadUnsigned(ref reader);
        var d = ReadUnsigned(ref reader);
        var inverse = ReadUnsigned(ref reader);
        var p = ReadUnsigned(ref reader);
        var q = ReadUnsigned(ref reader);
        var dp = PrivateKeyFields.ModMinusOne(d, p);
        var dq = PrivateKeyFields.ModMinusOne(d, q);
        var writer = new AsnWriter(AsnEncodingRules.DER, 2048);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);
            writer.WriteIntegerUnsigned(n);
            writer.WriteIntegerUnsigned(e);
            writer.WriteIntegerUnsigned(d);
            writer.WriteIntegerUnsigned(p);
            writer.WriteIntegerUnsigned(q);
            writer.WriteIntegerUnsigned(dp.AsSpan().TrimStart((byte)0));
            writer.WriteIntegerUnsigned(dq.AsSpan().TrimStart((byte)0));
            writer.WriteIntegerUnsigned(inverse);
        }

        CryptographicOperations.ZeroMemory(dp);
        CryptographicOperations.ZeroMemory(dq);
        return EncodeAndClear(writer);
    }

    private static byte[] EncodeEcdsa(string type, ReadOnlySpan<byte> fields, bool withCurve)
    {
        var (oid, length) = GetCurve(type);
        var reader = new WireReader(fields);
        reader.ReadSshBytes();
        var point = reader.ReadSshBytes();
        var number = ReadUnsigned(ref reader);
        var padded = new byte[length];
        number.CopyTo(padded.AsSpan(length - number.Length));
        var writer = new AsnWriter(AsnEncodingRules.DER, 512);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteOctetString(padded);
            if (withCurve)
            {
                using (writer.PushSequence(s_curve))
                {
                    writer.WriteObjectIdentifier(oid);
                }
            }

            using (writer.PushSequence(s_point))
            {
                writer.WriteBitString(point);
            }
        }

        CryptographicOperations.ZeroMemory(padded);
        return EncodeAndClear(writer);
    }

    /// <summary>The seed of an Ed25519 key (RFC 8410).</summary>
    private static byte[] EncodeSeed(ReadOnlySpan<byte> fields)
    {
        var reader = new WireReader(fields);
        reader.ReadSshBytes();
        var writer = new AsnWriter(AsnEncodingRules.DER, 64);
        writer.WriteOctetString(reader.ReadSshBytes()[..32]);
        return EncodeAndClear(writer);
    }

    private static byte[] EncodeAndClear(AsnWriter writer)
    {
        var encoded = writer.Encode();
        writer.Reset(); // clears its buffer
        return encoded;
    }

    private static ReadOnlySpan<byte> ReadUnsigned(ref WireReader reader) =>
        reader.ReadMpint().TryGetUnsigned(out var value)
            ? value
            : throw new SshCryptoException(SshCryptoError.InvalidUserKey, "a component of the key is not positive");

    internal static (string Oid, int Length) GetCurve(string type) => type switch
    {
        "ecdsa-sha2-nistp256" => ("1.2.840.10045.3.1.7", 32),
        "ecdsa-sha2-nistp384" => ("1.3.132.0.34", 48),
        "ecdsa-sha2-nistp521" => ("1.3.132.0.35", 66),
        _ => throw SshCryptoException.Unsupported($"a file with a `{type}` key"),
    };
}
