using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Crypto;

/// <summary>What a certificate issued with <see cref="UserKey.SignUserCertificate"/> says.</summary>
/// <param name="KeyId">Shown in the server's logs.</param>
/// <param name="Principals">
/// The user names it is valid for. Name them: OpenSSH refuses a certificate without any, unless it is told otherwise.
/// </param>
/// <param name="ValidAfter">The start of its validity.</param>
/// <param name="ValidBefore">The end of its validity.</param>
public sealed record UserCertificateOptions(
    string KeyId,
    IReadOnlyList<string> Principals,
    DateTimeOffset ValidAfter,
    DateTimeOffset ValidBefore)
{
    public ulong Serial { get; init; }

    /// <summary>The only command it may run.</summary>
    public string? ForceCommand { get; init; }

    /// <summary>The addresses or CIDR blocks it may come from, separated by commas.</summary>
    public string? SourceAddress { get; init; }

    /// <summary>Whether it has the extensions that <c>ssh-keygen</c> gives by default, such as <c>permit-pty</c>.</summary>
    public bool PermitAll { get; init; } = true;

    /// <summary>A certificate valid from 5 minutes ago, for the clocks that differ, and for <paramref name="lifetime"/>.</summary>
    public static UserCertificateOptions Create(string keyId, IReadOnlyList<string> principals, TimeSpan lifetime)
    {
        var now = DateTimeOffset.UtcNow;
        return new UserCertificateOptions(keyId, principals, now.AddMinutes(-5), now + lifetime);
    }
}

/// <summary>
/// A private key, for <c>publickey</c> authentication or as a server's host key, with an optional certificate. Printing it
/// shows its type and fingerprint only.
/// </summary>
public sealed class UserKey : IDisposable
{
    private const string OpenSshLabel = "OPENSSH PRIVATE KEY";
    private static readonly byte[] OpenSshMagic = [.. "openssh-key-v1"u8, 0];

    private readonly SigningKey _key;
    private readonly bool _ownsKey;

    public UserKey(SigningKey key, string comment = "")
        : this(key, comment, null, true)
    {
    }

    private UserKey(SigningKey key, string comment, HostKey? certificate, bool ownsKey)
    {
        (_key, Comment, Certificate, _ownsKey) = (key, comment, certificate, ownsKey);
        var writer = new WireWriter();
        writer.WriteSshString(key.Type.Name);
        key.WritePublicKey(writer);
        PublicKeyBlob = writer.ToArray();
    }

    public KeyType KeyType => _key.Type;

    public string Comment { get; }

    /// <summary>The plain public key blob.</summary>
    public byte[] PublicKeyBlob { get; }

    /// <summary>The certificate, if any.</summary>
    public HostKey? Certificate { get; }

    /// <summary>The key blob of an authentication request: the certificate when there is one.</summary>
    public byte[] AuthenticationBlob => Certificate?.Blob ?? PublicKeyBlob;

    /// <summary>The fingerprint of the plain key, as OpenSSH shows it.</summary>
    public string Fingerprint => HostKey.GetFingerprint(PublicKeyBlob);

    /// <summary>
    /// The key in the form of <c>authorized_keys</c>, with its comment unless that would not stay on the line.
    /// </summary>
    public string AuthorizedKeyLine
    {
        get
        {
            var line = $"{KeyType} {System.Convert.ToBase64String(PublicKeyBlob)}";
            var comment = Comment.Trim();
            return comment.Length == 0 || comment.Any(char.IsControl) ? line : $"{line} {comment}";
        }
    }

    /// <summary>Generates a key, such as a one-session key to certify.</summary>
    public static UserKey Generate(KeyType? type = null, string comment = "") =>
        new((type ?? KeyType.EcdsaNistP256).Generate(), comment);

    /// <summary>Generates an RSA key of 2048 to 16384 bits. More than 4096 take long.</summary>
    public static UserKey GenerateRsa(int bits, string comment = "") =>
        bits is >= 2048 and <= RsaKeyType.MaxBits && bits % 64 == 0
        ? new(((RsaKeyType)KeyType.Rsa).Generate(bits), comment)
        : throw SshCryptoException.Unsupported($"a new RSA key of {bits} bits");

    /// <summary>
    /// Reads a private key file: OpenSSH's format, or PKCS#8, PKCS#1 and SEC1 in PEM, encrypted or not, and what
    /// <see cref="SshAlgorithms.PrivateKeyConverter"/> adds. Throws
    /// <see cref="SshCryptoException"/> when it cannot be read, or when the passphrase is missing or wrong. One
    /// that the file does not need is ignored.
    /// </summary>
    public static UserKey Parse(string text, string? passphrase = null, SshAlgorithms? algorithms = null)
    {
        algorithms ??= SshAlgorithms.Default;
        if (PemEncoding.TryFind(text, out var fields) && text[fields.Label] == "EC PARAMETERS")
        {
            // OpenSSL names the curve in a block of its own, which the key repeats.
            text = text[fields.Location.End..];
        }

        if (!PemEncoding.TryFind(text, out fields))
        {
            if (ParseEncryptedPem(text, passphrase, algorithms) is { } key)
            {
                return key;
            }

            return text.TrimStart().StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal)
                ? Convert(text, passphrase, algorithms, "a PuTTY private key")
                : throw Invalid("not a private key file");
        }

        var label = text[fields.Label];
        try
        {
            return label switch
            {
                OpenSshLabel => ParseOpenSsh(text[fields.Location], System.Convert.FromBase64String(text[fields.Base64Data]), passphrase, algorithms),
                "RSA PRIVATE KEY" =>
                    ImportRsa(System.Convert.FromBase64String(text[fields.Base64Data]), algorithms),
                "EC PRIVATE KEY" => ImportEcdsa(System.Convert.FromBase64String(text[fields.Base64Data]), algorithms),
                "PRIVATE KEY" => ParsePkcs8(System.Convert.FromBase64String(text[fields.Base64Data]), algorithms),
                "ENCRYPTED PRIVATE KEY" => ParseEncryptedPkcs8(
                    text[fields.Location],
                    System.Convert.FromBase64String(text[fields.Base64Data]),
                    passphrase ?? throw Invalid("the key needs a passphrase"),
                    algorithms),
                _ => throw SshCryptoException.Unsupported($"a file with a `{label}`"),
            };
        }
        catch (Exception e) when (e is CryptographicException or AsnContentException or FormatException or ArgumentException)
        {
            throw Invalid("the file is damaged, or the passphrase is wrong", e);
        }
    }

    /// <summary>
    /// The same key with its OpenSSH user certificate, from a <c>-cert.pub</c> file. The server checks its signature, its
    /// principals and its validity. The result shares this key: keep this one until both are done with.
    /// </summary>
    public UserKey WithCertificate(string line, SshAlgorithms? algorithms = null)
    {
        algorithms ??= SshAlgorithms.Default;
        var fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        byte[] blob;
        try
        {
            blob = System.Convert.FromBase64String(fields.Length > 1 ? fields[1] : throw Invalid("not a certificate file"));
        }
        catch (FormatException e)
        {
            throw Invalid("the certificate is not base64", e);
        }

        if (!new WireReader(blob).IsCertificate())
        {
            throw Invalid("a public key, not a certificate");
        }

        var certificate = HostKey.ReadCertificate(blob, algorithms, out _, out _);
        if (certificate.Certificate!.IsHost)
        {
            throw Invalid("a host certificate, not a user certificate");
        }

        if (!certificate.PublicKeyBlob.AsSpan().SequenceEqual(PublicKeyBlob))
        {
            throw Invalid("the certificate is for another key");
        }

        return new UserKey(_key, Comment, certificate, false);
    }

    /// <summary>
    /// The algorithm to sign with, given the server's <c>server-sig-algs</c> when it sent them. An RSA key uses
    /// <c>rsa-sha2-512</c> when the server lists it, otherwise <c>rsa-sha2-256</c>, or SHA-1 if <paramref name="algorithms"/>
    /// allows it (see <see cref="SshAlgorithms.WithLegacy"/>).
    /// </summary>
    public string SignatureAlgorithm(NameList? serverSigAlgs, SshAlgorithms? algorithms = null)
    {
        var names = SignatureAlgorithms(algorithms);
        return names.FirstOrDefault(name => serverSigAlgs?.Contains(name) == true) ?? names[^1];
    }

    /// <summary>What the key signs with, as <paramref name="algorithms"/> allows for its type.</summary>
    public IReadOnlyList<string> SignatureAlgorithms(SshAlgorithms? algorithms) =>
        (algorithms?.FindKeyType(KeyType.Name) ?? KeyType).SignatureAlgorithms;

    /// <summary>The algorithm to name in the request, which says when there is a certificate.</summary>
    public string AuthenticationAlgorithm(string signatureAlgorithm) =>
        Certificate is null ? signatureAlgorithm : signatureAlgorithm + KeyType.CertificateSuffix;

    /// <summary>Signs, giving a signature blob, with an algorithm that <paramref name="algorithms"/> allows.</summary>
    public byte[] Sign(string algorithm, ReadOnlySpan<byte> data, SshAlgorithms? algorithms = null) =>
        SignatureAlgorithms(algorithms).Contains(algorithm)
        ? HostKey.EncodeSignature(algorithm, _key.Sign(algorithm, data))
        : throw SshCryptoException.Unsupported($"signature algorithm `{algorithm}` with a `{KeyType}` key");

    /// <summary>
    /// Issues a certificate for a user's public key, with this key as the authority, in the form of a <c>-cert.pub</c>
    /// file. Servers trust it through OpenSSH's <c>TrustedUserCAKeys</c>.
    /// </summary>
    public string SignUserCertificate(HostKey subject, UserCertificateOptions options)
    {
        if (subject.Certificate is not null)
        {
            throw Invalid("a certificate cannot be certified");
        }

        var name = subject.KeyType.Name + KeyType.CertificateSuffix;
        var writer = new WireWriter(1024);
        writer.WriteSshString(name);
        writer.WriteSshBytes(RandomNumberGenerator.GetBytes(32));
        writer.WriteBytes(subject.PublicKeyBlob.AsSpan(sizeof(uint) + Encoding.ASCII.GetByteCount(subject.KeyType.Name)));
        writer.WriteUInt64BigEndian(options.Serial);
        writer.WriteUInt32BigEndian(SshCertificate.UserType);
        writer.WriteSshString(options.KeyId);
        writer.WriteSshBytes(Nested(list =>
        {
            foreach (var principal in options.Principals)
            {
                list.WriteSshString(principal);
            }
        }));
        writer.WriteUInt64BigEndian(checked((ulong)options.ValidAfter.ToUnixTimeSeconds()));
        writer.WriteUInt64BigEndian(checked((ulong)options.ValidBefore.ToUnixTimeSeconds()));

        // Both lists are sorted by name, and the data of an option is itself a string.
        writer.WriteSshBytes(Nested(list =>
        {
            foreach (var (option, value) in ((string, string?)[])
            [
                ("force-command", options.ForceCommand), ("source-address", options.SourceAddress),
            ])
            {
                if (value is not null)
                {
                    list.WriteSshString(option);
                    list.WriteSshBytes(Nested(data => data.WriteSshString(value)));
                }
            }
        }));
        writer.WriteSshBytes(Nested(list =>
        {
            foreach (var extension in options.PermitAll
                ? (string[])
                [
                    "permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding", "permit-pty",
                    "permit-user-rc",
                ]
                : [])
            {
                list.WriteSshString(extension);
                list.WriteSshBytes([]);
            }
        }));
        writer.WriteSshBytes([]);
        writer.WriteSshBytes(PublicKeyBlob);
        writer.WriteSshBytes(Sign(KeyType.SignatureAlgorithms[0], writer.WrittenSpan));
        return $"{name} {System.Convert.ToBase64String(writer.WrittenSpan)}";

        static byte[] Nested(Action<WireWriter> write)
        {
            var nested = new WireWriter();
            write(nested);
            return nested.ToArray();
        }
    }

    /// <summary>The private key in OpenSSH's format, without a passphrase: a secret to protect.</summary>
    public string ExportOpenSsh()
    {
        var secret = new WireWriter(4096);
        var check = RandomNumberGenerator.GetBytes(sizeof(uint));
        secret.WriteBytes(check);
        secret.WriteBytes(check);
        secret.WriteSshString(KeyType.Name);
        _key.WritePrivateKey(secret);
        secret.WriteSshString(Comment);
        for (byte padding = 1; secret.Length % 8 != 0; padding++)
        {
            secret.WriteByte(padding);
        }

        var file = new WireWriter(4096);
        file.WriteBytes(OpenSshMagic);
        file.WriteSshString("none");
        file.WriteSshString("none");
        file.WriteSshBytes([]);
        file.WriteUInt32BigEndian(1);
        file.WriteSshBytes(PublicKeyBlob);
        file.WriteSshBytes(secret.WrittenSpan);
        var text = PemEncoding.WriteString(OpenSshLabel, file.WrittenSpan) + "\n";
        secret.Clear();
        file.Clear();
        return text;
    }

    /// <summary>
    /// The private key as a file, a secret to protect. A certificate is not part of it, and only OpenSSH's and PuTTY's formats
    /// hold the comment.
    /// </summary>
    /// <param name="format">The form of the file.</param>
    /// <param name="passphrase">Encrypts the file. Null or empty: it is not encrypted.</param>
    /// <param name="rounds">
    /// How often the passphrase goes through the derivation, for <see cref="KeyFileFormat.OpenSsh"/> and
    /// <see cref="KeyFileFormat.Pkcs8"/>; null for the default.
    /// </param>
    /// <param name="algorithms">Their <see cref="SshAlgorithms.PrivateKeyEncrypter"/> does what .NET cannot.</param>
    /// <exception cref="SshCryptoException">The key, the encryption or the rounds are not possible in this format.</exception>
    public string Export(KeyFileFormat format, string? passphrase = null, int? rounds = null, SshAlgorithms? algorithms = null)
    {
        passphrase = string.IsNullOrEmpty(passphrase) ? null : passphrase;
        if (rounds is < 1 or > EncryptedPem.MaxIterations)
        {
            throw SshCryptoException.Unsupported($"a passphrase with {rounds} rounds");
        }

        if (format is KeyFileFormat.OpenSsh or KeyFileFormat.Putty3)
        {
            if (passphrase is null)
            {
                return format is KeyFileFormat.OpenSsh
                    ? ExportOpenSsh()
                    : throw SshCryptoException.Unsupported("this format without a passphrase: use version 2");
            }

            var encrypt = (algorithms ?? SshAlgorithms.Default).PrivateKeyEncrypter
                ?? throw SshCryptoException.Unsupported("writing a key with a passphrase in this format");
            return encrypt(ExportOpenSsh(), format, passphrase, rounds);
        }

        var fields = new WireWriter(4096);
        try
        {
            _key.WritePrivateKey(fields);
            return format switch
            {
                KeyFileFormat.Pkcs8 => PrivateKeyFileWriter.WritePkcs8(KeyType.Name, fields.WrittenSpan, passphrase, rounds),
                KeyFileFormat.Pem => PrivateKeyFileWriter.WritePem(KeyType.Name, fields.WrittenSpan, passphrase),
                KeyFileFormat.Putty => PrivateKeyFileWriter.WritePutty(
                    KeyType.Name, fields.WrittenSpan, PublicKeyBlob, Comment, passphrase),
                _ => throw new ArgumentOutOfRangeException(nameof(format)),
            };
        }
        finally
        {
            fields.Clear();
        }
    }

    public override string ToString() => $"{KeyType} {Fingerprint}";

    public void Dispose()
    {
        if (_ownsKey)
        {
            _key.Dispose();
        }
    }

    private static UserKey ParseOpenSsh(string text, byte[] file, string? passphrase, SshAlgorithms algorithms)
    {
        if (!file.AsSpan().StartsWith(OpenSshMagic))
        {
            throw Invalid("not an OpenSSH private key");
        }

        var reader = new WireReader(file.AsSpan(OpenSshMagic.Length));
        var cipher = reader.ReadSshString();
        var kdf = reader.ReadSshString();
        var kdfOptions = reader.ReadSshBytes();
        if (reader.ReadUInt32BigEndian() != 1)
        {
            throw SshCryptoException.Unsupported("a file with several private keys");
        }

        reader.ReadSshBytes(); // the public key
        var secret = reader.ReadSshBytes().ToArray();
        try
        {
            if ((cipher, kdf) != ("none", "none"))
            {
                CheckEncryption(cipher, kdf, kdfOptions);
                return Convert(
                    text, passphrase ?? throw Invalid("the key needs a passphrase"), algorithms, "a key with a passphrase");
            }

            var fields = new WireReader(secret);
            if (fields.ReadUInt32BigEndian() != fields.ReadUInt32BigEndian())
            {
                throw Invalid("the file is damaged");
            }

            var name = fields.ReadSshString();
            var type = algorithms.FindKeyType(name) ?? throw SshCryptoException.Unsupported($"private key type `{name}`");
            var key = type.ReadPrivateKey(ref fields);
            return new UserKey(key, fields.ReadSshText());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(file);
        }
    }

    /// <summary>Reads the old form of an encrypted PEM file; null when it is something else.</summary>
    private static UserKey? ParseEncryptedPem(string text, string? passphrase, SshAlgorithms algorithms)
    {
        byte[]? der = null;
        try
        {
            if (!EncryptedPem.TryFind(text, out var label, out var cipher, out var iv, out var data))
            {
                return null;
            }

            if (label is not ("RSA PRIVATE KEY" or "EC PRIVATE KEY"))
            {
                throw SshCryptoException.Unsupported($"a file with a `{label}`");
            }

            der = EncryptedPem.Decrypt(cipher, iv, data, passphrase ?? throw Invalid("the key needs a passphrase"));
            return label == "RSA PRIVATE KEY" ? ImportRsa(der, algorithms) : ImportEcdsa(der, algorithms);
        }
        catch (Exception e) when (e is CryptographicException or AsnContentException or FormatException or ArgumentException)
        {
            throw Invalid("the file is damaged, or the passphrase is wrong", e);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    /// <summary>
    /// Checks how an OpenSSH file is encrypted before it goes to native code. Each round of the key derivation takes
    /// milliseconds: a damaged count would never end.
    /// </summary>
    private static void CheckEncryption(string cipher, string kdf, ReadOnlySpan<byte> kdfOptions)
    {
        if (cipher is not ("aes256-ctr" or "aes256-cbc") || kdf != "bcrypt")
        {
            throw SshCryptoException.Unsupported($"a private key encrypted with `{cipher}` ({kdf})");
        }

        var options = new WireReader(kdfOptions);
        if (options.ReadSshBytes().IsEmpty || options.ReadUInt32BigEndian() is 0 or > 10_000)
        {
            throw Invalid("the file is damaged");
        }
    }

    private static UserKey Convert(string text, string? passphrase, SshAlgorithms algorithms, string what)
    {
        var convert = algorithms.PrivateKeyConverter ?? throw SshCryptoException.Unsupported(what);
        var converted = convert(text, passphrase);
        var key = Parse(converted.OpenSshText, null, algorithms with { PrivateKeyConverter = null });
        return new UserKey(key._key, converted.Comment);
    }

    private static UserKey ParseEncryptedPkcs8(string pem, byte[] file, string passphrase, SshAlgorithms algorithms)
    {
        if (EncryptedPem.DecryptPkcs8(file, passphrase) is { } plain)
        {
            return ParsePkcs8(plain, algorithms);
        }

        // An older scheme, which .NET may know.
        try
        {
            return ImportRsa(key => key.ImportFromEncryptedPem(pem, passphrase), algorithms);
        }
        catch (CryptographicException)
        {
            return ImportEcdsa(key => key.ImportFromEncryptedPem(pem, passphrase), algorithms);
        }
    }

    /// <summary>Reads the key, and clears the file.</summary>
    private static UserKey ParsePkcs8(byte[] file, SshAlgorithms algorithms)
    {
        byte[]? ec = null;
        try
        {
            if (IsEd25519(file))
            {
                return Convert(PemEncoding.WriteString("PRIVATE KEY", file), null, algorithms, "an Ed25519 key");
            }

            ec = EcPrivateKeyFile.FromPkcs8(file);
            return ec is null
                ? ImportRsa(key => key.ImportPkcs8PrivateKey(file, out _), algorithms)
                : ImportEcdsa(ec, algorithms);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ec);
            CryptographicOperations.ZeroMemory(file);
        }
    }

    /// <summary>Whether a PKCS#8 key has the object identifier 1.3.101.112.</summary>
    private static bool IsEd25519(ReadOnlySpan<byte> pkcs8) =>
        pkcs8.Length < 128 && pkcs8.IndexOf((ReadOnlySpan<byte>)[6, 3, 0x2b, 0x65, 0x70]) >= 0;

    private static UserKey ImportRsa(byte[] file, SshAlgorithms algorithms)
    {
        try
        {
            return ImportRsa(key => key.ImportRSAPrivateKey(file, out _), algorithms);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(file);
        }
    }

    private static UserKey ImportEcdsa(byte[] file, SshAlgorithms algorithms)
    {
        byte[]? complete = null;
        try
        {
            complete = EcPrivateKeyFile.Complete(file);
            return ImportEcdsa(key => key.ImportECPrivateKey(complete, out _), algorithms);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(complete);
            CryptographicOperations.ZeroMemory(file);
        }
    }

    private static UserKey ImportRsa(Action<RSA> import, SshAlgorithms algorithms)
    {
        var key = RSA.Create();
        try
        {
            import(key);

            // OpenSSL imports some damaged files that .NET cannot export from it later.
            var parameters = key.ExportParameters(true);
            foreach (var secret in (byte[]?[])
            [
                parameters.D, parameters.P, parameters.Q, parameters.DP, parameters.DQ, parameters.InverseQ,
            ])
            {
                CryptographicOperations.ZeroMemory(secret);
            }

            return algorithms.KeyTypes.OfType<RsaKeyType>().FirstOrDefault() is { } type && key.KeySize >= RsaKeyType.MinBits
                ? new UserKey(type.Wrap(key))
                : throw SshCryptoException.Unsupported($"a {key.KeySize}-bit RSA key");
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static UserKey ImportEcdsa(Action<ECDsa> import, SshAlgorithms algorithms)
    {
        using var process = ProcessUser.Enter();
        var key = ECDsa.Create();
        try
        {
            import(key);

            // None when the file spells the parameters of the curve out instead of naming it.
            var curve = key.ExportParameters(false).Curve is { IsNamed: true } named ? named.Oid : null;
            var type = curve is null ? null : algorithms.KeyTypes.OfType<EcdsaKeyType>().FirstOrDefault(
                type => type.Curve.Oid.Value == curve.Value || type.Curve.Oid.FriendlyName == curve.FriendlyName);
            return type is null
                ? throw SshCryptoException.Unsupported($"an elliptic curve key on {curve?.FriendlyName ?? "a curve without a name"}")
                : new UserKey(type.Wrap(key));
        }
        catch (PlatformNotSupportedException)
        {
            key.Dispose();
            throw SshCryptoException.Unsupported("an elliptic curve key on a curve that the system does not know");
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static SshCryptoException Invalid(string reason, Exception? inner = null) => inner is null
        ? new SshCryptoException(SshCryptoError.InvalidUserKey, reason)
        : new SshCryptoException(SshCryptoError.InvalidUserKey, reason, inner);
}
