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
            var line = $"{KeyType} {Convert.ToBase64String(PublicKeyBlob)}";
            var comment = Comment.Trim();
            return comment.Length == 0 || comment.Any(char.IsControl) ? line : $"{line} {comment}";
        }
    }

    /// <summary>Generates a key, such as a one-session key to certify.</summary>
    public static UserKey Generate(KeyType? type = null, string comment = "") =>
        new((type ?? KeyType.EcdsaNistP256).Generate(), comment);

    /// <summary>
    /// Reads a private key file: OpenSSH's format, or PKCS#8, PKCS#1 and SEC1 in PEM. Throws
    /// <see cref="SshCryptoException"/> when it cannot be read, or when the passphrase is missing or wrong.
    /// </summary>
    public static UserKey Parse(string text, string? passphrase = null, SshAlgorithms? algorithms = null)
    {
        algorithms ??= SshAlgorithms.Default;
        if (!PemEncoding.TryFind(text, out var fields))
        {
            throw Invalid("not a private key file");
        }

        var label = text[fields.Label];
        try
        {
            var pem = text.AsSpan()[fields.Location];
            return label switch
            {
                OpenSshLabel => ParseOpenSsh(Convert.FromBase64String(text[fields.Base64Data]), passphrase, algorithms),
                "RSA PRIVATE KEY" => ImportRsa(pem, null, algorithms),
                "EC PRIVATE KEY" => ImportEcdsa(pem, null, algorithms),
                "PRIVATE KEY" => ImportPkcs8(pem, null, algorithms),
                "ENCRYPTED PRIVATE KEY" =>
                    ImportPkcs8(pem, passphrase ?? throw Invalid("the key needs a passphrase"), algorithms),
                _ => throw SshCryptoException.Unsupported($"a file with a `{label}`"),
            };
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException)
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
            blob = Convert.FromBase64String(fields.Length > 1 ? fields[1] : throw Invalid("not a certificate file"));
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
    /// <c>rsa-sha2-512</c> when the server lists it, otherwise <c>rsa-sha2-256</c>, and never SHA-1.
    /// </summary>
    public string SignatureAlgorithm(NameList? serverSigAlgs)
    {
        var algorithms = KeyType.SignatureAlgorithms;
        return algorithms.FirstOrDefault(name => serverSigAlgs?.Contains(name) == true) ?? algorithms[^1];
    }

    /// <summary>The algorithm to name in the request, which says when there is a certificate.</summary>
    public string AuthenticationAlgorithm(string signatureAlgorithm) =>
        Certificate is null ? signatureAlgorithm : signatureAlgorithm + KeyType.CertificateSuffix;

    /// <summary>Signs, giving a signature blob.</summary>
    public byte[] Sign(string algorithm, ReadOnlySpan<byte> data) => KeyType.SignatureAlgorithms.Contains(algorithm)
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
        return $"{name} {Convert.ToBase64String(writer.WrittenSpan)}";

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

    public override string ToString() => $"{KeyType} {Fingerprint}";

    public void Dispose()
    {
        if (_ownsKey)
        {
            _key.Dispose();
        }
    }

    private static UserKey ParseOpenSsh(byte[] file, string? passphrase, SshAlgorithms algorithms)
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
                Decrypt(secret, cipher, kdf, kdfOptions, passphrase, algorithms);
            }

            var fields = new WireReader(secret);
            if (fields.ReadUInt32BigEndian() != fields.ReadUInt32BigEndian())
            {
                throw Invalid(cipher == "none" ? "the file is damaged" : "the passphrase is wrong");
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

    private static void Decrypt(
        byte[] secret,
        string cipher,
        string kdf,
        ReadOnlySpan<byte> kdfOptions,
        string? passphrase,
        SshAlgorithms algorithms)
    {
        if (cipher is not ("aes256-ctr" or "aes256-cbc") || kdf != "bcrypt" || algorithms.BcryptPbkdf is not { } derive)
        {
            throw SshCryptoException.Unsupported($"a private key encrypted with `{cipher}` ({kdf})");
        }

        if (passphrase is null)
        {
            throw Invalid("the key needs a passphrase");
        }

        if (secret.Length % AesCtr.BlockSize != 0)
        {
            throw Invalid("the file is damaged");
        }

        var options = new WireReader(kdfOptions);
        var salt = options.ReadSshBytes();
        var rounds = options.ReadUInt32BigEndian();
        if (salt.IsEmpty || rounds is 0 or > 10_000)
        {
            // Each round takes milliseconds: a damaged count would never end.
            throw Invalid("the file is damaged");
        }

        var password = Encoding.UTF8.GetBytes(passphrase);
        var material = new byte[32 + AesCtr.BlockSize];
        var key = new byte[32];
        try
        {
            derive(password, salt, (int)rounds, material);
            material.AsSpan(0, 32).CopyTo(key);
            var iv = material.AsSpan(32);
            if (cipher == "aes256-ctr")
            {
                using var aes = new AesCtr(key, iv);
                aes.Transform(secret);
            }
            else
            {
                using var aes = Aes.Create();
                aes.Key = key;
                aes.DecryptCbc(secret, iv, PaddingMode.None).CopyTo(secret, 0);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(material);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static UserKey ImportPkcs8(ReadOnlySpan<char> pem, string? passphrase, SshAlgorithms algorithms)
    {
        try
        {
            return ImportRsa(pem, passphrase, algorithms);
        }
        catch (CryptographicException)
        {
            return ImportEcdsa(pem, passphrase, algorithms);
        }
    }

    private static UserKey ImportRsa(ReadOnlySpan<char> pem, string? passphrase, SshAlgorithms algorithms)
    {
        var key = RSA.Create();
        try
        {
            Import(key, pem, passphrase);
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

    private static UserKey ImportEcdsa(ReadOnlySpan<char> pem, string? passphrase, SshAlgorithms algorithms)
    {
        var key = ECDsa.Create();
        try
        {
            Import(key, pem, passphrase);
            var curve = key.ExportParameters(false).Curve.Oid;
            var type = algorithms.KeyTypes.OfType<EcdsaKeyType>().FirstOrDefault(
                type => type.Curve.Oid.Value == curve.Value || type.Curve.Oid.FriendlyName == curve.FriendlyName);
            return type is null
                ? throw SshCryptoException.Unsupported($"an elliptic curve key on {curve.FriendlyName}")
                : new UserKey(type.Wrap(key));
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static void Import(AsymmetricAlgorithm key, ReadOnlySpan<char> pem, string? passphrase)
    {
        if (passphrase is null)
        {
            key.ImportFromPem(pem);
        }
        else
        {
            key.ImportFromEncryptedPem(pem, passphrase);
        }
    }

    private static SshCryptoException Invalid(string reason, Exception? inner = null) => inner is null
        ? new SshCryptoException(SshCryptoError.InvalidUserKey, reason)
        : new SshCryptoException(SshCryptoError.InvalidUserKey, reason, inner);
}
