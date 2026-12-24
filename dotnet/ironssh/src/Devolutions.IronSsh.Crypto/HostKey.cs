using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Crypto;

/// <summary>
/// A public key parsed from its blob: a server's host key, or a user's; plain, or in an OpenSSH certificate.
/// </summary>
public sealed class HostKey
{
    private readonly VerifyingKey _key;

    private HostKey(byte[] blob, byte[] publicKey, KeyType type, VerifyingKey key, SshCertificate? certificate)
    {
        (Blob, PublicKeyBlob, KeyType, _key, Certificate) = (blob, publicKey, type, key, certificate);
    }

    /// <summary>The blob, as received.</summary>
    public byte[] Blob { get; }

    /// <summary>The blob of the plain key: <see cref="Blob"/> itself, or the key that the certificate certifies.</summary>
    public byte[] PublicKeyBlob { get; }

    /// <summary>The type of the plain key.</summary>
    public KeyType KeyType { get; }

    /// <summary>The certificate, when it is one.</summary>
    public SshCertificate? Certificate { get; }

    /// <summary>The size of an RSA modulus in bits.</summary>
    public int? RsaBits => _key.RsaBits;

    /// <summary>The size of the plain key in bits, as <c>ssh-keygen -l</c> shows it.</summary>
    public int Bits => RsaBits ?? KeyType.Name switch
    {
        "ecdsa-sha2-nistp384" => 384,
        "ecdsa-sha2-nistp521" => 521,
        _ => 256,
    };

    /// <summary>
    /// The old form of the fingerprint, <c>MD5:</c> and hexadecimal, to compare with a list that has only that one. MD5 is
    /// broken: do not decide on it alone.
    /// </summary>
    public string Md5Fingerprint =>
        "MD5:" + BitConverter.ToString(System.Security.Cryptography.MD5.HashData(PublicKeyBlob)).Replace('-', ':').ToLowerInvariant();

    /// <summary>
    /// The fingerprint with SHA-1, <c>SHA1:</c> and unpadded base64, as some old tools show it. SHA-1 is broken: do not decide on
    /// it alone.
    /// </summary>
    public string Sha1Fingerprint =>
        "SHA1:" + Convert.ToBase64String(System.Security.Cryptography.SHA1.HashData(PublicKeyBlob)).TrimEnd('=');

    /// <summary>The plain key as a file, with <paramref name="comment"/> where the format has a place for it.</summary>
    public string Export(PublicKeyFormat format, string comment = "") => PublicKeyFile.Write(this, format, comment);

    /// <summary>
    /// The fingerprint of the plain key as OpenSSH shows it, <c>SHA256:</c> and unpadded base64.
    /// </summary>
    public string Fingerprint => GetFingerprint(PublicKeyBlob);

    /// <summary>The fingerprint of a plain key blob.</summary>
    public static string GetFingerprint(ReadOnlySpan<byte> publicKeyBlob) =>
        "SHA256:" + Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(publicKeyBlob)).TrimEnd('=');

    /// <summary>
    /// Parses a blob. The signature of a certificate is checked; whether its authority is trusted, its principals, its
    /// validity and its options are for the caller.
    /// </summary>
    public static HostKey Parse(ReadOnlySpan<byte> blob, SshAlgorithms? algorithms = null)
    {
        algorithms ??= SshAlgorithms.Default;
        var reader = new WireReader(blob);
        var name = reader.ReadSshString();
        if (!name.EndsWith(KeyType.CertificateSuffix, StringComparison.Ordinal))
        {
            var type = FindType(algorithms, name);
            var key = type.ReadPublicKey(ref reader);
            reader.EnsureEnd();
            var copy = blob.ToArray();
            return new HostKey(copy, copy, type, key, null);
        }

        var certified = ReadCertificate(blob, algorithms, out var signedLength, out var signature);
        var authority = certified.Certificate!.AuthorityKey;
        if (new WireReader(authority).IsCertificate())
        {
            throw Invalid("a certificate signed by a certificate");
        }

        var signatureReader = new WireReader(signature);
        var signatureAlgorithm = signatureReader.ReadSshString();
        if (signatureAlgorithm == RsaKeyType.Sha1Name)
        {
            // Whoever gets a certificate can forge another with a collision, unlike the signature of a login.
            throw SshCryptoException.Unsupported("a certificate signed with SHA-1");
        }

        Parse(authority, algorithms).Verify(signatureAlgorithm, blob[..signedLength], signature);
        return certified;
    }

    /// <summary>Reads a certificate without checking its signature.</summary>
    internal static HostKey ReadCertificate(
        ReadOnlySpan<byte> blob,
        SshAlgorithms algorithms,
        out int signedLength,
        out ReadOnlySpan<byte> signature)
    {
        var reader = new WireReader(blob);
        var type = FindType(algorithms, reader.ReadSshString()[..^KeyType.CertificateSuffix.Length]);
        reader.ReadSshBytes(); // the nonce
        var fields = reader.Position;
        var key = type.ReadPublicKey(ref reader);
        var publicKey = new WireWriter();
        publicKey.WriteSshString(type.Name);
        publicKey.WriteBytes(blob[fields..reader.Position]);

        var serial = reader.ReadUInt64BigEndian();
        var kind = reader.ReadUInt32BigEndian();
        if (kind is not (SshCertificate.UserType or SshCertificate.HostType))
        {
            // Anything else would otherwise pass for a user certificate.
            throw Invalid("unknown certificate type");
        }

        var keyId = reader.ReadSshString();
        var principals = new List<string>();
        var list = new WireReader(reader.ReadSshBytes());
        while (!list.IsEmpty)
        {
            principals.Add(list.ReadSshString());
        }

        var validAfter = reader.ReadUInt64BigEndian();
        var validBefore = reader.ReadUInt64BigEndian();
        var options = ReadOptions(reader.ReadSshBytes());
        if (kind == SshCertificate.HostType && options.Count != 0)
        {
            // None is defined for hosts, and one that is not honoured voids the certificate.
            throw Invalid("host certificate with critical options");
        }

        var extensions = ReadOptions(reader.ReadSshBytes());
        reader.ReadSshBytes(); // reserved
        var authority = reader.ReadSshBytes().ToArray();
        signedLength = reader.Position;
        signature = reader.ReadSshBytes();
        reader.EnsureEnd();
        return new HostKey(
            blob.ToArray(),
            publicKey.ToArray(),
            type,
            key,
            new SshCertificate(
                authority,
                kind == SshCertificate.HostType,
                serial,
                keyId,
                principals,
                validAfter,
                validBefore,
                options,
                [.. extensions.Select(extension => extension.Name)]));
    }

    /// <summary>
    /// Checks a signature blob over <paramref name="data"/>. It must use <paramref name="algorithm"/>, the negotiated one.
    /// For a certificate, that is the certificate algorithm (<c>...-cert-v01@openssh.com</c>), and the signature has the
    /// plain name. Throws <see cref="SshCryptoException"/> when it is not good.
    /// </summary>
    public void Verify(string algorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signatureBlob)
    {
        var isCertificateAlgorithm = algorithm.EndsWith(KeyType.CertificateSuffix, StringComparison.Ordinal);
        if (isCertificateAlgorithm != (Certificate is not null))
        {
            throw SshCryptoException.Unsupported(
                $"algorithm `{algorithm}` with a {(Certificate is null ? "plain key" : "certificate")}");
        }

        var plain = isCertificateAlgorithm ? algorithm[..^KeyType.CertificateSuffix.Length] : algorithm;
        var reader = new WireReader(signatureBlob);
        var used = reader.ReadSshString();
        var signature = reader.ReadSshBytes();
        reader.EnsureEnd();
        if (used != plain)
        {
            throw new SshCryptoException(
                SshCryptoError.InvalidSignature,
                $"signed with `{used}`, but `{plain}` was negotiated");
        }

        if (!KeyType.SignatureAlgorithms.Contains(plain))
        {
            throw SshCryptoException.Unsupported($"signature algorithm `{plain}` with a `{KeyType}` key");
        }

        if (!_key.Verify(plain, data, signature))
        {
            throw new SshCryptoException(SshCryptoError.BadSignature, "the signature does not verify");
        }
    }

    public override string ToString() => $"{KeyType} {Fingerprint}";

    /// <summary>Encodes a signature blob.</summary>
    internal static byte[] EncodeSignature(string algorithm, ReadOnlySpan<byte> signature)
    {
        var writer = new WireWriter();
        writer.WriteSshString(algorithm);
        writer.WriteSshBytes(signature);
        return writer.ToArray();
    }

    private static KeyType FindType(SshAlgorithms algorithms, string name) =>
        algorithms.FindKeyType(name) ?? throw SshCryptoException.Unsupported($"key type `{name}`");

    /// <summary>Reads critical options or extensions, each name once.</summary>
    private static List<CertificateOption> ReadOptions(ReadOnlySpan<byte> data)
    {
        var reader = new WireReader(data);
        var options = new List<CertificateOption>();
        var names = new HashSet<string>();
        while (!reader.IsEmpty)
        {
            var option = new CertificateOption(reader.ReadSshString(), reader.ReadSshBytes().ToArray());
            if (!names.Add(option.Name))
            {
                throw Invalid("certificate option repeated");
            }

            options.Add(option);
        }

        return options;
    }

    private static SshCryptoException Invalid(string reason) => new(SshCryptoError.InvalidHostKey, reason);
}

/// <summary>A critical option of a certificate, such as <c>force-command</c>, with its data.</summary>
public sealed record CertificateOption(string Name, byte[] Data);

/// <summary>The certificate of a <see cref="HostKey"/> (OpenSSH's <c>PROTOCOL.certkeys</c>).</summary>
public sealed class SshCertificate
{
    internal const uint UserType = 1;
    internal const uint HostType = 2;

    internal SshCertificate(
        byte[] authorityKey,
        bool isHost,
        ulong serial,
        string keyId,
        IReadOnlyList<string> principals,
        ulong validAfter,
        ulong validBefore,
        IReadOnlyList<CertificateOption> criticalOptions,
        IReadOnlyList<string> extensions)
    {
        AuthorityKey = authorityKey;
        IsHost = isHost;
        Serial = serial;
        KeyId = keyId;
        Principals = principals;
        ValidAfter = validAfter;
        ValidBefore = validBefore;
        CriticalOptions = criticalOptions;
        Extensions = extensions;
    }

    /// <summary>The blob of the authority's key.</summary>
    public byte[] AuthorityKey { get; }

    /// <summary>Whether it is for a host, not a user.</summary>
    public bool IsHost { get; }

    public ulong Serial { get; }

    public string KeyId { get; }

    /// <summary>The host or user names it is valid for.</summary>
    public IReadOnlyList<string> Principals { get; }

    /// <summary>The start of its validity, in seconds since 1970.</summary>
    public ulong ValidAfter { get; }

    /// <summary>The end of its validity, in seconds since 1970; the largest value when it does not expire.</summary>
    public ulong ValidBefore { get; }

    /// <summary>
    /// What restricts a user certificate. A server must refuse a certificate with an option that it does not honour.
    /// </summary>
    public IReadOnlyList<CertificateOption> CriticalOptions { get; }

    /// <summary>What a user certificate permits, such as <c>permit-pty</c>.</summary>
    public IReadOnlyList<string> Extensions { get; }

    public bool IsValidAt(DateTimeOffset time)
    {
        var now = (ulong)Math.Max(time.ToUnixTimeSeconds(), 0);
        return ValidAfter <= now && now < ValidBefore;
    }
}

internal static class CertificateReader
{
    /// <summary>Whether a key blob starts with the name of a certificate type.</summary>
    public static bool IsCertificate(this WireReader reader) =>
        reader.ReadSshString().EndsWith(KeyType.CertificateSuffix, StringComparison.Ordinal);
}
