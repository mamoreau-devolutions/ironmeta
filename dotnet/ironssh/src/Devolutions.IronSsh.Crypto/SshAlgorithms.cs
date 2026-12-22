using System.Security.Cryptography;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Crypto;

/// <summary>
/// The algorithms to use, each list in order of preference. <see cref="Default"/> has what .NET and this system provide; use
/// <c>with</c> to restrict it, or to add implementations of others.
/// </summary>
public sealed record SshAlgorithms
{
    /// <summary>
    /// The secure algorithms available here. The post-quantum key exchanges come first. There is no SHA-1 and no CBC.
    /// </summary>
    public static SshAlgorithms Default { get; } = new();

    public IReadOnlyList<KexMethod> KexMethods { get; init; } =
    [
        .. ((KexMethod[])
        [
            KexMethod.Hybrid(
                "mlkem768x25519-sha256",
                HashAlgorithmName.SHA256,
                KeyEncapsulation.MlKem768,
                KeyAgreement.SystemX25519),
            KexMethod.Hybrid(
                "mlkem768nistp256-sha256",
                HashAlgorithmName.SHA256,
                KeyEncapsulation.MlKem768,
                KeyAgreement.NistP256),
            KexMethod.Hybrid(
                "mlkem1024nistp384-sha384",
                HashAlgorithmName.SHA384,
                KeyEncapsulation.MlKem1024,
                KeyAgreement.NistP384),
            KexMethod.Classical("curve25519-sha256", HashAlgorithmName.SHA256, KeyAgreement.SystemX25519),
            KexMethod.Classical("curve25519-sha256@libssh.org", HashAlgorithmName.SHA256, KeyAgreement.SystemX25519),
            KexMethod.Classical("ecdh-sha2-nistp256", HashAlgorithmName.SHA256, KeyAgreement.NistP256),
            KexMethod.Classical("ecdh-sha2-nistp384", HashAlgorithmName.SHA384, KeyAgreement.NistP384),
            KexMethod.Classical("ecdh-sha2-nistp521", HashAlgorithmName.SHA512, KeyAgreement.NistP521),
        ]).Where(method => method.IsSupported),
    ];

    /// <summary>The key types of hosts, users and certificate authorities.</summary>
    public IReadOnlyList<KeyType> KeyTypes { get; init; } =
        [KeyType.EcdsaNistP256, KeyType.EcdsaNistP384, KeyType.EcdsaNistP521, KeyType.Rsa];

    public IReadOnlyList<CipherAlgorithm> Ciphers { get; init; } =
    [
        .. ((CipherAlgorithm[])
        [
            CipherAlgorithm.Gcm(256),
            CipherAlgorithm.Gcm(128),
            CipherAlgorithm.Ctr(256),
            CipherAlgorithm.Ctr(128),
        ]).Where(cipher => cipher.IsSupported),
    ];

    /// <summary>The MACs, for the ciphers that are not AEAD.</summary>
    public IReadOnlyList<MacAlgorithm> Macs { get; init; } =
        [MacAlgorithm.HmacSha256Etm, MacAlgorithm.HmacSha512Etm, MacAlgorithm.HmacSha256, MacAlgorithm.HmacSha512];

    /// <summary>
    /// The key derivation of passphrase-protected OpenSSH private keys, which .NET lacks: null to refuse those keys.
    /// </summary>
    public BcryptPbkdf? BcryptPbkdf { get; init; }

    /// <summary>The signature algorithms of <see cref="KeyTypes"/>.</summary>
    public NameList SignatureAlgorithms => NameList.Create(KeyTypes.SelectMany(type => type.SignatureAlgorithms));

    /// <summary>The same with certificates.</summary>
    public NameList CertificateAlgorithms =>
        NameList.Create(KeyTypes.SelectMany(type => type.SignatureAlgorithms).Select(name => name + KeyType.CertificateSuffix));

    public KexMethod? FindKexMethod(string name) => KexMethods.FirstOrDefault(method => method.Name == name);

    public KeyType? FindKeyType(string name) => KeyTypes.FirstOrDefault(type => type.Name == name);

    public CipherAlgorithm? FindCipher(string name) => Ciphers.FirstOrDefault(cipher => cipher.Name == name);

    public MacAlgorithm? FindMac(string name) => Macs.FirstOrDefault(mac => mac.Name == name);
}

/// <summary>The bcrypt-pbkdf function of OpenBSD: fills <paramref name="key"/>.</summary>
public delegate void BcryptPbkdf(
    ReadOnlySpan<byte> passphrase,
    ReadOnlySpan<byte> salt,
    int rounds,
    Span<byte> key);
