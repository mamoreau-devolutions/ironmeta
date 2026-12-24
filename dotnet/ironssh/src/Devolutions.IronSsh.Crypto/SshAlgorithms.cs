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

    public IReadOnlyList<KexMethod> KexMethods { get; init; } = CreateKexMethods(KeyAgreement.SystemX25519);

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
    /// Diffie-Hellman over finite fields, for <see cref="WithLegacy"/>: in the groups of RFC 3526, then in one that the server
    /// chooses, then what has SHA-1. They are not in <see cref="Default"/> because .NET has no constant-time implementation of
    /// them. The keys serve only once, which leaves little to learn from the time they take.
    /// </summary>
    public static IReadOnlyList<KexMethod> LegacyKexMethods { get; } =
    [
        KexMethod.Classical("diffie-hellman-group14-sha256", HashAlgorithmName.SHA256, ModpGroup.Group14),
        KexMethod.Classical("diffie-hellman-group16-sha512", HashAlgorithmName.SHA512, ModpGroup.Group16),
        KexMethod.Classical("diffie-hellman-group18-sha512", HashAlgorithmName.SHA512, ModpGroup.Group18),
        new GroupExchangeKex("diffie-hellman-group-exchange-sha256", HashAlgorithmName.SHA256, 2048, 3072),
        new GroupExchangeKex("diffie-hellman-group-exchange-sha1", HashAlgorithmName.SHA1, 1024, 2048),
        KexMethod.Classical("diffie-hellman-group14-sha1", HashAlgorithmName.SHA1, ModpGroup.Group14),
        KexMethod.Classical("diffie-hellman-group1-sha1", HashAlgorithmName.SHA1, ModpGroup.Group1),
    ];

    /// <summary>
    /// The same, then those that only old servers and devices need: AES and 3DES in CBC mode, HMAC with SHA-1, RSA signatures
    /// with SHA-1, <c>aes192-ctr</c>, and <see cref="LegacyKexMethods"/>. Use it for the connections that fail without it: these algorithms are weak, and an
    /// attacker may recover data or, with time, pass for the server. Everything else is still preferred.
    /// </summary>
    public SshAlgorithms WithLegacy() => this with
    {
        KexMethods = [.. KexMethods.UnionBy(LegacyKexMethods, method => method.Name)],
        KeyTypes = [.. KeyTypes.Select(type => type == KeyType.Rsa ? KeyType.RsaWithSha1 : type)],
        Ciphers =
        [
            .. Ciphers.UnionBy(
                [
                    CipherAlgorithm.Ctr(192),
                    CipherAlgorithm.Cbc(256),
                    CipherAlgorithm.Cbc(192),
                    CipherAlgorithm.Cbc(128),
                    CipherAlgorithm.TripleDesCbc,
                ],
                cipher => cipher.Name),
        ],
        Macs = [.. Macs.UnionBy([MacAlgorithm.HmacSha1Etm, MacAlgorithm.HmacSha1], mac => mac.Name)],
    };

    /// <summary>
    /// The same without Diffie-Hellman in groups of fewer bits, 1024 to 4096, and with this size as the smallest that a server
    /// may choose. Otherwise that is 2048, or 1024 for the method with SHA-1. It does not add methods: see
    /// <see cref="WithLegacy"/>.
    /// </summary>
    public SshAlgorithms WithSmallestGroup(int bits)
    {
        if (bits is < 1024 or > GroupExchangeKex.MaxBits)
        {
            throw new ArgumentOutOfRangeException(nameof(bits), bits, $"1024 to {GroupExchangeKex.MaxBits} bits.");
        }

        return this with
        {
            KexMethods =
            [
                .. KexMethods
                    .Where(method => (method as ClassicalKex)?.GroupBits is not { } size || size >= bits)
                    .Select(method => method is GroupExchangeKex exchange ? exchange.WithMinimum(bits) : method),
            ],
        };
    }

    /// <summary>
    /// Reads the private key files that .NET cannot, such as OpenSSH's with a passphrase and PuTTY's: null to refuse them.
    /// </summary>
    public PrivateKeyConverter? PrivateKeyConverter { get; init; }

    /// <summary>
    /// Encrypts the private key files that .NET cannot, OpenSSH's and version 3 of PuTTY's: null to refuse them.
    /// </summary>
    public PrivateKeyEncrypter? PrivateKeyEncrypter { get; init; }

    /// <summary>The signature algorithms of <see cref="KeyTypes"/>.</summary>
    public NameList SignatureAlgorithms => NameList.Create(KeyTypes.SelectMany(type => type.SignatureAlgorithms));

    /// <summary>The same with certificates.</summary>
    public NameList CertificateAlgorithms =>
        NameList.Create(KeyTypes.SelectMany(type => type.SignatureAlgorithms).Select(name => name + KeyType.CertificateSuffix));

    /// <summary>
    /// The key exchange methods this system supports, in order of preference, with an implementation of X25519.
    /// </summary>
    public static IReadOnlyList<KexMethod> CreateKexMethods(KeyAgreement x25519) =>
    [
        .. ((KexMethod[])
        [
            KexMethod.Hybrid("mlkem768x25519-sha256", HashAlgorithmName.SHA256, KeyEncapsulation.MlKem768, x25519),
            KexMethod.Hybrid(
                "mlkem768nistp256-sha256", HashAlgorithmName.SHA256, KeyEncapsulation.MlKem768, KeyAgreement.NistP256),
            KexMethod.Hybrid(
                "mlkem1024nistp384-sha384", HashAlgorithmName.SHA384, KeyEncapsulation.MlKem1024, KeyAgreement.NistP384),
            KexMethod.Classical("curve25519-sha256", HashAlgorithmName.SHA256, x25519),
            KexMethod.Classical("curve25519-sha256@libssh.org", HashAlgorithmName.SHA256, x25519),
            KexMethod.Classical("ecdh-sha2-nistp256", HashAlgorithmName.SHA256, KeyAgreement.NistP256),
            KexMethod.Classical("ecdh-sha2-nistp384", HashAlgorithmName.SHA384, KeyAgreement.NistP384),
            KexMethod.Classical("ecdh-sha2-nistp521", HashAlgorithmName.SHA512, KeyAgreement.NistP521),
        ]).Where(method => method.IsSupported),
    ];

    public KexMethod? FindKexMethod(string name) => KexMethods.FirstOrDefault(method => method.Name == name);

    public KeyType? FindKeyType(string name) => KeyTypes.FirstOrDefault(type => type.Name == name);

    public CipherAlgorithm? FindCipher(string name) => Ciphers.FirstOrDefault(cipher => cipher.Name == name);

    public MacAlgorithm? FindMac(string name) => Macs.FirstOrDefault(mac => mac.Name == name);
}

/// <summary>
/// Converts a private key file to OpenSSH's format without a passphrase. Throws <see cref="SshCryptoException"/> when it
/// cannot be read, or when the passphrase is missing or wrong.
/// </summary>
public delegate ConvertedPrivateKey PrivateKeyConverter(string text, string? passphrase);

/// <summary>
/// Encrypts a private key, given in OpenSSH's format without a passphrase, for <see cref="KeyFileFormat.OpenSsh"/> or
/// <see cref="KeyFileFormat.Putty3"/>. Null rounds are the default; throws <see cref="SshCryptoException"/> when it cannot use
/// others.
/// </summary>
public delegate string PrivateKeyEncrypter(string openSshText, KeyFileFormat format, string passphrase, int? rounds);

/// <summary>A private key in OpenSSH's format without a passphrase, and its comment.</summary>
public readonly record struct ConvertedPrivateKey(string OpenSshText, string Comment)
{
    public override string ToString() => nameof(ConvertedPrivateKey);
}
