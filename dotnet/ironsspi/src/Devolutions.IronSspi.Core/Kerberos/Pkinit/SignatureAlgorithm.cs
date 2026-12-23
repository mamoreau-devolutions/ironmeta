using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Kerberos.Pkinit;

/// <summary>A hash function, with its name in the messages.</summary>
internal sealed class DigestAlgorithm
{
    private readonly string _oid;

    private DigestAlgorithm(string oid, HashAlgorithmName name)
    {
        _oid = oid;
        Name = name;
    }

    /// <summary>Only for what a KDC signed.</summary>
    internal static DigestAlgorithm Sha1 { get; } = new("1.3.14.3.2.26", HashAlgorithmName.SHA1);

    internal static DigestAlgorithm Sha256 { get; } = new("2.16.840.1.101.3.4.2.1", HashAlgorithmName.SHA256);

    internal static DigestAlgorithm Sha384 { get; } = new("2.16.840.1.101.3.4.2.2", HashAlgorithmName.SHA384);

    internal static DigestAlgorithm Sha512 { get; } = new("2.16.840.1.101.3.4.2.3", HashAlgorithmName.SHA512);

    internal HashAlgorithmName Name { get; }

    internal byte[] Compute(ReadOnlySpan<byte> data)
    {
        using var hash = IncrementalHash.CreateHash(Name);
        hash.AppendData(data);
        return hash.GetHashAndReset();
    }

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(_oid);

            // Whoever reads this must accept it with and without the parameters (RFC 5754 2), but sspi-rs wants them.
            writer.WriteNull();
        }
    }

    internal static DigestAlgorithm Read(AsnReader reader)
    {
        var oid = SignatureAlgorithm.ReadOid(reader);
        return new[] { Sha1, Sha256, Sha384, Sha512 }.FirstOrDefault(digest => digest._oid == oid)
            ?? throw new WireFormatException("the signed data has a digest that is not supported");
    }
}

/// <summary>RSA (PKCS #1 v1.5) or ECDSA, with a hash function (RFC 3370, RFC 5754, RFC 5753).</summary>
internal sealed record SignatureAlgorithm(bool IsRsa, DigestAlgorithm Digest)
{
    /// <summary>The key of a certificate, and also a signature by one, whose digest is told elsewhere.</summary>
    private const string RsaOid = "1.2.840.113549.1.1.1";
    private const string EllipticCurveOid = "1.2.840.10045.2.1";

    /// <summary>The largest keys that go with the digest: RFC 5349 wants one of their strength.</summary>
    private const int MaxSha256KeySize = 256;
    private const int MaxSha384KeySize = 384;

    /// <summary>The names that have both, for a signature.</summary>
    private static readonly (string Oid, bool IsRsa, DigestAlgorithm Digest)[] s_names =
    [
        ("1.2.840.113549.1.1.5", true, DigestAlgorithm.Sha1),
        ("1.2.840.113549.1.1.11", true, DigestAlgorithm.Sha256),
        ("1.2.840.113549.1.1.12", true, DigestAlgorithm.Sha384),
        ("1.2.840.113549.1.1.13", true, DigestAlgorithm.Sha512),
        ("1.2.840.10045.4.1", false, DigestAlgorithm.Sha1),
        ("1.2.840.10045.4.3.2", false, DigestAlgorithm.Sha256),
        ("1.2.840.10045.4.3.3", false, DigestAlgorithm.Sha384),
        ("1.2.840.10045.4.3.4", false, DigestAlgorithm.Sha512),
    ];

    /// <summary>Whether signatures of the key of this certificate are supported.</summary>
    internal static bool Supports(X509Certificate2 certificate) =>
        certificate.PublicKey.Oid.Value is RsaOid or EllipticCurveOid;

    /// <summary>What to sign with the key of the certificate.</summary>
    /// <exception cref="CryptographicException">It cannot sign.</exception>
    internal static SignatureAlgorithm Of(X509Certificate2 certificate)
    {
        if (certificate.PublicKey.Oid.Value == RsaOid)
        {
            return new SignatureAlgorithm(true, DigestAlgorithm.Sha256);
        }

        using var key = certificate.GetECDsaPublicKey() ?? throw new CryptographicException("the key is not for signatures");
        return new SignatureAlgorithm(false, key.KeySize switch
        {
            <= MaxSha256KeySize => DigestAlgorithm.Sha256,
            <= MaxSha384KeySize => DigestAlgorithm.Sha384,
            _ => DigestAlgorithm.Sha512,
        });
    }

    internal byte[] Sign(X509Certificate2 certificate, byte[] data)
    {
        if (IsRsa)
        {
            using var rsa = certificate.GetRSAPrivateKey() ?? throw NoKey();
            return rsa.SignData(data, Digest.Name, RSASignaturePadding.Pkcs1);
        }

        using var ecdsa = certificate.GetECDsaPrivateKey() ?? throw NoKey();
        return ecdsa.SignData(data, Digest.Name, DSASignatureFormat.Rfc3279DerSequence);

        static CryptographicException NoKey() => new("the certificate has no private key at hand");
    }

    internal bool Verify(X509Certificate2 certificate, byte[] data, byte[] signature)
    {
        try
        {
            if (IsRsa)
            {
                using var rsa = certificate.GetRSAPublicKey();
                return rsa is not null && rsa.VerifyData(data, signature, Digest.Name, RSASignaturePadding.Pkcs1);
            }

            using var ecdsa = certificate.GetECDsaPublicKey();
            return ecdsa is not null
                && ecdsa.VerifyData(data, signature, Digest.Name, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or PlatformNotSupportedException)
        {
            // A key or a signature that is none. .NET has the other two for a curve without a name, or that it does not
            // have.
            return false;
        }
    }

    internal void Write(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            if (IsRsa)
            {
                writer.WriteObjectIdentifier(RsaOid);
                writer.WriteNull();
            }
            else
            {
                writer.WriteObjectIdentifier(s_names.First(name => !name.IsRsa && name.Digest == Digest).Oid);
            }
        }
    }

    /// <param name="digest">That of the same signer.</param>
    internal static SignatureAlgorithm Read(AsnReader reader, DigestAlgorithm digest)
    {
        var oid = ReadOid(reader);
        if (oid == RsaOid)
        {
            return new SignatureAlgorithm(true, digest);
        }

        foreach (var name in s_names)
        {
            if (name.Oid == oid && name.Digest == digest)
            {
                return new SignatureAlgorithm(name.IsRsa, digest);
            }
        }

        throw new WireFormatException("the signed data has a signature that is not supported");
    }

    /// <summary>The name in an <c>AlgorithmIdentifier</c>, whose parameters are none for all of these.</summary>
    internal static string ReadOid(AsnReader reader) => reader.ReadSequence().ReadObjectIdentifier();
}
