using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Devolutions.IronMeta.Security;

/// <summary>Channel bindings (RFC 5929), as <see cref="ClientSecurityOptions.ChannelBinding"/> takes them.</summary>
public static class ChannelBindings
{
    private const string RsaPss = "1.2.840.113549.1.1.10";

    /// <summary>
    /// The <c>tls-server-end-point</c> binding of a server's certificate (RFC 5929 4.1): its hash, by the hash function of
    /// its own signature, after the prefix.
    /// </summary>
    /// <exception cref="NotSupportedException">The certificate is signed with SHA-224, SHA-3 or a short form of SHA-512, which not every
    /// system has.</exception>
    public static byte[] TlsServerEndPoint(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return TlsServerEndPoint(certificate.RawDataMemory.Span);
    }

    /// <summary>The same, of a certificate in DER.</summary>
    /// <inheritdoc cref="TlsServerEndPoint(X509Certificate2)"/>
    public static byte[] TlsServerEndPoint(ReadOnlySpan<byte> certificate)
    {
        var hash = SignatureHash(certificate) switch
        {
            "other" => throw new NotSupportedException(
                "the channel binding of a certificate signed with SHA-224, SHA-3 or a short SHA-512 is not supported"),
            "SHA384" => SHA384.HashData(certificate),
            "SHA512" => SHA512.HashData(certificate),
            _ => SHA256.HashData(certificate),
        };
        return [.. "tls-server-end-point:"u8, .. hash];
    }

    /// <summary>
    /// The hash function of the certificate's signature. The RFC replaces MD5 and SHA-1 with SHA-256, and defines nothing
    /// for the signatures without one: SHA-256 is what others use for those too, and for what cannot be read.
    /// </summary>
    private static string? SignatureHash(ReadOnlySpan<byte> certificate)
    {
        try
        {
            var fields = new AsnReader(certificate.ToArray(), AsnEncodingRules.DER).ReadSequence();
            _ = fields.ReadEncodedValue();
            var algorithm = fields.ReadSequence();
            var oid = algorithm.ReadObjectIdentifier();
            if (oid == RsaPss && algorithm.HasData)
            {
                var parameters = algorithm.ReadSequence();
                var hashTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
                if (parameters.HasData && parameters.PeekTag() == hashTag)
                {
                    oid = parameters.ReadSequence(hashTag).ReadSequence().ReadObjectIdentifier();
                }
            }

            // With RSA, with ECDSA, with DSA, then the hash function itself.
            return oid switch
            {
                "1.2.840.113549.1.1.14" or "1.2.840.10045.4.3.1" or "2.16.840.1.101.3.4.2.4" => "other",
                "2.16.840.1.101.3.4.3.1" => "other",

                // SHA-512/224 and SHA-512/256, then SHA-3 from 224 to 512 bits.
                "1.2.840.113549.1.1.15" or "1.2.840.113549.1.1.16" => "other",
                "2.16.840.1.101.3.4.2.5" or "2.16.840.1.101.3.4.2.6" => "other",
                "2.16.840.1.101.3.4.3.5" or "2.16.840.1.101.3.4.3.6" => "other",
                "2.16.840.1.101.3.4.3.7" or "2.16.840.1.101.3.4.3.8" => "other",
                "2.16.840.1.101.3.4.3.9" or "2.16.840.1.101.3.4.3.13" or "2.16.840.1.101.3.4.2.7" => "other",
                "2.16.840.1.101.3.4.3.10" or "2.16.840.1.101.3.4.3.14" or "2.16.840.1.101.3.4.2.8" => "other",
                "2.16.840.1.101.3.4.3.11" or "2.16.840.1.101.3.4.3.15" or "2.16.840.1.101.3.4.2.9" => "other",
                "2.16.840.1.101.3.4.3.12" or "2.16.840.1.101.3.4.3.16" or "2.16.840.1.101.3.4.2.10" => "other",
                "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" or "2.16.840.1.101.3.4.2.2" => "SHA384",
                "2.16.840.1.101.3.4.3.3" => "SHA384",
                "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" or "2.16.840.1.101.3.4.2.3" => "SHA512",
                "2.16.840.1.101.3.4.3.4" => "SHA512",
                _ => null,
            };
        }
        catch (AsnContentException)
        {
            return null;
        }
    }
}
