using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Devolutions.IronMeta.Security;

/// <summary>Channel bindings (RFC 5929), as <see cref="ClientSecurityOptions.ChannelBinding"/> takes them.</summary>
public static class ChannelBindings
{
    private const int HeaderLength = 32;
    private const string RsaPss = "1.2.840.113549.1.1.10";

    /// <summary>
    /// The <c>tls-server-end-point</c> binding of a server's certificate (RFC 5929 4.1): its hash, by the hash function of
    /// its own signature, after the prefix.
    /// </summary>
    /// <exception cref="NotSupportedException">The certificate is signed with SHA-224, which .NET does not have.</exception>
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
            "SHA224" => throw new NotSupportedException(
                "the channel binding of a certificate signed with SHA-224 is not supported"),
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

            // With RSA, with ECDSA, then the hash function itself.
            return oid switch
            {
                "1.2.840.113549.1.1.14" or "1.2.840.10045.4.3.1" or "2.16.840.1.101.3.4.2.4" => "SHA224",
                "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" or "2.16.840.1.101.3.4.2.2" => "SHA384",
                "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" or "2.16.840.1.101.3.4.2.3" => "SHA512",
                _ => null,
            };
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    /// <summary>The <c>SEC_CHANNEL_BINDINGS</c> of the application data: no addresses, then its length and offset.</summary>
    internal static byte[]? Encode(byte[]? applicationData)
    {
        if (applicationData is null)
        {
            return null;
        }

        if (applicationData.Length == 0)
        {
            throw new ArgumentException("the channel binding is empty", nameof(applicationData));
        }

        var encoded = new byte[HeaderLength + applicationData.Length];
        BinaryPrimitives.WriteInt32LittleEndian(encoded.AsSpan(24), applicationData.Length);
        BinaryPrimitives.WriteInt32LittleEndian(encoded.AsSpan(28), HeaderLength);
        applicationData.CopyTo(encoded, HeaderLength);
        return encoded;
    }
}
