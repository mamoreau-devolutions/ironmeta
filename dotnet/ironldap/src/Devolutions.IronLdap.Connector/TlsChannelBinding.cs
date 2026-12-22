using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Devolutions.IronLdap.Connector;

/// <summary>Channel binding data.</summary>
public static class TlsChannelBinding
{
    /// <summary>
    /// The <c>tls-server-end-point</c> data (RFC 5929 section 4) of a certificate, given the hash of its DER encoding:
    /// with the hash algorithm of its signature, or SHA-256 when that is MD5 or SHA-1.
    /// </summary>
    public static byte[] ServerEndPoint(ReadOnlySpan<byte> certificateHash) =>
        [.. Encoding.ASCII.GetBytes("tls-server-end-point:"), .. certificateHash];

    /// <summary>
    /// The <c>tls-server-end-point</c> data of a certificate: hashed as its signature is, or with SHA-256 when that
    /// names no hash, or MD5 or SHA-1.
    /// </summary>
    public static byte[] ServerEndPoint(X509Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return ServerEndPoint(Hash(certificate.GetRawCertData()));
    }

    internal static byte[] Hash(ReadOnlySpan<byte> certificate) => SignatureHash(certificate) switch
    {
        384 => SHA384.HashData(certificate),
        512 => SHA512.HashData(certificate),
        _ => SHA256.HashData(certificate),
    };

    private static int SignatureHash(ReadOnlySpan<byte> certificate)
    {
        try
        {
            var outer = new AsnReader(certificate.ToArray(), AsnEncodingRules.BER).ReadSequence();
            outer.ReadEncodedValue();
            var algorithm = outer.ReadSequence();
            var id = algorithm.ReadObjectIdentifier();
            if (id == "1.2.840.113549.1.1.10" && algorithm.HasData)
            {
                // RSASSA-PSS-params (RFC 4055 section 3.1): the hash is the first of its optional fields.
                var parameters = algorithm.ReadSequence();
                var tag = new Asn1Tag(TagClass.ContextSpecific, 0);
                if (parameters.HasData && parameters.PeekTag().HasSameClassAndValue(tag))
                {
                    id = parameters.ReadSequence(tag).ReadSequence().ReadObjectIdentifier();
                }
            }

            return id switch
            {
                "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" or "2.16.840.1.101.3.4.2.2" => 384,
                "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" or "2.16.840.1.101.3.4.2.3" => 512,
                _ => 256,
            };
        }
        catch (AsnContentException)
        {
            return 256;
        }
    }
}
