using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Devolutions.IronSql.Connector;

/// <summary>What connections need from server certificates: thumbprints to pin and channel bindings.</summary>
public static class Certificates
{
    private const string MaskGenerated = "1.2.840.113549.1.1.10";

    /// <summary>The prefix of the application data of a <c>tls-server-end-point</c> channel binding.</summary>
    public static ReadOnlySpan<byte> EndPointPrefix => "tls-server-end-point:"u8;

    /// <summary>
    /// The <c>tls-server-end-point</c> hash of a DER certificate (RFC 5929 section 4.1): with the hash algorithm of its
    /// signature, SHA-256 when that is MD5 or SHA-1 or cannot be determined.
    /// </summary>
    public static byte[] TlsServerEndPoint(ReadOnlySpan<byte> certificate) => SignatureHash(certificate) switch
    {
        384 => SHA384.HashData(certificate),
        512 => SHA512.HashData(certificate),
        _ => SHA256.HashData(certificate),
    };

    /// <summary>The channel binding for a certificate: the prefix, then the hash.</summary>
    public static byte[] ChannelBinding(ReadOnlySpan<byte> certificate) =>
        [.. EndPointPrefix, .. TlsServerEndPoint(certificate)];

    /// <summary>
    /// Parses a SHA-256 thumbprint in hexadecimal, with optional <c>:</c>, <c>-</c> or space separators; null when it is
    /// not one.
    /// </summary>
    public static byte[]? ParseSha256(string text)
    {
        var digits = string.Concat(text.Where(c => c is not (':' or '-' or ' ')));
        return digits.Length == 64 && digits.All(char.IsAsciiHexDigit) ? Convert.FromHexString(digits) : null;
    }

    private static int SignatureHash(ReadOnlySpan<byte> certificate)
    {
        try
        {
            var outer = new AsnReader(certificate.ToArray(), AsnEncodingRules.BER).ReadSequence();
            outer.ReadEncodedValue();
            var algorithm = outer.ReadSequence();
            var id = algorithm.ReadObjectIdentifier();
            if (id == MaskGenerated && algorithm.HasData)
            {
                // RSASSA-PSS-params: the hash is the first of its optional fields.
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
