using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Kerberos.Pkinit;

/// <summary>
/// Data with one signature and the certificate for it (<c>SignedData</c>, RFC 5652 5), as PKINIT has it.
/// </summary>
/// <remarks>.NET has this in a package of its own, which is not in the shared framework.</remarks>
/// <param name="Content">What was signed.</param>
/// <param name="Signer">The certificate whose key made the signature. Nothing says yet that it can be trusted.</param>
/// <param name="Others">The other certificates that came along, which may lead to a trusted one.</param>
internal sealed record CmsSignedData(byte[] Content, X509Certificate2 Signer, X509Certificate2Collection Others) : IDisposable
{
    /// <summary>More than a chain ever has.</summary>
    private const int MaxCertificates = 16;

    /// <summary>For content that is not mere data.</summary>
    private const int Version = 3;

    /// <summary>For a signer who is told by the issuer and the serial number of the certificate.</summary>
    private const int SignerVersion = 1;

    private const string SignedDataOid = "1.2.840.113549.1.7.2";
    private const string ContentTypeOid = "1.2.840.113549.1.9.3";
    private const string MessageDigestOid = "1.2.840.113549.1.9.4";

    private static readonly Asn1Tag s_attributes = KerberosAsn.Tag(0);

    public void Dispose()
    {
        Signer.Dispose();
        foreach (var certificate in Others)
        {
            certificate.Dispose();
        }
    }

    /// <summary>Signs the content, in a <c>ContentInfo</c>.</summary>
    /// <param name="certificate">With its private key.</param>
    /// <param name="algorithm">Null for the one that goes with the key. Only a KDC in a test has another.</param>
    /// <exception cref="CryptographicException">The key cannot sign.</exception>
    internal static byte[] Sign(
        string contentType, byte[] content, X509Certificate2 certificate, SignatureAlgorithm? algorithm = null)
    {
        algorithm ??= SignatureAlgorithm.Of(certificate);
        var attributes = new AsnWriter(AsnEncodingRules.DER);
        using (attributes.PushSetOf())
        {
            WriteAttribute(attributes, ContentTypeOid, () => attributes.WriteObjectIdentifier(contentType));
            WriteAttribute(
                attributes, MessageDigestOid, () => attributes.WriteOctetString(algorithm.Digest.Compute(content)));
        }

        var signed = attributes.Encode();
        var signature = algorithm.Sign(certificate, signed);
        return Write(contentType, content, certificate, algorithm, signed, signature);
    }

    /// <summary>
    /// Checks that the content is of the type, and was signed with the key of a certificate that came along.
    /// </summary>
    /// <exception cref="WireFormatException">It is malformed, or has something that is not supported.</exception>
    internal static CmsSignedData Verify(ReadOnlyMemory<byte> encoded, string contentType)
    {
        var info = KerberosAsn.ReadSequence(encoded);
        Expect(info.ReadObjectIdentifier() == SignedDataOid, "it is not signed");
        var fields = KerberosAsn.ReadOnly(info.EnterRequired(0));
        info.ThrowIfNotEmpty();
        _ = fields.ReadIntegerBytes();
        _ = fields.ReadSetOf(skipSortOrderValidation: true);

        var encapsulated = fields.ReadSequence();
        Expect(encapsulated.ReadObjectIdentifier() == contentType, "its content is something else than expected");
        var field = encapsulated.EnterRequired(0);
        var content = field.ReadOctetString();
        field.ThrowIfNotEmpty();
        encapsulated.ThrowIfNotEmpty();

        Expect(fields.HasField(0), "it has no certificate");
        var certificates = ReadCertificates(fields.ReadSetOf(skipSortOrderValidation: true, KerberosAsn.Tag(0)));
        X509Certificate2? signer = null;
        try
        {
            if (fields.HasField(1))
            {
                // Lists of certificates that were revoked, which the peer has no say in.
                _ = fields.ReadSetOf(skipSortOrderValidation: true, KerberosAsn.Tag(1));
            }

            var signers = fields.ReadSetOf(skipSortOrderValidation: true);
            fields.ThrowIfNotEmpty();
            signer = CheckSignature(signers.ReadSequence(), contentType, content, certificates);
            signers.ThrowIfNotEmpty();
            certificates.Remove(signer);
            return new CmsSignedData(content, signer, certificates);
        }
        catch
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }

            signer?.Dispose();
            throw;
        }
    }

    private static void WriteAttribute(AsnWriter writer, string type, Action writeValue)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(type);
            using (writer.PushSetOf())
            {
                writeValue();
            }
        }
    }

    /// <param name="attributes">The set of them, as it was signed.</param>
    private static byte[] Write(
        string contentType,
        byte[] content,
        X509Certificate2 certificate,
        SignatureAlgorithm algorithm,
        byte[] attributes,
        byte[] signature)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(SignedDataOid);
            using (writer.PushSequence(KerberosAsn.Tag(0)))
            using (writer.PushSequence())
            {
                writer.WriteInteger(Version);
                using (writer.PushSetOf())
                {
                    algorithm.Digest.Write(writer);
                }

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(contentType);
                    writer.WriteField(0, () => writer.WriteOctetString(content));
                }

                using (writer.PushSetOf(KerberosAsn.Tag(0)))
                {
                    writer.WriteEncodedValue(certificate.RawDataMemory.Span);
                }

                using (writer.PushSetOf())
                using (writer.PushSequence())
                {
                    writer.WriteInteger(SignerVersion);
                    using (writer.PushSequence())
                    {
                        writer.WriteEncodedValue(certificate.IssuerName.RawData);
                        writer.WriteInteger(certificate.SerialNumberBytes.Span);
                    }

                    algorithm.Digest.Write(writer);
                    writer.WriteEncodedValue(Retag(attributes, s_attributes));
                    algorithm.Write(writer);
                    writer.WriteOctetString(signature);
                }
            }
        }

        return writer.Encode();
    }

    private static X509Certificate2 CheckSignature(
        AsnReader signer, string contentType, byte[] content, X509Certificate2Collection certificates)
    {
        _ = signer.ReadIntegerBytes();
        Expect(signer.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence), "its signer is not told by the issuer");
        var name = signer.ReadSequence();
        var issuer = name.ReadEncodedValue();
        var number = name.ReadIntegerBytes();
        name.ThrowIfNotEmpty();
        var certificate = certificates.FirstOrDefault(certificate =>
                certificate.IssuerName.RawData.AsSpan().SequenceEqual(issuer.Span)
                && certificate.SerialNumberBytes.Span.SequenceEqual(number.Span))
            ?? throw new WireFormatException("the signed data does not have the certificate of its signer");

        var digest = DigestAlgorithm.Read(signer);
        Expect(signer.HasField(0), "its signature does not say what it is for");
        var encoded = signer.PeekEncodedValue();
        CheckAttributes(signer.ReadSetOf(skipSortOrderValidation: true, s_attributes), contentType, digest.Compute(content));
        var algorithm = SignatureAlgorithm.Read(signer, digest);
        var signature = signer.ReadOctetString();
        if (signer.HasField(1))
        {
            // Attributes that nobody signed.
            _ = signer.ReadSetOf(skipSortOrderValidation: true, KerberosAsn.Tag(1));
        }

        signer.ThrowIfNotEmpty();
        return algorithm.Verify(certificate, Retag(encoded.Span, Asn1Tag.SetOf), signature)
            ? certificate
            : throw SspiError.MessageAltered("the signature of the KDC is wrong");
    }

    /// <summary>The attributes are what the signature is over: they must be of this content.</summary>
    private static void CheckAttributes(AsnReader attributes, string contentType, byte[] digest)
    {
        var (hasType, hasDigest) = (false, false);
        foreach (var (type, values) in KerberosAsn.ReadList(attributes, static items =>
        {
            var attribute = items.ReadSequence();
            var entry = (Type: attribute.ReadObjectIdentifier(), Values: attribute.ReadSetOf(skipSortOrderValidation: true));
            attribute.ThrowIfNotEmpty();
            return entry;
        }))
        {
            switch (type)
            {
                case ContentTypeOid:
                    Expect(!hasType && values.ReadObjectIdentifier() == contentType, "its signature is for another type");
                    values.ThrowIfNotEmpty();
                    hasType = true;
                    break;
                case MessageDigestOid:
                    Expect(!hasDigest, "its signature has two digests");
                    if (!CryptographicOperations.FixedTimeEquals(values.ReadOctetString(), digest))
                    {
                        throw SspiError.MessageAltered("the signature of the KDC is for something else");
                    }

                    values.ThrowIfNotEmpty();
                    hasDigest = true;
                    break;
            }
        }

        Expect(hasType && hasDigest, "its signature does not say what it is for");
    }

    private static X509Certificate2Collection ReadCertificates(AsnReader items)
    {
        var certificates = new X509Certificate2Collection();
        try
        {
            while (items.HasData)
            {
                Expect(certificates.Count < MaxCertificates, "it has too many certificates");
                var isCertificate = items.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence);
                var encoded = items.ReadEncodedValue();
                if (isCertificate)
                {
                    certificates.Add(Load(encoded.ToArray()));
                }
            }

            return certificates;
        }
        catch
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }

            throw;
        }
    }

    private static X509Certificate2 Load(byte[] encoded)
    {
        try
        {
#if NET9_0_OR_GREATER
            return X509CertificateLoader.LoadCertificate(encoded);
#else
            // The constructor would also take a file with private keys, whose password takes time to try.
            Expect(X509Certificate2.GetCertContentType(encoded) == X509ContentType.Cert, "it has something else as a certificate");
            return new X509Certificate2(encoded);
#endif
        }
        catch (CryptographicException e)
        {
            throw new WireFormatException("a certificate of the KDC is malformed", e);
        }
    }

    /// <summary>The same content in another tag, both of which take one byte.</summary>
    private static byte[] Retag(ReadOnlySpan<byte> encoded, Asn1Tag tag)
    {
        var copy = encoded.ToArray();
        _ = tag.Encode(copy);
        return copy;
    }

    private static void Expect(bool condition, string fault)
    {
        if (!condition)
        {
            throw new WireFormatException($"the signed data cannot be used: {fault}");
        }
    }
}
