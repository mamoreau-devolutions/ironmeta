using System.Formats.Asn1;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>Object identifiers.</summary>
internal static class Oids
{
    public const string Data = "1.2.840.113549.1.7.1";
    public const string SignedData = "1.2.840.113549.1.7.2";
    public const string ContentType = "1.2.840.113549.1.9.3";
    public const string MessageDigest = "1.2.840.113549.1.9.4";
    public const string ExtensionRequest = "1.2.840.113549.1.9.14";

    /// <summary>The same as <see cref="ExtensionRequest"/>, under the number that Windows used first.</summary>
    public const string OldExtensionRequest = "1.3.6.1.4.1.311.2.1.14";
    public const string RsaEncryption = "1.2.840.113549.1.1.1";
    public const string Sha256 = "2.16.840.1.101.3.4.2.1";
    public const string Sha384 = "2.16.840.1.101.3.4.2.2";
    public const string Sha512 = "2.16.840.1.101.3.4.2.3";
    public const string EcdsaSha256 = "1.2.840.10045.4.3.2";
    public const string EcdsaSha384 = "1.2.840.10045.4.3.3";
    public const string EcdsaSha512 = "1.2.840.10045.4.3.4";
    public const string SubjectAlternativeName = "2.5.29.17";
    public const string NameValuePair = "1.3.6.1.4.1.311.13.2.1";

    /// <summary>The extension with the name of a template.</summary>
    public const string TemplateName = "1.3.6.1.4.1.311.20.2";

    /// <summary>The extension with the identifier of a template.</summary>
    public const string TemplateId = "1.3.6.1.4.1.311.21.7";
}

/// <summary>The fields of a certificate that this library looks at.</summary>
/// <param name="Serial">With its tag.</param>
/// <param name="Issuer">With its tag.</param>
/// <param name="Subject">With its tag.</param>
/// <param name="Key">The bits of the public key, without its algorithm.</param>
internal sealed record CertificateFields(byte[] Serial, byte[] Issuer, byte[] Subject, byte[] Key)
{
    /// <summary>Reads a certificate; null if it is none.</summary>
    public static CertificateFields? Read(byte[]? certificate) => Der.Try(() =>
    {
        var outer = Der.Read(certificate ?? []);
        var tbs = outer.ReadSequence().ReadSequence();
        outer.ThrowIfNotEmpty();
        Der.Optional(tbs, Der.Context(0));
        var serial = tbs.ReadEncodedValue();
        tbs.ReadSequence();
        var issuer = tbs.ReadEncodedValue();
        tbs.ReadSequence();
        var subject = tbs.ReadEncodedValue();
        return new CertificateFields(serial.ToArray(), issuer.ToArray(), subject.ToArray(), Der.ReadPublicKey(tbs));
    });
}

/// <summary>The fields of a PKCS #10.</summary>
/// <param name="Key">The bits of the public key, without its algorithm.</param>
/// <param name="Attributes">What is in the set of attributes; null without one.</param>
internal sealed record Pkcs10Fields(byte[] Key, AsnReader? Attributes)
{
    /// <summary>Reads a PKCS #10. Throws <see cref="AsnContentException"/> if it is none.</summary>
    public static Pkcs10Fields Read(ReadOnlyMemory<byte> request)
    {
        var outer = Der.Read(request);
        var sequence = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        var info = sequence.ReadSequence();
        sequence.ReadSequence();
        sequence.ReadBitString(out _);
        info.ReadInteger();
        info.ReadSequence();
        var key = Der.ReadPublicKey(info);
        var attributes = Der.Optional(info, Der.Context(0)) is { } set
            ? new AsnReader(set, AsnEncodingRules.BER).ReadSetOf(Der.Context(0))
            : null;
        info.ThrowIfNotEmpty();
        return new(key, attributes);
    }
}

/// <summary>The fields of a CMS <c>SignedData</c>.</summary>
/// <param name="ContentType">The object identifier of the content.</param>
/// <param name="Content">The content, if it is there.</param>
/// <param name="Certificates">Each with its tag. What is not an X.509 certificate is left out.</param>
/// <param name="Signers">What is in the set of signers.</param>
internal sealed record SignedDataFields(
    string ContentType, byte[]? Content, IReadOnlyList<byte[]> Certificates, AsnReader Signers)
{
    /// <summary>Reads a CMS; null for something else. A malformed one throws <see cref="AsnContentException"/>.</summary>
    public static SignedDataFields? Read(ReadOnlyMemory<byte> cms)
    {
        var info = Der.Read(cms).ReadSequence();
        if (!info.PeekTag().HasSameClassAndValue(Asn1Tag.ObjectIdentifier) || info.ReadObjectIdentifier() != Oids.SignedData)
        {
            return null;
        }

        var data = info.ReadSequence(Der.Context(0)).ReadSequence();
        data.ReadInteger();
        data.ReadSetOf();
        var encapsulated = data.ReadSequence();
        var type = encapsulated.ReadObjectIdentifier();
        var content = encapsulated.HasData ? encapsulated.ReadSequence(Der.Context(0)).ReadOctetString() : null;
        var certificates = new List<byte[]>();
        if (Der.Optional(data, Der.Context(0)) is { } set)
        {
            var choices = new AsnReader(set, AsnEncodingRules.BER).ReadSetOf(Der.Context(0));
            while (choices.HasData)
            {
                var isCertificate = choices.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence);
                var choice = choices.ReadEncodedValue();
                if (isCertificate)
                {
                    certificates.Add(choice.ToArray());
                }
            }
        }

        Der.Optional(data, Der.Context(1));
        return new(type, content, certificates, data.ReadSetOf());
    }
}

internal static class Der
{
    /// <summary><c>[n]</c>, constructed.</summary>
    public static Asn1Tag Context(int number) => new(TagClass.ContextSpecific, number, isConstructed: true);

    /// <summary>What Windows sends is DER, but for the order of the certificates of a chain.</summary>
    public static AsnReader Read(ReadOnlyMemory<byte> bytes) => new(bytes, AsnEncodingRules.BER);

    /// <summary>The next value if it has this tag; it stays otherwise.</summary>
    public static ReadOnlyMemory<byte>? Optional(AsnReader reader, Asn1Tag tag) =>
        reader.HasData && reader.PeekTag() == tag ? reader.ReadEncodedValue() : null;

    /// <summary>The bits of the <c>SubjectPublicKeyInfo</c> that comes next.</summary>
    public static byte[] ReadPublicKey(AsnReader reader)
    {
        var info = reader.ReadSequence();
        info.ReadSequence();
        return info.ReadBitString(out _);
    }

    /// <summary>The result of a function, or null if it reads something malformed.</summary>
    public static T? Try<T>(Func<T?> read)
        where T : class
    {
        try
        {
            return read();
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    public static void WriteAlgorithm(AsnWriter writer, string id, bool hasNull)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(id);
            if (hasNull)
            {
                writer.WriteNull();
            }
        }
    }
}
