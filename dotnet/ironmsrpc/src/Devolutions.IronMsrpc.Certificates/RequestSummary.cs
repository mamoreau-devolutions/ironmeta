using System.Formats.Asn1;

namespace Devolutions.IronMsrpc.Certificates;

public enum RequestFormat
{
    Pkcs10,

    /// <summary>
    /// A PKCS #10 in a CMS, signed by a certificate that the signer has already: a renewal, or a request on behalf of someone.
    /// </summary>
    Cms,
}

/// <summary>What a request asks for, as a server or a proxy sees it.</summary>
/// <remarks>
/// For the policy of a proxy: <see cref="Read"/> gives null for the formats that this library does not know (CMC and KEYGEN),
/// and for a request that is not in good order, so that a proxy can refuse what it cannot judge. No signature is checked.
/// </remarks>
public sealed record RequestSummary
{
    internal const string Template = "CertificateTemplate";
    internal const string RequesterName = "requestername";

    private RequestSummary()
    {
    }

    public RequestFormat Format { get; private init; }

    /// <summary>
    /// Every template that the request names, by <c>cn</c> or by object identifier, in its attributes or its extensions. A CA
    /// takes one of them.
    /// </summary>
    public required IReadOnlyList<string> Templates { get; init; }

    /// <summary>The user, <c>DOMAIN\user</c>, of a request on behalf of someone.</summary>
    public string? OnBehalfOf { get; private init; }

    /// <summary>
    /// The names of the attributes next to the request. One of them, <c>SAN</c>, asks for alternative names that the request
    /// itself does not have.
    /// </summary>
    public required IReadOnlyList<string> Attributes { get; init; }

    /// <summary>
    /// Reads a request and the text of its attributes. Null when it is not one that this library knows.
    /// </summary>
    public static RequestSummary? Read(ReadOnlyMemory<byte> request, string? attributes)
    {
        var templates = new List<string>();
        var names = new List<string>();
        foreach (var line in (attributes ?? "").Split('\n'))
        {
            // A CA ignores the other lines.
            var colon = line.IndexOf(':');
            if (colon < 0)
            {
                continue;
            }

            var name = string.Concat(line[..colon].Where(c => c is not (' ' or '-' or '\t' or '\r')));
            if (name.Equals(Template, StringComparison.OrdinalIgnoreCase))
            {
                templates.Add(line[(colon + 1)..].Trim());
            }

            names.Add(name);
        }

        return Der.Try(() =>
        {
            string? user = null;
            var cms = SignedDataFields.Read(request);
            var pkcs10 = request;
            if (cms is not null)
            {
                var users = ReadRequesters(cms.Signers);

                // More than one could be read differently by the CA.
                if (cms.ContentType != Oids.Data || cms.Content is null || users.Count > 1)
                {
                    return null;
                }

                user = users.FirstOrDefault();
                pkcs10 = cms.Content;
            }

            if (Pkcs10Fields.Read(pkcs10).Attributes is { } extensions)
            {
                ReadTemplates(extensions, templates);
            }

            return new RequestSummary
            {
                Format = cms is null ? RequestFormat.Pkcs10 : RequestFormat.Cms,
                Templates = templates,
                OnBehalfOf = user,
                Attributes = names,
            };
        });
    }

    /// <summary>The requesters that the signers name.</summary>
    private static List<string> ReadRequesters(AsnReader signers)
    {
        var names = new List<string>();
        while (signers.HasData)
        {
            var signer = signers.ReadSequence();
            signer.ReadInteger();
            signer.ReadEncodedValue();
            signer.ReadSequence();
            if (Der.Optional(signer, Der.Context(0)) is not { } set)
            {
                continue;
            }

            var attributes = new AsnReader(set, AsnEncodingRules.BER).ReadSetOf(Der.Context(0));
            while (attributes.HasData)
            {
                var attribute = attributes.ReadSequence();
                var id = attribute.ReadObjectIdentifier();
                var values = attribute.ReadSetOf();
                while (id == Oids.NameValuePair && values.HasData)
                {
                    var pair = values.ReadSequence();
                    var name = pair.ReadCharacterString(UniversalTagNumber.BMPString);
                    var value = pair.ReadCharacterString(UniversalTagNumber.BMPString);
                    if (name.Equals(RequesterName, StringComparison.OrdinalIgnoreCase))
                    {
                        names.Add(value);
                    }
                }
            }
        }

        return names;
    }

    private static string ReadText(AsnReader reader)
    {
        var type = (UniversalTagNumber)reader.PeekTag().TagValue;
        return type is UniversalTagNumber.BMPString or UniversalTagNumber.UTF8String or UniversalTagNumber.PrintableString
            or UniversalTagNumber.IA5String
            ? reader.ReadCharacterString(type)
            : throw new AsnContentException();
    }

    /// <summary>The templates that the extensions of a PKCS #10 name.</summary>
    private static void ReadTemplates(AsnReader attributes, List<string> templates)
    {
        while (attributes.HasData)
        {
            var attribute = attributes.ReadSequence();
            var id = attribute.ReadObjectIdentifier();
            var values = attribute.ReadSetOf();
            while (id is Oids.ExtensionRequest or Oids.OldExtensionRequest && values.HasData)
            {
                var extensions = values.ReadSequence();
                while (extensions.HasData)
                {
                    var extension = extensions.ReadSequence();
                    var extensionId = extension.ReadObjectIdentifier();
                    Der.Optional(extension, Asn1Tag.Boolean);
                    var value = Der.Read(extension.ReadOctetString());
                    if (extensionId == Oids.TemplateName)
                    {
                        templates.Add(ReadText(value));
                    }
                    else if (extensionId == Oids.TemplateId)
                    {
                        templates.Add(value.ReadSequence().ReadObjectIdentifier());
                    }
                }
            }
        }
    }
}
