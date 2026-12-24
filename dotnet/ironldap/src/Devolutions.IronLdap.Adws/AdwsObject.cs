using System.Text;
using System.Xml.Linq;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <summary>The type of an attribute, as the web services name it (MS-ADDM 2.3.4).</summary>
/// <param name="Name">Such as <c>UnicodeString</c>.</param>
/// <param name="IsBinary">The values are bytes, in base64.</param>
public readonly record struct AdwsSyntax(string Name, bool IsBinary);

/// <summary>A part of the results of a search.</summary>
public sealed record AdwsPage(IReadOnlyList<AdwsObject> Objects)
{
    /// <summary>The context for the next part, when it is not the one of the request; null leaves it as it was.</summary>
    public string? Context { get; init; }

    /// <summary>There is nothing after this part, and the server has forgotten the context.</summary>
    public bool IsLast { get; init; }

    public IReadOnlyList<Control> Controls { get; init; } = [];
}

/// <summary>An object of the directory.</summary>
/// <param name="Entry">
/// The DN and the attributes. The values that are text for the web services are UTF-8 here, as those of LDAP.
/// </param>
public sealed record AdwsObject(SearchResultEntry Entry)
{
    private static readonly XNamespace Schema = "http://www.w3.org/2001/XMLSchema";
    private static readonly XNamespace SchemaInstance = "http://www.w3.org/2001/XMLSchema-instance";
    private static readonly XNamespace Ad = SoapMessage.ActiveDirectory;

    /// <summary>
    /// The most specific structural class; <c>top</c> when the server does not say, and empty when only some attributes of one
    /// object were read.
    /// </summary>
    public string Class { get; init; } = "";

    /// <summary>The GUID, as text.</summary>
    public string? Guid { get; init; }

    /// <summary>The GUID of the parent, when the server gives it.</summary>
    public string? ParentGuid { get; init; }

    /// <summary>The relative DN, when the server gives it.</summary>
    public string? RelativeDn { get; init; }

    /// <summary>The controls that came with the object, not with an <see cref="AdwsPage"/>.</summary>
    public IReadOnlyList<Control> Controls { get; init; } = [];

    /// <summary>The object as the web services show it, for a server.</summary>
    /// <param name="syntax">Gives the type of an attribute.</param>
    public XElement ToElement(Func<string, AdwsSyntax> syntax) =>
        new(AdwsProtocol.Data + (Class.Length == 0 ? "top" : Class), ToAttributeElements(syntax));

    /// <summary>The attributes alone, for the answer to a request of some attributes.</summary>
    /// <param name="syntax">Gives the type of an attribute.</param>
    public IEnumerable<XElement> ToAttributeElements(Func<string, AdwsSyntax> syntax)
    {
        ArgumentNullException.ThrowIfNull(syntax);
        (string Name, string? Value)[] synthetic =
        [
            ("objectReferenceProperty", Guid),
            ("container-hierarchy-parent", ParentGuid),
            ("relativeDistinguishedName", RelativeDn),
            ("distinguishedName", Entry.ObjectName.Length == 0 ? null : Entry.ObjectName),
        ];
        foreach (var (name, value) in synthetic)
        {
            if (value is not null)
            {
                yield return new XElement(Ad + name, Value(value, "string"));
            }
        }

        foreach (var attribute in Entry.Attributes)
        {
            var parts = attribute.AttributeType.Split(';', 2);
            var (type, isBinary) = syntax(parts[0]);
            var element = new XElement(AdwsProtocol.Data + parts[0], new XAttribute("LdapSyntax", type));
            if (parts.Length > 1 && parts[1].StartsWith("range=", StringComparison.OrdinalIgnoreCase)
                && parts[1]["range=".Length..].Split('-') is [var low, var high])
            {
                element.Add(new XAttribute("RangeLow", low), new XAttribute("RangeHigh", high));
            }

            foreach (var bytes in attribute.Values)
            {
                element.Add(isBinary
                    ? Value(Convert.ToBase64String(bytes), "base64Binary")
                    : Value(Encoding.UTF8.GetString(bytes), "string"));
            }

            yield return element;
        }
    }

    internal static AdwsObject FromElement(XElement element) => FromAttributes(element.Elements()) with
    {
        Class = element.Name.LocalName,
    };

    internal static AdwsObject FromAttributes(IEnumerable<XElement> attributes)
    {
        string? guid = null, parent = null, rdn = null;
        var dn = "";
        var read = new List<PartialAttribute>();
        foreach (var attribute in attributes)
        {
            var name = attribute.Name.LocalName;
            var values = attribute.Elements(Ad + "value");
            if (attribute.Name.Namespace == Ad)
            {
                if (values.FirstOrDefault()?.Value is { } value)
                {
                    switch (name)
                    {
                        case "distinguishedName":
                            dn = value;
                            break;
                        case "objectReferenceProperty":
                            guid = value;
                            break;
                        case "container-hierarchy-parent":
                            parent = value;
                            break;
                        case "relativeDistinguishedName":
                            rdn = value;
                            break;
                    }
                }
            }
            else if (attribute.Name.Namespace == AdwsProtocol.Data)
            {
                if (attribute.Attribute("RangeLow") is { } low && attribute.Attribute("RangeHigh") is { } high)
                {
                    name = $"{name};range={low.Value.Trim()}-{high.Value.Trim()}";
                    if (!ValueRange.TryParseDescription(name, out _, out _))
                    {
                        throw new WireFormatException("an attribute has a range that is not valid");
                    }
                }

                read.Add(new PartialAttribute(name, values.Select(Bytes).ToArray()));
            }
        }

        return new(new SearchResultEntry(dn, read)) { Guid = guid, ParentGuid = parent, RelativeDn = rdn };
    }

    /// <summary>An element with a value that says its type.</summary>
    internal static XElement Value(string value, string type, string name = "value") => new(
        Ad + name,
        new XAttribute(XNamespace.Xmlns + "xsd", Schema),
        new XAttribute(XNamespace.Xmlns + "xsi", SchemaInstance),
        new XAttribute(SchemaInstance + "type", $"xsd:{type}"),
        value);

    internal static byte[] Base64(XElement value)
    {
        try
        {
            return Convert.FromBase64String(value.Value);
        }
        catch (FormatException e)
        {
            throw new WireFormatException("a value is not base64", e);
        }
    }

    internal static byte[] Bytes(XElement value) =>
        value.Attribute(SchemaInstance + "type")?.Value.Trim().Split(':')[^1] == "base64Binary"
            ? Base64(value)
            : Encoding.UTF8.GetBytes(value.Value);
}
