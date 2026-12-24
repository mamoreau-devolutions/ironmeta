using System.Globalization;
using System.Xml.Linq;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using SortKey = Devolutions.IronLdap.Pdu.SortKey;

namespace Devolutions.IronLdap.Adws;

/// <summary>Which attributes a request asks for.</summary>
/// <param name="IsAll">Those that LDAP gives by default. True also when the request names none.</param>
/// <param name="Names">Those of the directory, as LDAP names them, with the range of values asked for.</param>
/// <param name="Synthetic">
/// Those that the web services make: <c>objectReferenceProperty</c>, <c>container-hierarchy-parent</c>,
/// <c>distinguishedName</c> and <c>relativeDistinguishedName</c>.
/// </param>
public sealed record AdwsSelection(bool IsAll, IReadOnlyList<string> Names, IReadOnlyList<string> Synthetic)
{
    /// <summary>The attributes that a search of LDAP asks for.</summary>
    public string[] ToAttributes() => IsAll ? ["*", .. Names] : [.. Names];
}

/// <summary>A request about the directory, as a server or a proxy receives it, and the answers.</summary>
public abstract partial record AdwsRequest
{
    private static readonly XNamespace Ad = SoapMessage.ActiveDirectory;
    private static readonly XNamespace Enumeration = AdwsProtocol.Enumeration;

    private AdwsRequest()
    {
    }

    /// <summary>Reads a request; null when it is of another kind.</summary>
    /// <exception cref="WireFormatException">It is not valid.</exception>
    public static AdwsRequest? Read(SoapMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        XElement Body(string name) => message.Body.FirstOrDefault(e => e.Name == Enumeration + name)
            ?? throw new WireFormatException($"the body has no {name}");
        return message.Action switch
        {
            AdwsProtocol.GetAction => ReadGet(message),
            AdwsProtocol.PutAction => ReadPut(message),
            AdwsProtocol.CreateAction => ReadCreate(message),
            AdwsProtocol.DeleteAction => new Delete(ReadReference(message), AdwsProtocol.ReadControls(message.Body)),
            AdwsProtocol.EnumerateAction => ReadEnumerate(Body("Enumerate")),
            AdwsProtocol.PullAction => ReadPull(Body("Pull")),
            AdwsProtocol.ReleaseAction => new Release(ReadContext(Body("Release"))),
            _ => null,
        };
    }

    /// <summary>The LDAP port that says which directory of the server a request is for.</summary>
    public static int DirectoryPort(SoapMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        const string Prefix = "ldap:";
        return message.Header("instance")?.Value.Trim() is { } instance
            && instance.StartsWith(Prefix, StringComparison.Ordinal)
            && ushort.TryParse(
                instance.AsSpan(Prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            ? port
            : throw new WireFormatException("the request does not say for which directory it is");
    }

    /// <summary>The answer to a request, with nothing in its body yet.</summary>
    protected static SoapMessage Answer(SoapMessage request, params XElement?[] body)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(body);
        var message = SoapMessage.Response($"{request.Action}Response", request.MessageId);
        foreach (var element in body.OfType<XElement>())
        {
            message.Body.Add(element);
        }

        return message;
    }

    /// <summary>Reads one object.</summary>
    /// <param name="Reference">A DN or a GUID; empty for the root DSE.</param>
    /// <param name="Selection">Null for the whole object, whose answer has another form.</param>
    /// <param name="Controls">The LDAP controls.</param>
    public sealed record Get(string Reference, AdwsSelection? Selection, IReadOnlyList<Control> Controls) : AdwsRequest
    {
        /// <param name="request">The message that this was read from.</param>
        /// <param name="found">The object.</param>
        /// <param name="syntax">Gives the type of an attribute.</param>
        public SoapMessage Respond(SoapMessage request, AdwsObject found, Func<string, AdwsSyntax> syntax)
        {
            ArgumentNullException.ThrowIfNull(found);
            return Selection is null
                ? Answer(
                    request,
                    found.ToElement(syntax),
                    found.Controls.Count == 0 ? null : AdwsProtocol.ControlsElement(found.Controls))
                : Answer(request, new XElement(
                    AdwsProtocol.DirectoryAccess + "BaseObjectSearchResponse",
                    found.ToAttributeElements(syntax)
                        .Select(e => new XElement(AdwsProtocol.DirectoryAccess + "PartialAttribute", e)),
                    found.Controls.Count == 0 ? null : AdwsProtocol.ControlsElement(found.Controls)));
        }
    }

    /// <summary>Starts a search.</summary>
    /// <param name="Base">A DN or a GUID; null for the domain, and empty for the root DSE.</param>
    /// <param name="Scope">The objects to consider.</param>
    /// <param name="Filter">The condition that they must meet.</param>
    /// <param name="Selection">What to give of them.</param>
    /// <param name="Sort">The attribute that orders them.</param>
    public sealed record Enumerate(
        string? Base,
        SearchScope Scope,
        Filter Filter,
        AdwsSelection Selection,
        SortKey? Sort) : AdwsRequest
    {
        /// <summary>The same search for LDAP, whose attributes are only those of the directory.</summary>
        public SearchRequest ToSearch(string baseObject) => new(baseObject, Scope, Filter, Selection.ToAttributes());

        /// <param name="request">The message that this was read from.</param>
        /// <param name="context">What the next requests of this search give back.</param>
        public static SoapMessage Respond(SoapMessage request, string context) => Answer(request, new XElement(
            Enumeration + "EnumerateResponse",
            new XElement(Enumeration + "EnumerationContext", context)));
    }

    /// <summary>Asks for the next objects of a search.</summary>
    /// <param name="Context">The context of the search.</param>
    /// <param name="Count">The most objects to give, 1 by default.</param>
    /// <param name="Controls">The LDAP controls.</param>
    public sealed record Pull(string Context, int Count, IReadOnlyList<Control> Controls) : AdwsRequest
    {
        /// <param name="request">The message that this was read from.</param>
        /// <param name="page">The objects.</param>
        /// <param name="syntax">Gives the type of an attribute.</param>
        public static SoapMessage Respond(SoapMessage request, AdwsPage page, Func<string, AdwsSyntax> syntax)
        {
            ArgumentNullException.ThrowIfNull(page);
            return Answer(request, new XElement(
                Enumeration + "PullResponse",
                page.Context is null ? null : new XElement(Enumeration + "EnumerationContext", page.Context),
                new XElement(Enumeration + "Items", page.Objects.Select(o => o.ToElement(syntax))),
                page.IsLast ? new XElement(Enumeration + "EndOfSequence") : null,
                page.Controls.Count == 0 ? null : AdwsProtocol.ControlsElement(page.Controls)));
        }
    }

    /// <summary>Ends a search.</summary>
    /// <param name="Context">The context of the search.</param>
    public sealed record Release(string Context) : AdwsRequest
    {
        /// <param name="request">The message that this was read from.</param>
        public static SoapMessage Respond(SoapMessage request) => Answer(request);
    }

    private static string ReadContext(XElement parent) =>
        parent.Element(Enumeration + "EnumerationContext")?.Value.Trim()
            ?? throw new WireFormatException("the request has no context");

    /// <summary>The reference to an object, as LDAP has it: the root DSE has no name.</summary>
    private static string ReadReference(string text) => text.Trim() is var reference && reference == AdwsProtocol.RootDse
        ? ""
        : reference;

    private static Get ReadGet(SoapMessage message)
    {
        var reference = ReadReference(message);
        var partial = message.Body
            .FirstOrDefault(e => e.Name == AdwsProtocol.DirectoryAccess + "BaseObjectSearchRequest");
        AdwsSelection? selection = null;
        if (partial is not null)
        {
            CheckDialect(partial);
            selection = ReadSelection(partial.Elements(AdwsProtocol.DirectoryAccess + "AttributeType"));
        }

        return new(
            reference,
            selection,
            AdwsProtocol.ReadControls(partial?.Elements() ?? message.Body));
    }

    private static Pull ReadPull(XElement request)
    {
        var count = 1;
        if (request.Element(Enumeration + "MaxElements")?.Value.Trim() is { } text
            && !(int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out count) && count > 0))
        {
            throw new WireFormatException("the request asks for a number of objects that is not valid");
        }

        return new(ReadContext(request), count, AdwsProtocol.ReadControls(request.Elements()));
    }

    private static Enumerate ReadEnumerate(XElement request)
    {
        string? baseObject = null;
        var scope = SearchScope.WholeSubtree;
        var filter = Filter.MatchAll;
        if (request.Element(Enumeration + "Filter") is { } element)
        {
            if (element.Attribute("Dialect")?.Value.Trim() != AdwsProtocol.LdapQuery.NamespaceName)
            {
                throw new WireFormatException("the filter is in another language");
            }

            var query = element.Element(AdwsProtocol.LdapQuery + "LdapQuery");
            string Part(string name) => query?.Element(AdwsProtocol.LdapQuery + name)?.Value.Trim()
                ?? throw new WireFormatException($"the filter has no {name}");
            try
            {
                filter = Filter.Parse(Part("Filter"));
            }
            catch (FormatException e)
            {
                throw new WireFormatException("the filter is not valid", e);
            }

            baseObject = ReadReference(Part("BaseObject"));
            scope = Part("Scope").ToUpperInvariant() switch
            {
                "BASE" => SearchScope.BaseObject,
                "ONELEVEL" => SearchScope.SingleLevel,
                "SUBTREE" => SearchScope.WholeSubtree,
                _ => throw new WireFormatException("the scope is not known"),
            };
        }

        var selection = new AdwsSelection(true, [], []);
        if (request.Element(Ad + "Selection") is { } selected)
        {
            CheckDialect(selected);
            selection = ReadSelection(selected.Elements(Ad + "SelectionProperty"));
        }

        SortKey? sort = null;
        if (request.Element(Ad + "Sorting") is { } sorting)
        {
            CheckDialect(sorting);
            var property = sorting.Element(Ad + "SortingProperty")
                ?? throw new WireFormatException("the request does not say what to sort by");
            sort = ReadName(property) is (true, var name)
                ? new SortKey(name, ReverseOrder: property.Attribute("Ascending")?.Value.Trim() is "false" or "0")
                : throw new WireFormatException("the request sorts by an attribute that the directory does not have");
        }

        return new(baseObject, scope, filter, selection, sort);
    }

    private static void CheckDialect(XElement element)
    {
        if (element.Attribute("Dialect")?.Value.Trim() != AdwsProtocol.SelectionDialect)
        {
            throw new WireFormatException("the request names attributes in another language");
        }
    }

    private static AdwsSelection ReadSelection(IEnumerable<XElement> elements)
    {
        var (isAll, isEmpty) = (false, true);
        List<string> names = [], synthetic = [];
        foreach (var element in elements)
        {
            isEmpty = false;
            var (isData, name) = ReadName(element);
            if (isData)
            {
                if (element.Attribute("RangeLow") is { } low)
                {
                    name = $"{name};range={low.Value.Trim()}-{element.Attribute("RangeHigh")?.Value.Trim() ?? "*"}";
                    if (!ValueRange.TryParseDescription(name, out _, out _))
                    {
                        throw new WireFormatException("a range is not valid");
                    }
                }

                names.Add(name);
                continue;
            }

            switch (name)
            {
                case "all":
                    isAll = true;
                    break;
                case "objectReferenceProperty" or "container-hierarchy-parent" or "distinguishedName"
                    or "relativeDistinguishedName":
                    synthetic.Add(name);
                    break;
                default:
                    throw new WireFormatException($"the web services have no attribute {name}");
            }
        }

        return new(isAll || isEmpty, names, synthetic);
    }

    /// <summary>The name of an attribute, and whether it is of the directory.</summary>
    private static (bool IsData, string Name) ReadName(XElement element)
    {
        var text = element.Value.Trim();
        var colon = text.IndexOf(':', StringComparison.Ordinal);
        var (prefix, name) = colon < 0 ? ("", text) : (text[..colon], text[(colon + 1)..]);
        var declared = prefix.Length == 0 ? element.GetDefaultNamespace() : Declared(element, prefix);
        var isData = declared == AdwsProtocol.Data
            || (declared == Ad ? false : throw new WireFormatException("an attribute has a prefix that is not known"));
        return AdwsProtocol.IsAttributeName(name)
            ? (isData, name)
            : throw new WireFormatException("the name of an attribute is not valid");
    }

    private static XNamespace? Declared(XElement element, string prefix)
    {
        try
        {
            return element.GetNamespaceOfPrefix(prefix);
        }
        catch (Exception e) when (e is ArgumentException or System.Xml.XmlException)
        {
            return null;
        }
    }
}
