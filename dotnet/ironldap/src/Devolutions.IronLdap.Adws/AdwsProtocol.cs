using System.Globalization;
using System.Xml.Linq;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using SortKey = Devolutions.IronLdap.Pdu.SortKey;

namespace Devolutions.IronLdap.Adws;

/// <summary>
/// The operations that read the directory, as a client sends them and reads their answers: Get (MS-WSTIM), Enumerate and Pull
/// (MS-WSDS), with LDAP controls (MS-WSPELD). A request takes the search of LDAP, and an object is given as an entry of LDAP.
/// </summary>
public static class AdwsProtocol
{
    /// <summary>The attributes of the objects.</summary>
    public static readonly XNamespace Data = "http://schemas.microsoft.com/2008/1/ActiveDirectory/Data";

    /// <summary>WS-Enumeration.</summary>
    public static readonly XNamespace Enumeration = "http://schemas.xmlsoap.org/ws/2004/09/enumeration";

    /// <summary>The extension of WS-Transfer for some attributes of an object.</summary>
    public static readonly XNamespace DirectoryAccess =
        "http://schemas.microsoft.com/2006/11/IdentityManagement/DirectoryAccess";

    /// <summary>The language of a search, and the namespace of its elements.</summary>
    public static readonly XNamespace LdapQuery =
        "http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/LdapQuery";

    /// <summary>The language that names attributes.</summary>
    public const string SelectionDialect = "http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/XPath-Level-1";

    /// <summary>The object reference of the root DSE.</summary>
    public const string RootDse = "11111111-1111-1111-1111-111111111111";

    public const string GetAction = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get";
    public const string EnumerateAction = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate";
    public const string PullAction = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull";
    public const string ReleaseAction = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Release";

    /// <summary>The action of the faults of Active Directory Web Services.</summary>
    public const string DataFaultAction = "http://schemas.microsoft.com/2008/1/ActiveDirectory/Data/fault";

    /// <summary>The action of the faults that are about the object or the server.</summary>
    public const string AddressingFaultAction = "http://schemas.xmlsoap.org/ws/2004/08/addressing/fault";

    private static readonly XNamespace Ad = SoapMessage.ActiveDirectory;

    /// <summary>What identifies an object, asked for with every read.</summary>
    private static readonly string[] Synthetic = ["objectReferenceProperty", "distinguishedName"];

    /// <summary>Reads an object, by DN or GUID. The answer goes to <see cref="ReadObject"/>.</summary>
    /// <param name="to">The address of <see cref="AdwsService.Resource"/>.</param>
    /// <param name="messageId">A URI that no other request has.</param>
    /// <param name="directoryPort">
    /// Which directory of the server, by its LDAP port: 389 for the domain, 3268 for the global catalog, or that of an AD LDS
    /// instance.
    /// </param>
    /// <param name="reference">A DN or a GUID; empty for the root DSE.</param>
    /// <param name="attributes">
    /// None, or <c>*</c>, for those that LDAP gives by default. A name may have a range of values: see
    /// <see cref="ValueRange.Describe"/>.
    /// </param>
    /// <param name="controls">The LDAP controls.</param>
    public static SoapMessage Get(
        string to,
        string messageId,
        int directoryPort,
        string reference,
        IReadOnlyList<string> attributes,
        IReadOnlyList<Control> controls)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        ArgumentNullException.ThrowIfNull(controls);
        var message = new SoapMessage(GetAction, to) { MessageId = messageId };
        var isWhole = WantsAll(attributes);
        if (!isWhole)
        {
            message.Headers.Add(new XElement(
                DirectoryAccess + "IdentityManagementOperation",
                new XAttribute(SoapMessage.Soap + "mustUnderstand", "1")));
        }

        message.Headers.Add(new XElement(Ad + "objectReferenceProperty", Reference(reference)));
        message.Headers.Add(Instance(directoryPort));
        if (!isWhole)
        {
            message.Body.Add(new XElement(
                DirectoryAccess + "BaseObjectSearchRequest",
                Prefixes(),
                Dialect(),
                Synthetic.Select(name => new XElement(DirectoryAccess + "AttributeType", $"ad:{name}")),
                attributes.Select(name => AttributeName(DirectoryAccess + "AttributeType", name)),
                controls.Count == 0 ? null : ControlsElement(controls)));
        }
        else if (controls.Count > 0)
        {
            message.Body.Add(ControlsElement(controls));
        }

        return message;
    }

    /// <summary>Reads the answer to <see cref="Get"/>.</summary>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public static AdwsObject ReadObject(SoapMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        message.Check();
        if (message.Body.FirstOrDefault(e => e.Name == DirectoryAccess + "BaseObjectSearchResponse") is { } partial)
        {
            return AdwsObject.FromAttributes(partial.Elements(DirectoryAccess + "PartialAttribute").Elements()) with
            {
                Controls = ReadControls(partial.Elements()),
            };
        }

        return AdwsObject.FromElement(message.Body.FirstOrDefault(e => e.Name.Namespace == Data)
            ?? throw new WireFormatException("the answer has no object")) with
        {
            Controls = ReadControls(message.Body),
        };
    }

    /// <summary>
    /// Starts a search. The answer goes to <see cref="ReadContext"/>, and <see cref="Pull"/> gives the objects.
    /// </summary>
    /// <param name="to">The address of <see cref="AdwsService.Enumeration"/>.</param>
    /// <param name="messageId">A URI that no other request has.</param>
    /// <param name="directoryPort">As for <see cref="Get"/>.</param>
    /// <param name="search">The base, the scope, the filter and the attributes are used. The base may be a GUID.</param>
    /// <param name="sort">The attribute that orders the objects; an ordering rule is refused.</param>
    public static SoapMessage Enumerate(
        string to,
        string messageId,
        int directoryPort,
        SearchRequest search,
        SortKey? sort = null)
    {
        ArgumentNullException.ThrowIfNull(search);
        var scope = search.Scope switch
        {
            SearchScope.BaseObject => "base",
            SearchScope.SingleLevel => "onelevel",
            SearchScope.WholeSubtree => "subtree",
            _ => throw new ArgumentException("the web services do not have this scope", nameof(search)),
        };
        var selection = new XElement(
            Ad + "Selection",
            Dialect(),
            Synthetic.Select(name => new XElement(Ad + "SelectionProperty", $"ad:{name}")),
            WantsAll(search.Attributes) ? new XElement(Ad + "SelectionProperty", "ad:all") : null,
            search.Attributes.Where(name => name != "*").Select(name => AttributeName(Ad + "SelectionProperty", name)));
        var request = new XElement(
            Enumeration + "Enumerate",
            Prefixes(),
            new XElement(
                Enumeration + "Filter",
                new XAttribute("Dialect", LdapQuery.NamespaceName),
                new XElement(
                    LdapQuery + "LdapQuery",
                    new XElement(LdapQuery + "Filter", search.Filter.ToString()),
                    new XElement(LdapQuery + "BaseObject", Reference(search.BaseObject)),
                    new XElement(LdapQuery + "Scope", scope))),
            selection);
        if (sort is not null)
        {
            if (sort.OrderingRule is not null)
            {
                throw new ArgumentException("the web services have no ordering rules", nameof(sort));
            }

            var property = AttributeName(Ad + "SortingProperty", sort.AttributeType);
            property.Add(new XAttribute("Ascending", !sort.ReverseOrder));
            request.Add(new XElement(Ad + "Sorting", Dialect(), property));
        }

        return Request(EnumerateAction, to, messageId, directoryPort, request);
    }

    /// <summary>Reads the context of a search, which <see cref="Pull"/> and <see cref="Release"/> take.</summary>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public static string ReadContext(SoapMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        return ContextOf(message.Result(Enumeration + "EnumerateResponse"))
            ?? throw new WireFormatException("the search has no context");
    }

    /// <summary>Asks for the next objects of a search. The answer goes to <see cref="ReadPage"/>.</summary>
    /// <param name="to">The address of <see cref="AdwsService.Enumeration"/>.</param>
    /// <param name="messageId">A URI that no other request has.</param>
    /// <param name="directoryPort">As for <see cref="Get"/>.</param>
    /// <param name="context">The context of the search.</param>
    /// <param name="count">The most objects to give.</param>
    /// <param name="controls">The LDAP controls of the search, the same in each request.</param>
    public static SoapMessage Pull(
        string to,
        string messageId,
        int directoryPort,
        string context,
        int count,
        IReadOnlyList<Control> controls)
    {
        ArgumentNullException.ThrowIfNull(controls);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        return Request(PullAction, to, messageId, directoryPort, new XElement(
            Enumeration + "Pull",
            new XElement(Enumeration + "EnumerationContext", context),
            new XElement(Enumeration + "MaxElements", count),
            controls.Count == 0 ? null : ControlsElement(controls)));
    }

    /// <summary>Reads the answer to <see cref="Pull"/>.</summary>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public static AdwsPage ReadPage(SoapMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var response = message.Result(Enumeration + "PullResponse");
        return new([.. response.Elements(Enumeration + "Items").Elements().Select(AdwsObject.FromElement)])
        {
            Context = ContextOf(response),
            IsLast = response.Element(Enumeration + "EndOfSequence") is not null,
            Controls = ReadControls(response.Elements()),
        };
    }

    /// <summary>Ends a search before its last object.</summary>
    public static SoapMessage Release(string to, string messageId, int directoryPort, string context) => Request(
        ReleaseAction,
        to,
        messageId,
        directoryPort,
        new XElement(Enumeration + "Release", new XElement(Enumeration + "EnumerationContext", context)));

    internal static XElement ControlsElement(IEnumerable<Control> controls) => new(
        Ad + "controls",
        controls.Select(control => new XElement(
            Ad + "control",
            new XAttribute("type", control.ControlType),
            new XAttribute("criticality", control.Criticality),
            control.ControlValue is { } value
                ? AdwsObject.Value(Convert.ToBase64String(value), "base64Binary", "controlValue")
                : null)));

    /// <summary>The controls that are among <paramref name="elements"/>.</summary>
    internal static Control[] ReadControls(IEnumerable<XElement> elements) =>
    [
        .. elements.Where(e => e.Name == Ad + "controls").Elements(Ad + "control").Select(control => new Control(
            control.Attribute("type")?.Value ?? "",
            control.Attribute("criticality")?.Value.Trim() is "true" or "1",
            control.Element(Ad + "controlValue") is { } value ? AdwsObject.Base64(value) : null)),
    ];

    /// <summary>Whether this can be the name of an attribute, without options.</summary>
    internal static bool IsAttributeName(string name) =>
        name.Length > 0 && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');

    private static SoapMessage Request(string action, string to, string messageId, int directoryPort, XElement body)
    {
        var message = new SoapMessage(action, to) { MessageId = messageId };
        message.Headers.Add(Instance(directoryPort));
        message.Body.Add(body);
        return message;
    }

    private static XElement Instance(int directoryPort) =>
        new(Ad + "instance", string.Create(CultureInfo.InvariantCulture, $"ldap:{directoryPort}"));

    private static string Reference(string reference)
    {
        ArgumentNullException.ThrowIfNull(reference);
        return reference.Length == 0 ? RootDse : reference;
    }

    private static bool WantsAll(IReadOnlyList<string> attributes) => attributes.Count == 0 || attributes.Contains("*");

    private static XAttribute Dialect() => new("Dialect", SelectionDialect);

    /// <summary>The prefixes of the names of attributes, which are in values.</summary>
    private static XAttribute[] Prefixes() =>
        [new(XNamespace.Xmlns + "addata", Data), new(XNamespace.Xmlns + "ad", Ad)];

    private static XElement AttributeName(XName element, string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        XAttribute[] range = [];
        if (ValueRange.TryParseDescription(name, out var alone, out var values))
        {
            name = alone;
            range =
            [
                new("RangeLow", values.Low),
                new("RangeHigh", values.High?.ToString(CultureInfo.InvariantCulture) ?? "*"),
            ];
        }

        return IsAttributeName(name)
            ? new XElement(element, range, $"addata:{name}")
            : throw new ArgumentException($"'{name}' is not the name of an attribute", nameof(name));
    }

    private static string? ContextOf(XElement element) =>
        element.Element(Enumeration + "EnumerationContext")?.Value.Trim() is { Length: > 0 } context ? context : null;
}
