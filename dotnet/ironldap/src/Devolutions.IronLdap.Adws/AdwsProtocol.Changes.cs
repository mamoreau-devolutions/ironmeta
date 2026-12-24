using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <content>The operations that change the directory: Put, Create and Delete (MS-WSTIM).</content>
public static partial class AdwsProtocol
{
    /// <summary>WS-Transfer.</summary>
    public static readonly XNamespace Transfer = "http://schemas.xmlsoap.org/ws/2004/09/transfer";

    public const string PutAction = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Put";
    public const string DeleteAction = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete";
    public const string CreateAction = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create";

    internal const string RdnAttribute = "relativeDistinguishedName";
    internal const string ParentAttribute = "container-hierarchy-parent";

    private static readonly UTF8Encoding s_strictUtf8 = new(false, true);

    /// <summary>
    /// Changes the attributes of an object: all the changes, or none. The answer goes to <see cref="SoapMessage.Check"/>.
    /// </summary>
    /// <remarks>
    /// The web services want values as text or as bytes, as the attribute has them. An attribute is sent as bytes when one of its
    /// values cannot be text; add <c>;binary</c> to the name of another one whose values are bytes, which is not sent.
    /// </remarks>
    /// <param name="to">The address of <see cref="AdwsService.Resource"/>.</param>
    /// <param name="messageId">A URI that no other request has.</param>
    /// <param name="directoryPort">As for <see cref="Get"/>.</param>
    /// <param name="request">The changes. The object may be a GUID.</param>
    /// <param name="controls">The LDAP controls.</param>
    /// <exception cref="ArgumentException">The web services do not have one of the changes.</exception>
    public static SoapMessage Modify(
        string to, string messageId, int directoryPort, ModifyRequest request, IReadOnlyList<Control> controls)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Put(to, messageId, directoryPort, request.Object, controls, request.Changes.Select(change =>
        {
            var operation = change.Operation switch
            {
                ModifyOperation.Add => "add",
                ModifyOperation.Delete => "delete",
                ModifyOperation.Replace => "replace",
                _ => throw new ArgumentException("the web services do not have this kind of change", nameof(request)),
            };
            return new XElement(
                DirectoryAccess + "Change", new XAttribute("Operation", operation), NameAndValues(change.Modification));
        }));
    }

    /// <summary>
    /// Gives an object another relative DN, or another parent. The answer goes to <see cref="SoapMessage.Check"/>.
    /// </summary>
    /// <param name="to">The address of <see cref="AdwsService.Resource"/>.</param>
    /// <param name="messageId">A URI that no other request has.</param>
    /// <param name="directoryPort">As for <see cref="Get"/>.</param>
    /// <param name="request">
    /// The names. The object and the parent may be GUIDs. The value of the old name is always removed:
    /// <see cref="ModifyDnRequest.DeleteOldRdn"/> has to be set.
    /// </param>
    /// <param name="controls">The LDAP controls.</param>
    public static SoapMessage Rename(
        string to, string messageId, int directoryPort, ModifyDnRequest request, IReadOnlyList<Control> controls)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!request.DeleteOldRdn)
        {
            throw new ArgumentException("the web services do not keep the old name", nameof(request));
        }

        static XElement Change(string name, string value) => new(
            DirectoryAccess + "Change", new XAttribute("Operation", "replace"), NameAndValue(name, value));
        XElement[] parent = request.NewSuperior is { } superior ? [Change(ParentAttribute, superior)] : [];
        return Put(
            to, messageId, directoryPort, request.Entry, controls, [.. parent, Change(RdnAttribute, request.NewRdn)]);
    }

    /// <summary>
    /// Creates an object, with values as <see cref="Modify"/> takes them. The answer goes to <see cref="ReadCreated"/>.
    /// </summary>
    /// <param name="to">The address of <see cref="AdwsService.ResourceFactory"/>.</param>
    /// <param name="messageId">A URI that no other request has.</param>
    /// <param name="directoryPort">As for <see cref="Get"/>.</param>
    /// <param name="request">The DN and the attributes.</param>
    /// <param name="controls">The LDAP controls.</param>
    public static SoapMessage Create(
        string to, string messageId, int directoryPort, AddRequest request, IReadOnlyList<Control> controls)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(controls);
        var rdns = DistinguishedName.Split(request.Entry);
        if (rdns.Count < 2 || rdns.Contains(""))
        {
            throw new ArgumentException("the DN of the object has no parent", nameof(request));
        }

        static XElement Attribute(object[] content) => new(DirectoryAccess + "AttributeTypeAndValue", content);
        var message = Request(CreateAction, to, messageId, directoryPort, new XElement(
            DirectoryAccess + "AddRequest",
            Prefixes(),
            Dialect(),
            request.Attributes.Select(attribute => Attribute(NameAndValues(attribute))),
            Attribute(NameAndValue(ParentAttribute, string.Join(',', rdns.Skip(1)))),
            Attribute(NameAndValue(RdnAttribute, rdns[0])),
            controls.Count == 0 ? null : ControlsElement(controls)));
        message.Headers.Insert(0, IdentityOperation());
        return message;
    }

    /// <summary>Reads the answer to <see cref="Create"/>: the reference to the new object, a GUID.</summary>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public static string ReadCreated(SoapMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        return message.Result(Transfer + "ResourceCreated")
            .Element(SoapMessage.Addressing + "ReferenceParameters")
            ?.Element(Ad + "objectReferenceProperty")?.Value.Trim()
            ?? throw new WireFormatException("the reference to the new object is missing");
    }

    /// <summary>Deletes an object, by DN or GUID. The answer goes to <see cref="SoapMessage.Check"/>.</summary>
    public static SoapMessage Delete(
        string to, string messageId, int directoryPort, string reference, IReadOnlyList<Control> controls)
    {
        ArgumentNullException.ThrowIfNull(controls);
        var message = new SoapMessage(DeleteAction, to) { MessageId = messageId };
        message.Headers.Add(new XElement(Ad + "objectReferenceProperty", Reference(reference)));
        message.Headers.Add(Instance(directoryPort));
        if (controls.Count > 0)
        {
            message.Body.Add(ControlsElement(controls));
        }

        return message;
    }

    private static SoapMessage Put(
        string to,
        string messageId,
        int directoryPort,
        string reference,
        IReadOnlyList<Control> controls,
        IEnumerable<XElement> changes)
    {
        ArgumentNullException.ThrowIfNull(controls);
        var message = Request(PutAction, to, messageId, directoryPort, new XElement(
            DirectoryAccess + "ModifyRequest",
            Prefixes(),
            Dialect(),
            changes,
            controls.Count == 0 ? null : ControlsElement(controls)));
        message.Headers.Insert(0, IdentityOperation());
        message.Headers.Insert(1, new XElement(Ad + "objectReferenceProperty", Reference(reference)));
        return message;
    }

    /// <summary>The header of a request that uses the extension.</summary>
    private static XElement IdentityOperation() => new(
        DirectoryAccess + "IdentityManagementOperation", new XAttribute(SoapMessage.Soap + "mustUnderstand", "1"));

    private static object[] NameAndValues(PartialAttribute attribute)
    {
        const string Option = ";binary";
        var name = attribute.AttributeType;
        var isBinary = name.EndsWith(Option, StringComparison.OrdinalIgnoreCase);
        name = isBinary ? name[..^Option.Length] : name;
        if (!IsAttributeName(name))
        {
            throw new ArgumentException($"the web services do not have the attribute '{name}'", nameof(attribute));
        }

        // One type for all of them, which is that of the attribute.
        string[] texts = [.. attribute.Values.Select(value => TryGetText(value, out var text) ? text : null).OfType<string>()];
        isBinary |= texts.Length < attribute.Values.Count;
        var values = isBinary
            ? attribute.Values.Select(value => AdwsObject.Value(Convert.ToBase64String(value), "base64Binary"))
            : texts.Select(text => AdwsObject.Value(text, "string"));
        var element = new XElement(DirectoryAccess + "AttributeType", $"addata:{name}");
        return attribute.Values.Count == 0
            ? [element]
            : [element, new XElement(DirectoryAccess + "AttributeValue", values)];
    }

    /// <summary>The same for an attribute that the web services make.</summary>
    private static object[] NameAndValue(string name, string value) =>
    [
        new XElement(DirectoryAccess + "AttributeType", $"ad:{name}"),
        new XElement(DirectoryAccess + "AttributeValue", AdwsObject.Value(value, "string")),
    ];

    /// <summary>The text that these bytes are, when XML can have it.</summary>
    private static bool TryGetText(byte[] value, [NotNullWhen(true)] out string? text)
    {
        try
        {
            text = XmlConvert.VerifyXmlChars(s_strictUtf8.GetString(value));
            return true;
        }
        catch (Exception e) when (e is DecoderFallbackException or XmlException)
        {
            text = null;
            return false;
        }
    }
}
