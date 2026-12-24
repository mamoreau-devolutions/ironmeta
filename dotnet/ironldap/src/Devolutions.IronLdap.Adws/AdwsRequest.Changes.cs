using System.Text;
using System.Xml.Linq;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <content>The requests that change the directory.</content>
public abstract partial record AdwsRequest
{
    private static readonly XNamespace DirectoryAccess = AdwsProtocol.DirectoryAccess;

    /// <summary>Changes an object.</summary>
    /// <param name="Reference">A DN or a GUID; empty for the root DSE.</param>
    /// <param name="Changes">Those of its attributes.</param>
    /// <param name="NewRdn">Its new relative DN; null when its name stays.</param>
    /// <param name="NewParent">With <paramref name="NewRdn"/> only: a DN or a GUID, when the parent changes too.</param>
    /// <param name="Controls">The LDAP controls.</param>
    public sealed record Put(
        string Reference,
        IReadOnlyList<Change> Changes,
        string? NewRdn,
        string? NewParent,
        IReadOnlyList<Control> Controls) : AdwsRequest
    {
        /// <param name="request">The message that this was read from.</param>
        public static SoapMessage Respond(SoapMessage request) => Answer(request);
    }

    /// <summary>Creates an object.</summary>
    /// <param name="Rdn">Its relative DN.</param>
    /// <param name="Parent">A DN or a GUID.</param>
    /// <param name="Attributes">Its attributes, each one once.</param>
    /// <param name="Controls">The LDAP controls.</param>
    public sealed record Create(
        string Rdn,
        string Parent,
        IReadOnlyList<PartialAttribute> Attributes,
        IReadOnlyList<Control> Controls) : AdwsRequest
    {
        /// <param name="request">The message that this was read from.</param>
        /// <param name="reference">The reference to the new object, a GUID.</param>
        public static SoapMessage Respond(SoapMessage request, string reference)
        {
            ArgumentNullException.ThrowIfNull(request);
            const string Factory = "Factory";

            // Another service has the object.
            var address = request.To.Trim();
            address = address.EndsWith(Factory, StringComparison.Ordinal) ? address[..^Factory.Length] : address;
            var wsa = SoapMessage.Addressing;
            return Answer(request, new XElement(
                AdwsProtocol.Transfer + "ResourceCreated",
                new XElement(wsa + "Address", address),
                new XElement(
                    wsa + "ReferenceParameters",
                    new XElement(Ad + "objectReferenceProperty", reference),
                    new XElement(Ad + "instance", request.Header("instance")?.Value.Trim()))));
        }
    }

    /// <summary>Deletes an object.</summary>
    /// <param name="Reference">A DN or a GUID.</param>
    /// <param name="Controls">The LDAP controls.</param>
    public sealed record Delete(string Reference, IReadOnlyList<Control> Controls) : AdwsRequest
    {
        /// <param name="request">The message that this was read from.</param>
        public static SoapMessage Respond(SoapMessage request) => Answer(request);
    }

    private static string ReadReference(SoapMessage message) =>
        ReadReference(message.Header("objectReferenceProperty")?.Value
            ?? throw new WireFormatException("the request does not say which object it is for"));

    private static XElement ReadBody(SoapMessage message, string name)
    {
        var body = message.Body.FirstOrDefault(e => e.Name == DirectoryAccess + name)
            ?? throw new WireFormatException($"the body has no {name}");
        CheckDialect(body);
        return body;
    }

    private static Put ReadPut(SoapMessage message)
    {
        var request = ReadBody(message, "ModifyRequest");
        var changes = new List<Change>();
        string? rdn = null, parent = null;
        foreach (var element in request.Elements(DirectoryAccess + "Change"))
        {
            var operation = element.Attribute("Operation")?.Value.Trim() switch
            {
                "add" => ModifyOperation.Add,
                "delete" => ModifyOperation.Delete,
                "replace" => ModifyOperation.Replace,
                _ => throw new WireFormatException("a change is of an unknown kind"),
            };
            var (isData, attribute) = ReadValues(element);
            if (isData)
            {
                changes.Add(operation == ModifyOperation.Add && attribute.Values.Count == 0
                    ? throw new WireFormatException("the request adds no value")
                    : new Change(operation, attribute));
            }
            else if (operation == ModifyOperation.Replace)
            {
                ReadNamePart(attribute, ref rdn, ref parent);
            }
            else
            {
                throw new WireFormatException("a name can only be replaced");
            }
        }

        return parent is not null && rdn is null
            ? throw new WireFormatException("another parent needs the relative name too")
            : new(ReadReference(message), changes, rdn, parent, AdwsProtocol.ReadControls(request.Elements()));
    }

    private static Create ReadCreate(SoapMessage message)
    {
        var request = ReadBody(message, "AddRequest");
        var attributes = new List<PartialAttribute>();
        string? rdn = null, parent = null;
        foreach (var element in request.Elements(DirectoryAccess + "AttributeTypeAndValue"))
        {
            var (isData, attribute) = ReadValues(element);
            if (!isData)
            {
                ReadNamePart(attribute, ref rdn, ref parent);
            }
            else
            {
                attributes.Add(attribute.Values.Count > 0
                    ? attribute
                    : throw new WireFormatException("an attribute has no value"));
            }
        }

        if (rdn is null || parent is null)
        {
            throw new WireFormatException("the request does not say the name and the parent of the object");
        }

        // An attribute can be there more than once, with some of its values each time.
        var merged = attributes.GroupBy(attribute => attribute.AttributeType, StringComparer.OrdinalIgnoreCase)
            .Select(same => new PartialAttribute(same.Key, [.. same.SelectMany(attribute => attribute.Values)]));
        return new(rdn, parent, [.. merged], AdwsProtocol.ReadControls(request.Elements()));
    }

    /// <summary>An attribute and its values, and whether it is of the directory.</summary>
    private static (bool IsData, PartialAttribute Attribute) ReadValues(XElement element)
    {
        var (isData, name) = ReadName(element.Element(DirectoryAccess + "AttributeType")
            ?? throw new WireFormatException("an attribute has no name"));
        byte[][] values =
        [
            .. element.Elements(DirectoryAccess + "AttributeValue").Elements(Ad + "value").Select(AdwsObject.Bytes),
        ];
        return (isData, new PartialAttribute(name, values));
    }

    private static void ReadNamePart(PartialAttribute attribute, ref string? rdn, ref string? parent)
    {
        var value = attribute.Values.Count == 1 ? Encoding.UTF8.GetString(attribute.Values[0]).Trim() : "";
        if (value.Length == 0)
        {
            throw new WireFormatException("a part of a name has no value, or more than one");
        }

        switch (attribute.AttributeType)
        {
            case AdwsProtocol.RdnAttribute when rdn is null:
                rdn = value;
                break;
            case AdwsProtocol.ParentAttribute when parent is null:
                parent = value;
                break;
            default:
                throw new WireFormatException("an attribute of the web services cannot be written, or is there twice");
        }
    }
}
