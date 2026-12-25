using System.Xml.Linq;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <summary>
/// What a request may look like for a proxy with rules: nothing in it that the proxy does not know, nothing twice, so that the
/// server cannot find something that the proxy has not seen.
/// </summary>
internal static class AdwsShape
{
    private static readonly XNamespace Ad = SoapMessage.ActiveDirectory;
    private static readonly XNamespace Data = AdwsProtocol.Data;
    private static readonly XNamespace Access = AdwsProtocol.DirectoryAccess;
    private static readonly XNamespace Enumeration = AdwsProtocol.Enumeration;
    private static readonly XNamespace Query = AdwsProtocol.LdapQuery;

    /// <summary>What is in what, and whether it can be there more than once.</summary>
    private static readonly Dictionary<(XName Parent, XName Child), bool> Parts = new()
    {
        [(Access + "BaseObjectSearchRequest", Access + "AttributeType")] = true,
        [(Access + "BaseObjectSearchRequest", Ad + "controls")] = false,
        [(Access + "ModifyRequest", Access + "Change")] = true,
        [(Access + "ModifyRequest", Ad + "controls")] = false,
        [(Access + "Change", Access + "AttributeType")] = false,
        [(Access + "Change", Access + "AttributeValue")] = false,
        [(Access + "AddRequest", Access + "AttributeTypeAndValue")] = true,
        [(Access + "AddRequest", Ad + "controls")] = false,
        [(Access + "AttributeTypeAndValue", Access + "AttributeType")] = false,
        [(Access + "AttributeTypeAndValue", Access + "AttributeValue")] = false,
        [(Access + "AttributeValue", Ad + "value")] = true,
        [(Enumeration + "Enumerate", Enumeration + "Filter")] = false,
        [(Enumeration + "Enumerate", Enumeration + "Expires")] = false,
        [(Enumeration + "Enumerate", Ad + "Selection")] = false,
        [(Enumeration + "Enumerate", Ad + "Sorting")] = false,
        [(Enumeration + "Filter", Query + "LdapQuery")] = false,
        [(Query + "LdapQuery", Query + "Filter")] = false,
        [(Query + "LdapQuery", Query + "BaseObject")] = false,
        [(Query + "LdapQuery", Query + "Scope")] = false,
        [(Ad + "Selection", Ad + "SelectionProperty")] = true,
        [(Ad + "Sorting", Ad + "SortingProperty")] = false,
        [(Enumeration + "Pull", Enumeration + "EnumerationContext")] = false,
        [(Enumeration + "Pull", Enumeration + "MaxTime")] = false,
        [(Enumeration + "Pull", Enumeration + "MaxElements")] = false,
        [(Enumeration + "Pull", Enumeration + "MaxCharacters")] = false,
        [(Enumeration + "Pull", Ad + "controls")] = false,
        [(Enumeration + "Release", Enumeration + "EnumerationContext")] = false,
        [(Ad + "controls", Ad + "control")] = true,
        [(Ad + "control", Ad + "controlValue")] = false,
    };

    /// <summary>Checks the envelope of a request, which has one header and one body.</summary>
    /// <exception cref="WireFormatException">It is not one that the proxy knows.</exception>
    public static void Check(XElement envelope)
    {
        CheckDeclarations(envelope);
        CheckOnce(envelope.Element(SoapMessage.Soap + "Header")!.Elements());
        var body = envelope.Element(SoapMessage.Soap + "Body")!.Elements().ToList();
        if (body.Count > 1)
        {
            throw new WireFormatException($"the proxy does not know {body[1].Name.LocalName} there");
        }

        body.ForEach(CheckParts);
    }

    private static void CheckParts(XElement element)
    {
        if (element.Name.Namespace == AdwsContract.Namespace)
        {
            // Its fields are read by name.
            CheckOnce(element.Elements());
            return;
        }

        foreach (var child in element.Elements())
        {
            if (!Parts.ContainsKey((element.Name, child.Name)))
            {
                throw new WireFormatException($"the proxy does not know {child.Name.LocalName} there");
            }

            CheckParts(child);
        }

        CheckOnce(element.Elements().Where(child => !Parts[(element.Name, child.Name)]));
    }

    private static void CheckOnce(IEnumerable<XElement> elements)
    {
        if (elements.GroupBy(element => element.Name).FirstOrDefault(same => same.Skip(1).Any()) is { } twice)
        {
            throw new WireFormatException($"{twice.Key.LocalName} is there twice");
        }
    }

    /// <summary>
    /// The names of attributes have prefixes in their text: each prefix has one meaning in the whole message.
    /// </summary>
    private static void CheckDeclarations(XElement envelope)
    {
        var known = new Dictionary<string, string> { ["ad"] = Ad.NamespaceName, ["addata"] = Data.NamespaceName };
        var declarations = envelope.DescendantsAndSelf().Attributes()
            .Where(attribute => attribute.IsNamespaceDeclaration && attribute.Name.LocalName != "xmlns");
        foreach (var declaration in declarations)
        {
            var prefix = declaration.Name.LocalName;
            if (!known.TryAdd(prefix, declaration.Value) && known[prefix] != declaration.Value)
            {
                throw new WireFormatException($"the prefix {prefix} has two meanings");
            }
        }
    }
}
