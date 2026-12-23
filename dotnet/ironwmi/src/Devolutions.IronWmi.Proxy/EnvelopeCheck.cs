using System.Xml;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Proxy;

/// <summary>
/// Checks that a policy reads a request as the server does. <see cref="RequestInfo"/> goes by local names, and takes the first
/// element of a name: here each one it reads must be alone, and in its namespace.
/// </summary>
internal static class EnvelopeCheck
{
    /// <summary>The namespaces of the elements read, by parent and name.</summary>
    private static readonly Dictionary<(string Parent, string Name), string[]> Known = new()
    {
        [("", "Envelope")] = [Ns.Soap],
        [("Envelope", "Header")] = [Ns.Soap],
        [("Envelope", "Body")] = [Ns.Soap],
        [("Header", "Action")] = [Ns.Addressing],
        [("Header", "MessageID")] = [Ns.Addressing],
        [("Header", "To")] = [Ns.Addressing],
        [("Header", "ResourceURI")] = [Ns.WsMan],
        [("Header", "SelectorSet")] = [Ns.WsMan],
        [("Header", "OptionSet")] = [Ns.WsMan],
        [("SelectorSet", "Selector")] = [Ns.WsMan],
        [("OptionSet", "Option")] = [Ns.WsMan],
        [("Body", "Enumerate")] = [Ns.Enumeration],
        [("Body", "Subscribe")] = [Ns.Eventing],
        [("Enumerate", "Filter")] = [Ns.WsMan, Ns.Enumeration],
        [("Subscribe", "Filter")] = [Ns.WsMan, Ns.Eventing],
        [("Filter", "AssociatedInstances")] = [WmiRequest.CimBinding],
        [("Filter", "AssociationInstances")] = [WmiRequest.CimBinding],
        [("AssociatedInstances", "Object")] = [WmiRequest.CimBinding],
        [("AssociatedInstances", "AssociationClassName")] = [WmiRequest.CimBinding],
        [("AssociatedInstances", "ResultClassName")] = [WmiRequest.CimBinding],
        [("AssociatedInstances", "Role")] = [WmiRequest.CimBinding],
        [("AssociatedInstances", "ResultRole")] = [WmiRequest.CimBinding],
        [("AssociationInstances", "Object")] = [WmiRequest.CimBinding],
        [("AssociationInstances", "AssociationClassName")] = [WmiRequest.CimBinding],
        [("AssociationInstances", "ResultClassName")] = [WmiRequest.CimBinding],
        [("AssociationInstances", "Role")] = [WmiRequest.CimBinding],
        [("AssociationInstances", "ResultRole")] = [WmiRequest.CimBinding],
        [("Object", "ReferenceParameters")] = [Ns.Addressing],
        [("ReferenceParameters", "ResourceURI")] = [Ns.WsMan],
        [("ReferenceParameters", "SelectorSet")] = [Ns.WsMan],
    };

    /// <summary>Why the server may read the envelope otherwise; null when it does not.</summary>
    public static string? Problem(string envelope)
    {
        // Windows reads `&#65;` as these five characters, others as `A`.
        if (envelope.Contains("&#", StringComparison.Ordinal))
        {
            return "a character reference";
        }

        // The open elements that are known, from the root down.
        var open = new List<(string Name, HashSet<string> Children)> { ("", []) };
        try
        {
            using var reader = XmlReader.Create(new StringReader(envelope), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
            });
            while (reader.Read())
            {
                if (reader.NodeType != XmlNodeType.Element)
                {
                    continue;
                }

                open.RemoveRange(Math.Min(open.Count, reader.Depth + 1), Math.Max(0, open.Count - reader.Depth - 1));
                if (open.Count != reader.Depth + 1)
                {
                    // Inside an element that is not read.
                    continue;
                }

                var (parent, siblings) = open[^1];
                var name = reader.LocalName;
                if (parent == "Body" && siblings.Count > 0)
                {
                    return "more than one element in the body";
                }

                if (!Known.TryGetValue((parent, name), out var namespaces))
                {
                    if (parent.Length == 0)
                    {
                        return "not an envelope";
                    }

                    siblings.Add(name);
                    continue;
                }

                if (!namespaces.Contains(reader.NamespaceURI))
                {
                    return $"{name} is not in its namespace";
                }

                var isNamed = name is "Selector" or "Option";
                if (((isNamed || name == "Filter") && HasForeignAttribute(reader))
                    || (name != "Option"
                        && !siblings.Add(isNamed ? $"{reader.GetAttribute("Name")}".ToUpperInvariant() : name))
                    || (parent == "Filter" && siblings.Count > 1))
                {
                    return $"{name} is ambiguous";
                }

                open.Add((name, []));
            }

            return null;
        }
        catch (XmlException e)
        {
            return e.Message;
        }
    }

    /// <summary>Whether an attribute read by its local name is in a namespace, and so another one.</summary>
    private static bool HasForeignAttribute(XmlReader reader)
    {
        var isFound = false;
        for (var isMore = reader.MoveToFirstAttribute(); isMore; isMore = reader.MoveToNextAttribute())
        {
            isFound |= reader.NamespaceURI.Length > 0 && reader.Prefix != "xmlns" && (reader.LocalName is "Name" or "Dialect");
        }

        reader.MoveToElement();
        return isFound;
    }
}
