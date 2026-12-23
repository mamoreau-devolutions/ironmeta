using System.Text;
using System.Xml;

namespace Devolutions.IronWmi.WsMan;

/// <summary>
/// An XML element of the minimal tree WS-Management responses are read into: element and attribute names are kept by
/// local name (prefixes dropped), which is unambiguous in the messages WinRM sends.
/// </summary>
public sealed class Element
{
    /// <summary>Local name.</summary>
    public string Name { get; set; } = "";

    /// <summary>The prefix of the name, if any.</summary>
    public string? Prefix { get; set; }

    /// <summary>Attributes by local name, in document order.</summary>
    public List<(string Name, string Value)> Attributes { get; set; } = [];

    /// <summary>Character data directly in this element, concatenated.</summary>
    public string Text { get; set; } = "";

    /// <summary>The child elements, in document order.</summary>
    public List<Element> Children { get; set; } = [];

    /// <summary>The first child named <paramref name="name"/> (local name, ASCII case-sensitive).</summary>
    public Element? Child(string name)
    {
        foreach (var child in Children)
        {
            if (child.Name == name)
            {
                return child;
            }
        }

        return null;
    }

    /// <summary>The children named <paramref name="name"/>.</summary>
    public IEnumerable<Element> ChildrenNamed(string name) => Children.Where(c => c.Name == name);

    /// <summary>Follows a path of child names.</summary>
    public Element? Path(params ReadOnlySpan<string> names)
    {
        var element = this;
        foreach (var name in names)
        {
            element = element.Child(name);
            if (element is null)
            {
                return null;
            }
        }

        return element;
    }

    /// <summary>The value of the attribute with local name <paramref name="name"/>.</summary>
    public string? Attribute(string name)
    {
        foreach (var (n, v) in Attributes)
        {
            if (n == name)
            {
                return v;
            }
        }

        return null;
    }

    /// <summary><c>xsi:nil="true"</c>.</summary>
    public bool IsNil => IsTrue("nil");

    /// <summary>
    /// Whether an attribute is a true <c>xs:boolean</c>. White space around it means nothing: the client of Windows writes
    /// <c>"true "</c>.
    /// </summary>
    internal bool IsTrue(string name) => Attribute(name)?.Trim() is "true" or "1";

    /// <summary>The text of this element and of its descendants, in document order.</summary>
    internal string DeepText()
    {
        var text = new StringBuilder();
        AppendDeepText(text);
        return text.ToString();
    }

    private void AppendDeepText(StringBuilder text)
    {
        // Recursion bounded by Xml.MaxDepth.
        text.Append(Text);
        foreach (var child in Children)
        {
            child.AppendDeepText(text);
        }
    }
}

/// <summary>Reading and escaping of XML.</summary>
public static class Xml
{
    /// <summary>
    /// The deepest element nesting <see cref="Parse"/> accepts. WS-Management envelopes, embedded instances included,
    /// stay far below it; a deeper document would make the recursive handling of the tree overflow the stack.
    /// </summary>
    public const int MaxDepth = 256;

    /// <summary>The longest document <see cref="Parse"/> accepts, in characters: the largest HTTP body a client reads.</summary>
    public const int MaxCharacters = 64 * 1024 * 1024;

    /// <summary>
    /// The most elements and attributes <see cref="Parse"/> accepts. Each takes some 200 bytes of memory, and as little as 4
    /// in the document.
    /// </summary>
    public const int MaxNodes = 1_000_000;

    /// <summary>
    /// The most attributes, namespace declarations included, of the elements that are open at one place of the document.
    /// </summary>
    public const int MaxAttributes = 1024;

    /// <summary>
    /// Parses a document into its root element. A DTD is refused, and nothing outside the document is ever read.
    /// </summary>
    /// <exception cref="WsManException">The document is not well-formed, holds a DTD, or is too deep or too long.</exception>
    public static Element Parse(string document)
    {
        if (document.Length > MaxCharacters)
        {
            throw WsManException.Xml($"document longer than {MaxCharacters} characters");
        }

        try
        {
            return ParseCore(document);
        }
        catch (XmlException e)
        {
            throw new WsManException(WsManErrorKind.Xml, e.Message, e);
        }
    }

    private static Element ParseCore(string document)
    {
        // XmlTextReader, not XmlReader.Create: names are kept as written, without namespace processing, as WinRM's
        // messages are read by local name and a missing namespace declaration must not fail them.
        using var reader = new XmlTextReader(new StringReader(document))
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            Namespaces = false,

            // Line ends stay as they are, where XML 1.0 (2.11, 3.3.3) makes them LF, or spaces in an attribute: Windows
            // writes a CR of a value as it is, and its own client reads it so.
            Normalization = false,
            WhitespaceHandling = WhitespaceHandling.All,
            EntityHandling = EntityHandling.ExpandEntities,
        };
        var stack = new List<(Element Element, StringBuilder Text, int Attributes)>();
        var nodes = 0;
        var open = 0;
        while (reader.Read())
        {
            switch (reader.NodeType)
            {
                case XmlNodeType.Element:
                    {
                        var attributes = reader.AttributeCount;
                        if (attributes > MaxAttributes - open)
                        {
                            throw WsManException.Xml($"more than {MaxAttributes} attributes");
                        }

                        nodes += 1 + attributes;
                        if (nodes > MaxNodes)
                        {
                            throw WsManException.Xml($"more than {MaxNodes} elements and attributes");
                        }

                        var element = Start(reader);
                        if (reader.IsEmptyElement)
                        {
                            if (stack.Count == 0)
                            {
                                return element;
                            }

                            stack[^1].Element.Children.Add(element);
                        }
                        else
                        {
                            if (stack.Count >= MaxDepth)
                            {
                                throw WsManException.Xml($"elements nested deeper than {MaxDepth}");
                            }

                            stack.Add((element, new StringBuilder(), attributes));
                            open += attributes;
                        }

                        break;
                    }

                case XmlNodeType.EndElement:
                    {
                        if (stack.Count == 0)
                        {
                            throw WsManException.Xml("unbalanced end tag");
                        }

                        var (element, text, attributes) = stack[^1];
                        open -= attributes;
                        stack.RemoveAt(stack.Count - 1);
                        element.Text = text.ToString();
                        if (stack.Count == 0)
                        {
                            return element;
                        }

                        stack[^1].Element.Children.Add(element);
                        break;
                    }

                case XmlNodeType.Text:
                case XmlNodeType.CDATA:
                case XmlNodeType.Whitespace:
                case XmlNodeType.SignificantWhitespace:
                    if (stack.Count > 0)
                    {
                        stack[^1].Text.Append(Value(reader));
                    }

                    break;

                case XmlNodeType.EntityReference:
                    throw WsManException.Xml($"unknown entity &{reader.Name};");

                case XmlNodeType.DocumentType:
                    throw WsManException.Xml("a document type declaration is not allowed");

                default:
                    break;
            }
        }

        throw WsManException.Xml("document ended inside an element");
    }

    private static (string? Prefix, string Local) SplitName(string raw)
    {
        var colon = raw.IndexOf(':', StringComparison.Ordinal);
        return colon < 0 ? (null, raw) : (raw[..colon], raw[(colon + 1)..]);
    }

    /// <summary>The value of a node. The reader takes <c>&amp;#0;</c> when it does not normalize.</summary>
    private static string Value(XmlTextReader reader) =>
        reader.Value.Contains('\0') ? throw WsManException.Xml("a null character") : reader.Value;

    private static Element Start(XmlTextReader reader)
    {
        var (prefix, name) = SplitName(reader.Name);
        var element = new Element { Name = name, Prefix = prefix };
        if (reader.MoveToFirstAttribute())
        {
            do
            {
                var (attributePrefix, local) = SplitName(reader.Name);
                if (attributePrefix == "xmlns" || (attributePrefix is null && local == "xmlns"))
                {
                    continue;
                }

                element.Attributes.Add((local, Value(reader)));
            }
            while (reader.MoveToNextAttribute());

            reader.MoveToElement();
        }

        return element;
    }

    /// <summary>Escapes text for element content and attribute values.</summary>
    /// <remarks>
    /// CR, LF and tab stay as they are, as Windows' client sends them: Windows does not read character references,
    /// <c>&amp;#13;</c> would be five characters of the value. Another parser than <see cref="Parse"/> reads CR LF as LF.
    /// </remarks>
    public static string Escape(string text)
    {
        var escaped = new StringBuilder(text.Length);
        foreach (var c in text)
        {
            switch (c)
            {
                case '<':
                    escaped.Append("&lt;");
                    break;
                case '>':
                    escaped.Append("&gt;");
                    break;
                case '&':
                    escaped.Append("&amp;");
                    break;
                case '"':
                    escaped.Append("&quot;");
                    break;
                case '\'':
                    escaped.Append("&apos;");
                    break;
                default:
                    escaped.Append(c);
                    break;
            }
        }

        return escaped.ToString();
    }
}
