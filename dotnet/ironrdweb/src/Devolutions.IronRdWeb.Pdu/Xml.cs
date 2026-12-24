using System.Xml;

namespace Devolutions.IronRdWeb.Pdu;

/// <summary>
/// An element in a small tree of XML, for documents of strangers: no DTD, no entities but those of XML, and bounds for all
/// that grows.
/// </summary>
internal sealed class XmlTree(string name)
{
    /// <summary>A feed has seven levels.</summary>
    public const int MaxDepth = 32;

    /// <summary>The elements and attributes of a document.</summary>
    private const int MaxNodes = 500_000;

    private const int MaxAttributes = 64;

    /// <summary>Those without a namespace.</summary>
    private readonly List<(string Name, string Value)> _attributes = [];

    /// <summary>The local name.</summary>
    public string Name { get; } = name;

    public List<XmlTree> Children { get; } = [];

    /// <summary>
    /// The root of the document, with the elements of <paramref name="xmlNamespace"/> only: others are extensions. Text is
    /// left out, since a feed has its values in attributes.
    /// </summary>
    public static XmlTree Parse(string document, string xmlNamespace)
    {
        try
        {
            return Read(document, xmlNamespace);
        }
        catch (XmlException e)
        {
            throw new FeedException(FeedError.Xml, $"the feed cannot be read as XML: {e.Message}", null, e);
        }
    }

    public string? Attribute(string name)
    {
        foreach (var attribute in _attributes)
        {
            if (attribute.Name == name)
            {
                return attribute.Value;
            }
        }

        return null;
    }

    public string Text(string name) => Attribute(name) ?? string.Empty;

    /// <summary>An <c>xs:boolean</c>.</summary>
    public bool? Flag(string name) => Attribute(name)?.Trim().ToUpperInvariant() switch
    {
        "1" or "TRUE" => true,
        "0" or "FALSE" => false,
        _ => null,
    };

    public DateTimeOffset? Time(string name) => FeedTime.Parse(Attribute(name));

    public IEnumerable<XmlTree> Named(string name) => Children.Where(child => child.Name == name);

    /// <summary>The <paramref name="item"/>s in all children that are a <paramref name="list"/>.</summary>
    public IEnumerable<XmlTree> List(string list, string item) => Named(list).SelectMany(child => child.Named(item));

    private static XmlTree Read(string document, string xmlNamespace)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
        };
        using var text = new StringReader(document);
        using var reader = XmlReader.Create(text, settings);
        var stack = new Stack<XmlTree>();
        var nodes = 0;

        // How deep the reader is in an element of another namespace.
        var foreign = 0;
        XmlTree? root = null;
        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.EndElement)
            {
                if (foreign > 0)
                {
                    foreign--;
                }
                else
                {
                    stack.Pop();
                }

                continue;
            }

            if (reader.NodeType != XmlNodeType.Element)
            {
                continue;
            }

            var isEmpty = reader.IsEmptyElement;
            if (!isEmpty && stack.Count + foreign >= MaxDepth)
            {
                throw Refused($"elements nested deeper than {MaxDepth}");
            }

            var isOurs = foreign == 0 && reader.NamespaceURI == xmlNamespace;
            var element = Start(reader, ref nodes);
            if (isOurs)
            {
                if (stack.TryPeek(out var parent))
                {
                    parent.Children.Add(element);
                }

                root ??= element;
                if (!isEmpty)
                {
                    stack.Push(element);
                }
            }
            else if (root is null)
            {
                throw Refused("the document is not a feed");
            }
            else if (!isEmpty)
            {
                foreign++;
            }
        }

        return root ?? throw Refused("the document ends too early");
    }

    private static XmlTree Start(XmlReader reader, ref int nodes)
    {
        var element = new XmlTree(reader.LocalName);
        if (reader.AttributeCount > MaxAttributes)
        {
            throw Refused($"more than {MaxAttributes} attributes of an element");
        }

        nodes += 1 + reader.AttributeCount;
        if (nodes > MaxNodes)
        {
            throw Refused($"more than {MaxNodes} elements and attributes");
        }

        while (reader.MoveToNextAttribute())
        {
            // Declarations and extensions have a namespace.
            if (reader.NamespaceURI.Length == 0)
            {
                element._attributes.Add((reader.LocalName, reader.Value));
            }
        }

        return element;
    }

    private static FeedException Refused(string reason) =>
        new(FeedError.Xml, $"the feed cannot be read as XML: {reason}");
}
