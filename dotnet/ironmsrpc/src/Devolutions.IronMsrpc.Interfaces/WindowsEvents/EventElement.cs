using System.Text;

namespace Devolutions.IronMsrpc.Interfaces.WindowsEvents;

/// <summary>What an <see cref="EventElement"/> holds: an element, or a text.</summary>
public readonly record struct EventNode(EventElement? Element, string? Text);

/// <summary>An element of the XML of an event. <see cref="ToString"/> gives its text.</summary>
public sealed class EventElement(
    string name, IReadOnlyList<KeyValuePair<string, string>> attributes, IReadOnlyList<EventNode> nodes)
{
    /// <summary>The name, with its prefix if it has one.</summary>
    public string Name => name;

    /// <summary>The attributes in their order, namespace declarations included.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Attributes => attributes;

    /// <summary>The content, in its order.</summary>
    public IReadOnlyList<EventNode> Nodes => nodes;

    /// <summary>The child elements.</summary>
    public IEnumerable<EventElement> Elements => nodes.Where(n => n.Element is not null).Select(n => n.Element!);

    /// <summary>The text, without that of the child elements.</summary>
    public string Text => string.Concat(nodes.Select(n => n.Text));

    /// <summary>The first child element with this name, or null.</summary>
    public EventElement? Element(string elementName) => Elements.FirstOrDefault(e => e.Name == elementName);

    /// <summary>The value of an attribute, or null.</summary>
    public string? Attribute(string attributeName)
    {
        foreach (var (key, value) in attributes)
        {
            if (key == attributeName)
            {
                return value;
            }
        }

        return null;
    }

    public override string ToString()
    {
        var builder = new StringBuilder();
        Write(builder);
        return builder.ToString();
    }

    /// <summary>The texts of the innermost elements.</summary>
    internal IEnumerable<string> Leaves() => Elements.Any() ? Elements.SelectMany(e => e.Leaves()) : [Text];

    private static void Escape(StringBuilder builder, string text, bool isAttribute)
    {
        foreach (var c in text)
        {
            _ = c switch
            {
                '&' => builder.Append("&amp;"),
                '<' => builder.Append("&lt;"),
                '>' => builder.Append("&gt;"),
                '"' when isAttribute => builder.Append("&quot;"),

                // Read back as they are, not as a line feed or a space.
                '\r' => builder.Append("&#13;"),
                '\n' when isAttribute => builder.Append("&#10;"),
                '\t' when isAttribute => builder.Append("&#9;"),
                '\n' or '\t' => builder.Append(c),

                // XML does not have them.
                < ' ' or '\uFFFE' or '\uFFFF' => builder.Append('\uFFFD'),
                _ => builder.Append(c),
            };
        }
    }

    private void Write(StringBuilder builder)
    {
        builder.Append('<').Append(name);
        foreach (var (key, value) in attributes)
        {
            builder.Append(' ').Append(key).Append("=\"");
            Escape(builder, value, isAttribute: true);
            builder.Append('"');
        }

        if (nodes.Count == 0)
        {
            builder.Append("/>");
            return;
        }

        builder.Append('>');
        foreach (var node in nodes)
        {
            if (node.Element is { } element)
            {
                element.Write(builder);
            }
            else
            {
                Escape(builder, node.Text ?? "", isAttribute: false);
            }
        }

        builder.Append("</").Append(name).Append('>');
    }
}
