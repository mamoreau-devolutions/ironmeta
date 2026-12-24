using System.Text;
using System.Xml;
using System.Xml.Linq;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <summary>
/// Documents in the .NET binary format (MC-NBFX), with the strings of SOAP (MC-NBFS) and those that the two sides exchange
/// during a session (MC-NBFSE).
/// </summary>
public static class BinaryXml
{
    /// <summary>The most elements inside each other in a document that is read.</summary>
    public const int MaxDepth = 64;

    /// <summary>The most elements, attributes and values together.</summary>
    private const int MaxNodes = 1 << 20;

    /// <summary>
    /// The most characters of the values, beside those that the message itself can hold: a reference to a string takes two
    /// bytes.
    /// </summary>
    private const long MaxReferencedText = 16 << 20;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>A message of a session. It shares no strings with the others.</summary>
    public static byte[] EncodeMessage(XElement document)
    {
        ArgumentNullException.ThrowIfNull(document);
        using var stream = new MemoryStream();

        // An empty table of strings.
        stream.WriteByte(0);
        using (var writer = XmlDictionaryWriter.CreateBinaryWriter(stream, SoapDictionary.Instance, null, ownsStream: false))
        {
            document.WriteTo(writer);
        }

        return stream.ToArray();
    }

    /// <summary>Reads a message of a session, which may use the strings of those before it.</summary>
    /// <exception cref="WireFormatException">It is not valid, or takes more than the limits allow.</exception>
    public static XElement DecodeMessage(ReadOnlyMemory<byte> message, ReceivedStrings strings)
    {
        ArgumentNullException.ThrowIfNull(strings);
        try
        {
            var document = strings.Read(message).ToArray();
            using var reader = XmlDictionaryReader.CreateBinaryReader(
                document,
                0,
                document.Length,
                SoapDictionary.Instance,
                new XmlDictionaryReaderQuotas
                {
                    MaxDepth = MaxDepth,
                    MaxArrayLength = int.MaxValue,
                    MaxBytesPerRead = int.MaxValue,
                    MaxNameTableCharCount = int.MaxValue,
                    MaxStringContentLength = int.MaxValue,
                },
                strings.Session);
            return ReadDocument(reader, MaxReferencedText + (2L * document.Length));
        }
        catch (Exception e) when (e is XmlException or FormatException or ArgumentException or InvalidOperationException
            or OverflowException or IndexOutOfRangeException)
        {
            throw new WireFormatException("a message is not valid binary XML", e);
        }
    }

    private static XElement ReadDocument(XmlDictionaryReader reader, long text)
    {
        XElement? root = null;
        XElement? parent = null;
        var nodes = 0;

        void Count(string value)
        {
            text -= value.Length;
            if (++nodes > MaxNodes || text < 0)
            {
                throw new WireFormatException("a message is too large once read");
            }
        }

        while (reader.Read())
        {
            switch (reader.NodeType)
            {
                case XmlNodeType.Element:
                    if (root is not null && parent is null)
                    {
                        throw new WireFormatException("a message has two documents");
                    }

                    Count("");
                    var element = new XElement(XName.Get(reader.LocalName, reader.NamespaceURI));
                    var isEmpty = reader.IsEmptyElement;
                    while (reader.MoveToNextAttribute())
                    {
                        var value = reader.Value;
                        Count(value);
                        element.Add(new XAttribute(AttributeName(reader), value));
                    }

                    parent?.Add(element);
                    root ??= element;
                    parent = isEmpty ? parent : element;
                    break;
                case XmlNodeType.EndElement:
                    parent = parent?.Parent;
                    break;
                case XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace:
                    var content = reader.Value;
                    Count(content);
                    (parent ?? throw new WireFormatException("a message has text outside of its document"))
                        .Add(new XText(content));
                    break;
                case XmlNodeType.Comment or XmlNodeType.XmlDeclaration or XmlNodeType.None:
                    break;
                default:
                    throw new WireFormatException($"a message has a node of type {reader.NodeType}");
            }
        }

        return parent is null && root is not null ? root : throw new WireFormatException("a message has no whole document");
    }

    private static XName AttributeName(XmlDictionaryReader reader) =>
        reader.NamespaceURI != XNamespace.Xmlns.NamespaceName
            ? XName.Get(reader.LocalName, reader.NamespaceURI)
            : reader.Prefix.Length == 0
            ? "xmlns"
            : XNamespace.Xmlns + reader.LocalName;

    /// <summary>The strings that the other side sent during a session.</summary>
    public sealed class ReceivedStrings
    {
        /// <summary>What a string takes beside its characters.</summary>
        private const int Overhead = 32;

        private int _count;
        private int _free = 1 << 20;

        internal XmlBinaryReaderSession Session { get; } = new();

        /// <summary>Reads the table at the start of a message, and gives the document after it.</summary>
        internal ReadOnlyMemory<byte> Read(ReadOnlyMemory<byte> message)
        {
            var bytes = message.Span;
            var table = Take(ref bytes);
            while (!table.IsEmpty)
            {
                var value = Take(ref table);
                _free -= value.Length + Overhead;
                if (_free < 0)
                {
                    throw new WireFormatException("the session has too many strings");
                }

                Session.Add(_count++, StrictUtf8.GetString(value));
            }

            return message[^bytes.Length..];
        }

        private static ReadOnlySpan<byte> Take(ref ReadOnlySpan<byte> bytes)
        {
            if (!MessageFraming.TryReadSize(bytes, out var size, out var length) || size > bytes.Length - length)
            {
                throw new WireFormatException("a table of strings is cut short");
            }

            var value = bytes.Slice(length, size);
            bytes = bytes[(length + size)..];
            return value;
        }
    }
}
