using System.Globalization;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Devolutions.IronPosh.Psrp;

/// <summary>Reads CLIXML (MS-PSRP 2.2.5). Everything wrong in it is a <see cref="PsrpException"/>.</summary>
public static class ClixmlReader
{
    /// <summary>How deep objects may be inside one another, in one document.</summary>
    public const int MaxDepth = 100;

    /// <summary>
    /// How many elements and attributes a document has at most, unless told otherwise. Each takes a hundred bytes of memory
    /// or more, and four in a message.
    /// </summary>
    public const int DefaultMaxElements = 10_000_000;

    /// <summary>
    /// As deep as elements get with <see cref="MaxDepth"/> objects: each may have a property list or a dictionary entry
    /// around it.
    /// </summary>
    private const int MaxElementDepth = (MaxDepth * 3) + 3;

    /// <summary>How many properties and items objects may take over, in all, from others that they wrap.</summary>
    private const int MaxCopied = 1_000_000;

    private const NumberStyles Integer = NumberStyles.AllowLeadingSign;

    /// <summary>Reads the value of a message, in UTF-8.</summary>
    /// <param name="utf8">The element.</param>
    /// <param name="key">
    /// The session key; without it, secure strings stay encrypted (<see cref="PsSecureString.IsEncrypted"/>).
    /// </param>
    /// <param name="maxElements">The most elements and attributes, together.</param>
    /// <exception cref="PsrpException">The data is not CLIXML, or a secure string has another key.</exception>
    public static PsValue Read(ReadOnlyMemory<byte> utf8, SessionKey? key = null, int maxElements = DefaultMaxElements)
    {
        string text;
        try
        {
            // UTF-8, whatever a declaration says. Some peers start with a byte order mark.
            var bytes = utf8.Span;
            text = new UTF8Encoding(false, throwOnInvalidBytes: true)
                .GetString(bytes.StartsWith(Encoding.UTF8.Preamble) ? bytes[Encoding.UTF8.Preamble.Length..] : bytes);
        }
        catch (DecoderFallbackException e)
        {
            throw new PsrpException("the CLIXML is not in UTF-8", e);
        }

        return Read(text, key, maxElements);
    }

    /// <inheritdoc cref="Read(ReadOnlyMemory{byte}, SessionKey, int)"/>
    public static PsValue Read(string text, SessionKey? key = null, int maxElements = DefaultMaxElements) =>
        new Reader(key).ReadValue(Parse(text, maxElements), 0);

    /// <summary>
    /// Reads a whole document, as <c>Export-Clixml</c> and the redirected streams of <c>powershell.exe</c> have them: an
    /// <c>Objs</c> element, with the values in it. A line <c>#&lt; CLIXML</c> before it is skipped.
    /// </summary>
    /// <exception cref="PsrpException">The text is not CLIXML.</exception>
    public static IReadOnlyList<PsValue> ReadDocument(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var root = Parse(text.StartsWith("#< CLIXML", StringComparison.Ordinal) ? text["#< CLIXML".Length..].TrimStart() : text, DefaultMaxElements);
        if (root.Name.LocalName != "Objs")
        {
            throw new PsrpException("the CLIXML document has no Objs element");
        }

        var reader = new Reader(null);
        return [.. root.Elements().Select(e => reader.ReadValue(e, 0))];
    }

    private static XElement Parse(string text, int maxElements)
    {
        ArgumentNullException.ThrowIfNull(text);
        try
        {
            using var reader = XmlReader.Create(new StringReader(text), new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,

                // PowerShell writes some characters that XML 1.0 does not allow, as references.
                CheckCharacters = false,
            });
            using var bounded = new BoundedReader(reader, MaxElementDepth, maxElements);
            return XElement.Load(bounded, LoadOptions.PreserveWhitespace);
        }
        catch (XmlException e)
        {
            throw new PsrpException($"the CLIXML is not well-formed: {e.Message}", e);
        }
    }

    private static string Text(XElement element) => element.HasElements
        ? throw new PsrpException($"the CLIXML element {element.Name.LocalName} has elements in it")
        : element.Value;

    private sealed class Reader(SessionKey? key)
    {
        private readonly Dictionary<string, PsObject> _objects = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string[]> _types = new(StringComparer.Ordinal);
        private int _copied;

        public PsValue ReadValue(XElement element, int depth)
        {
            var name = element.Name.LocalName;
            switch (name)
            {
                case "Obj":
                    return ReadObject(element, depth);
                case "Ref":
                    return Referred(element);
                default:
                    return TryReadPrimitive(element) ?? throw new PsrpException($"unknown CLIXML element {name}");
            }
        }

        private PsObject ReadObject(XElement element, int depth)
        {
            // What the object is comes from its content, which may refer to the object itself.
            var result = NewObject(element);
            Fill(result, element, depth);
            return result;
        }

        private static XElement? Content(XElement element) => element.Elements().FirstOrDefault(e =>
            e.Name.LocalName == "DCT" || ClixmlElements.Collection(e.Name.LocalName) is not null);

        /// <summary>An empty object of the kind of the element, or of the one it wraps.</summary>
        private PsObject NewObject(XElement element)
        {
            var current = element;
            while (current is not null)
            {
                if (Content(current) is { } content)
                {
                    return ClixmlElements.Collection(content.Name.LocalName) is { } kind
                        ? new PsCollection { Kind = kind }
                        : new PsDictionary();
                }

                var wrapped = current.Elements().FirstOrDefault(e => e.Name.LocalName is "Obj" or "Ref");
                if (wrapped?.Name.LocalName == "Ref")
                {
                    return Referred(wrapped) switch
                    {
                        PsCollection c => new PsCollection { Kind = c.Kind },
                        PsDictionary => new PsDictionary(),
                        _ => new PsObject(),
                    };
                }

                current = wrapped;
            }

            return new PsObject();
        }

        private PsObject Referred(XElement element)
        {
            var number = Number(element);
            return _objects.TryGetValue(number, out var o)
                ? o
                : throw new PsrpException($"the CLIXML refers to an object {number} that is not there");
        }

        private void Fill(PsObject result, XElement element, int depth)
        {
            if (depth >= MaxDepth)
            {
                throw new PsrpException($"the CLIXML has more than {MaxDepth} objects inside one another");
            }

            var content = Content(element);
            if (element.Attribute("RefId") is { } id)
            {
                _objects[id.Value] = result;
            }

            foreach (var child in element.Elements())
            {
                switch (child.Name.LocalName)
                {
                    case "TN":
                        SetTypes(result, ReadTypeNames(child));
                        break;
                    case "TNRef":
                        var number = Number(child);
                        SetTypes(result, _types.TryGetValue(number, out var names)
                            ? names
                            : throw new PsrpException($"the CLIXML refers to a type {number} that is not there"));
                        break;
                    case "ToString":
                        result.DisplayText ??= ClixmlText.Decode(Text(child));
                        break;
                    case "Props":
                        ReadProperties(child, result, areAdapted: true, depth);
                        break;
                    case "MS":
                        ReadProperties(child, result, areAdapted: false, depth);
                        break;
                    case "Obj":
                        // PowerShell wraps some objects in another one, which has its properties and more. They are one here.
                        Fill(result, child, depth + 1);
                        break;
                    case "Ref":
                        Copy(Referred(child), result);
                        break;
                    default:
                        if (child == content)
                        {
                            ReadContent(child, result, depth);
                        }
                        else if (TryReadPrimitive(child) is { } value)
                        {
                            result.BaseValue ??= value;
                        }

                        // An element that is not known is no reason to lose the rest.
                        break;
                }
            }
        }

        /// <summary>What is outside comes first, and wins.</summary>
        private static void SetTypes(PsObject result, IReadOnlyList<string> names)
        {
            if (result.TypeNames.Count == 0)
            {
                result.TypeNames = names;
            }
        }

        /// <summary>Gives an object what the one that it wraps has.</summary>
        private void Copy(PsObject from, PsObject to)
        {
            if (from == to)
            {
                return;
            }

            // A short element can stand for many values, and there can be many such elements.
            _copied += from.Properties.Count + ((from as PsCollection)?.Count ?? 0) + ((from as PsDictionary)?.Count ?? 0);
            if (_copied > MaxCopied)
            {
                throw new PsrpException("the CLIXML wraps the same objects too often");
            }

            SetTypes(to, from.TypeNames);
            to.DisplayText ??= from.DisplayText;
            to.BaseValue ??= from.BaseValue;
            foreach (var property in from.Properties)
            {
                to.Properties.Set(property);
            }

            if (from is PsCollection items && to is PsCollection collection)
            {
                foreach (var item in items)
                {
                    collection.Add(item);
                }
            }
            else if (from is PsDictionary entries && to is PsDictionary dictionary)
            {
                foreach (var (key, value) in entries)
                {
                    dictionary.Set(key, value);
                }
            }
        }

        private void ReadContent(XElement element, PsObject result, int depth)
        {
            if (element.Name.LocalName == "DCT" != result is PsDictionary)
            {
                throw new PsrpException("an object of the CLIXML wraps one of another kind");
            }

            if (result is PsCollection collection)
            {
                foreach (var item in element.Elements())
                {
                    collection.Add(ReadValue(item, depth + 1));
                }

                return;
            }

            var dictionary = (PsDictionary)result;
            foreach (var entry in element.Elements().Where(e => e.Name.LocalName == "En"))
            {
                PsValue? entryKey = null;
                PsValue? entryValue = null;
                foreach (var part in entry.Elements())
                {
                    switch (part.Attribute("N")?.Value)
                    {
                        case "Key":
                            entryKey = ReadValue(part, depth + 1);
                            break;
                        case "Value":
                            entryValue = ReadValue(part, depth + 1);
                            break;
                    }
                }

                if (entryKey is null || entryValue is null)
                {
                    throw new PsrpException("a dictionary entry of the CLIXML has no key or no value");
                }

                dictionary.Set(entryKey, entryValue);
            }
        }

        private void ReadProperties(XElement element, PsObject result, bool areAdapted, int depth)
        {
            foreach (var child in element.Elements())
            {
                var name = ClixmlText.Decode(child.Attribute("N")?.Value ?? "");
                result.Properties.Set(new PsProperty(name, ReadValue(child, depth + 1), areAdapted));
            }
        }

        private string[] ReadTypeNames(XElement element)
        {
            var names = element.Elements().Where(e => e.Name.LocalName == "T").Select(e => ClixmlText.Decode(Text(e)))
                .ToArray();
            if (element.Attribute("RefId") is { } id)
            {
                _types[id.Value] = names;
            }

            return names;
        }

        private static string Number(XElement element) => element.Attribute("RefId")?.Value
            ?? throw new PsrpException($"the CLIXML element {element.Name.LocalName} has no RefId");

        /// <summary>Null when the element is not a primitive.</summary>
        private PsValue? TryReadPrimitive(XElement element)
        {
            var name = element.Name.LocalName;
            if (name == "SS")
            {
                var bytes = ReadBase64(element);
                return key is null ? PsSecureString.FromCipherText(bytes) : key.Decrypt(bytes);
            }

            if (ClixmlElements.Primitive(name) is not { } kind)
            {
                return null;
            }

            switch (kind)
            {
                case PsPrimitiveKind.Null:
                    return PsValue.Null;
                case PsPrimitiveKind.String or PsPrimitiveKind.ScriptBlock or PsPrimitiveKind.Uri or PsPrimitiveKind.Xml:
                    return new PsPrimitive(kind, ClixmlText.Decode(Text(element)));
                case PsPrimitiveKind.Bytes:
                    return ReadBase64(element);
            }

            var text = Text(element).Trim();
            var culture = CultureInfo.InvariantCulture;
            object? value = kind switch
            {
                PsPrimitiveKind.Boolean => text switch
                {
                    "true" or "1" => true,
                    "false" or "0" => false,
                    _ => null,
                },
                PsPrimitiveKind.Char => ushort.TryParse(text, Integer, culture, out var v) ? (char)v : null,
                PsPrimitiveKind.Byte => byte.TryParse(text, Integer, culture, out var v) ? v : null,
                PsPrimitiveKind.SByte => sbyte.TryParse(text, Integer, culture, out var v) ? v : null,
                PsPrimitiveKind.UInt16 => ushort.TryParse(text, Integer, culture, out var v) ? v : null,
                PsPrimitiveKind.Int16 => short.TryParse(text, Integer, culture, out var v) ? v : null,
                PsPrimitiveKind.UInt32 => uint.TryParse(text, Integer, culture, out var v) ? v : null,
                PsPrimitiveKind.Int32 => int.TryParse(text, Integer, culture, out var v) ? v : null,
                PsPrimitiveKind.UInt64 => ulong.TryParse(text, Integer, culture, out var v) ? v : null,
                PsPrimitiveKind.Int64 => long.TryParse(text, Integer, culture, out var v) ? v : null,
                _ => text,
            };
            return value is null
                ? throw new PsrpException($"the CLIXML element {name} has no valid value")
                : new PsPrimitive(kind, value);
        }

        private static byte[] ReadBase64(XElement element)
        {
            try
            {
                return Convert.FromBase64String(Text(element));
            }
            catch (FormatException e)
            {
                throw new PsrpException($"the CLIXML element {element.Name.LocalName} is not in base64", e);
            }
        }
    }

    /// <summary>Stops at elements too deep, and at too many, before a tree is made of them.</summary>
    private sealed class BoundedReader(XmlReader inner, int maxDepth, int maxElements) : XmlReader
    {
        private long _count;

        public override bool Read()
        {
            if (!inner.Read())
            {
                return false;
            }

            if (inner.Depth > maxDepth)
            {
                throw new PsrpException("the elements of the CLIXML are too deep inside one another");
            }

            if (inner.NodeType == XmlNodeType.Element && (_count += 1 + inner.AttributeCount) > maxElements)
            {
                throw new PsrpException($"the CLIXML has more than {maxElements} elements and attributes");
            }

            return true;
        }

        public override int AttributeCount => inner.AttributeCount;

        public override string BaseURI => inner.BaseURI;

        public override int Depth => inner.Depth;

        public override bool EOF => inner.EOF;

        public override bool IsEmptyElement => inner.IsEmptyElement;

        public override string LocalName => inner.LocalName;

        public override string NamespaceURI => inner.NamespaceURI;

        public override XmlNameTable NameTable => inner.NameTable;

        public override XmlNodeType NodeType => inner.NodeType;

        public override string Prefix => inner.Prefix;

        public override ReadState ReadState => inner.ReadState;

        public override string Value => inner.Value;

        public override string GetAttribute(int i) => inner.GetAttribute(i);

        public override string? GetAttribute(string name) => inner.GetAttribute(name);

        public override string? GetAttribute(string name, string? namespaceURI) => inner.GetAttribute(name, namespaceURI);

        public override string? LookupNamespace(string prefix) => inner.LookupNamespace(prefix);

        public override bool MoveToAttribute(string name) => inner.MoveToAttribute(name);

        public override bool MoveToAttribute(string name, string? ns) => inner.MoveToAttribute(name, ns);

        public override bool MoveToElement() => inner.MoveToElement();

        public override bool MoveToFirstAttribute() => inner.MoveToFirstAttribute();

        public override bool MoveToNextAttribute() => inner.MoveToNextAttribute();

        public override bool ReadAttributeValue() => inner.ReadAttributeValue();

        public override void ResolveEntity() => inner.ResolveEntity();
    }
}
