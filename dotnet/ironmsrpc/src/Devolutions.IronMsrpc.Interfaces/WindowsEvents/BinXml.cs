using System.Globalization;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Interfaces.WindowsEvents;

/// <summary>
/// BinXml (MS-EVEN6 2.2.12 and 3.1.4.7): the binary form of the XML of events. A template is read once into a tree of
/// <see cref="Item"/>s, then instantiated with its values.
/// </summary>
internal sealed class BinXml
{
    /// <summary>Elements and templates within each other. The handling of the tree is recursive.</summary>
    private const int MaxDepth = 64;

    /// <summary>
    /// The characters of names and texts of an event, and its nodes: a template may use a value many times, and that value
    /// may be such a template.
    /// </summary>
    private const int MaxSize = 16 << 20;

    /// <summary>The bit that says that more follows.</summary>
    private const byte More = 0x40;

    private const byte Eof = 0x00;
    private const byte OpenStartElement = 0x01;
    private const byte CloseStartElement = 0x02;
    private const byte CloseEmptyElement = 0x03;
    private const byte EndElement = 0x04;
    private const byte ValueText = 0x05;
    private const byte AttributeToken = 0x06;
    private const byte CDataSection = 0x07;
    private const byte CharRef = 0x08;
    private const byte EntityRef = 0x09;
    private const byte PITarget = 0x0A;
    private const byte PIData = 0x0B;
    private const byte TemplateInstance = 0x0C;
    private const byte NormalSubstitution = 0x0D;
    private const byte OptionalSubstitution = 0x0E;
    private const byte FragmentHeader = 0x0F;

    private const byte NullType = 0x00;
    private const byte StringType = 0x01;
    private const byte SidType = 0x13;
    private const byte BinXmlType = 0x21;
    private const byte Array = 0x80;

    private static readonly UnicodeEncoding StrictUtf16 = new(false, false, throwOnInvalidBytes: true);

    private int _left = MaxSize;

    private BinXml()
    {
    }

    /// <summary>Reads the BinXml of an event. Processing instructions are left out.</summary>
    public static EventElement Decode(ReadOnlySpan<byte> bytes)
    {
        var elements = new BinXml().ReadFragment(bytes, 0);
        return elements.Count == 1 ? elements[0] : throw Invalid("a document has one root element");
    }

    /// <summary>A time of 100 ns units since 1601, which may be after the last <see cref="DateTime"/>.</summary>
    internal static string FileTime(ulong ticks)
    {
        var seconds = ticks / 10_000_000;

        // Years that start in March, from the one of 1600: a leap day is the last one.
        var days = (seconds / 86_400) + 306;
        var era = days / 146_097;
        var dayOfEra = days % 146_097;
        var yearOfEra = (dayOfEra - (dayOfEra / 1460) + (dayOfEra / 36_524) - (dayOfEra / 146_096)) / 365;
        var dayOfYear = dayOfEra - ((365 * yearOfEra) + (yearOfEra / 4) - (yearOfEra / 100));
        var shiftedMonth = ((5 * dayOfYear) + 2) / 153;
        var day = dayOfYear - (((153 * shiftedMonth) + 2) / 5) + 1;
        var month = shiftedMonth < 10 ? shiftedMonth + 3 : shiftedMonth - 9;
        var year = 1600 + (era * 400) + yearOfEra + (month <= 2 ? 1u : 0u);
        var time = seconds % 86_400;
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{year:0000}-{month:00}-{day:00}T{time / 3600:00}:{time / 60 % 60:00}:{time % 60:00}.{ticks % 10_000_000:0000000}Z");
    }

    private static WireFormatException Invalid(string reason) => new($"BinXml: {reason}");

    private static string ReadName(ref WireReader reader)
    {
        reader.Skip(2); // A hash.
        var bytes = reader.ReadBytes(reader.ReadUInt16LittleEndian() * 2);
        reader.Skip(2); // A NUL.
        string name;
        try
        {
            name = StrictUtf16.GetString(bytes);
        }
        catch (DecoderFallbackException e)
        {
            throw new WireFormatException("BinXml: a name that is not UTF-16", e);
        }

        // It is written into the XML as it is.
        foreach (var c in name)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c) || "<>&\"'/=\uFFFE\uFFFF".Contains(c))
            {
                throw Invalid("not a name of XML");
            }
        }

        return name.Length != 0 ? name : throw Invalid("an empty name");
    }

    private static string ReadCountedString(ref WireReader reader) =>
        String(reader.ReadBytes(reader.ReadUInt16LittleEndian() * 2));

    /// <summary>
    /// UTF-16 text without its terminator, if it has one. Events hold what programs wrote: it may be ill-formed.
    /// </summary>
    private static string String(ReadOnlySpan<byte> bytes) =>
        Encoding.Unicode.GetString(bytes[..(bytes.Length & ~1)]).TrimEnd('\0');

    /// <summary>The text, substitution or reference that a token starts; null for another token.</summary>
    private static Item? ReadCharData(int token, ref WireReader reader)
    {
        switch (token)
        {
            case ValueText:
                var type = reader.ReadByte();
                return type == StringType
                    ? new Item.Text(ReadCountedString(ref reader))
                    : throw Invalid($"text of type {type}");
            case CDataSection:
                return new Item.Text(ReadCountedString(ref reader));
            case CharRef:
                var c = (char)reader.ReadUInt16LittleEndian();
                return new Item.Text(char.IsSurrogate(c) ? "\uFFFD" : c.ToString());
            case EntityRef:
                var entity = ReadName(ref reader);
                return new Item.Text(entity switch
                {
                    "lt" => "<",
                    "gt" => ">",
                    "amp" => "&",
                    "quot" => "\"",
                    "apos" => "'",
                    _ => throw Invalid($"unknown entity {entity}"),
                });
            case NormalSubstitution or OptionalSubstitution:
                var id = reader.ReadUInt16LittleEndian();
                reader.Skip(1); // The value has its own type.
                return new Item.Substitution(id, token == OptionalSubstitution);
            default:
                return null;
        }
    }

    /// <summary>The element whose start token was read.</summary>
    private static Item.Element ReadElement(byte token, ref WireReader reader, bool isInTemplate, int depth)
    {
        if (depth > MaxDepth)
        {
            throw Invalid("elements too deep");
        }

        var dependency = isInTemplate ? reader.ReadUInt16LittleEndian() : ushort.MaxValue;
        reader.Skip(4); // The length of the element.
        var name = ReadName(ref reader);
        var attributes = new List<(string Name, List<Item> Value)>();
        if ((token & More) != 0)
        {
            reader.Skip(4); // The length of the attributes.
        }

        token = reader.ReadByte();
        while ((token & ~More) == AttributeToken)
        {
            var attribute = (Name: ReadName(ref reader), Value: new List<Item>());
            while (true)
            {
                token = reader.ReadByte();
                if (ReadCharData(token & ~More, ref reader) is not { } item)
                {
                    break;
                }

                attribute.Value.Add(item);
            }

            attributes.Add(attribute);
        }

        var children = new List<Item>();
        if (token == CloseStartElement)
        {
            ReadContent(ref reader, children, isInTemplate, depth);
        }
        else if (token != CloseEmptyElement)
        {
            throw Invalid($"token 0x{token:x} in a start tag");
        }

        return new Item.Element(dependency == ushort.MaxValue ? null : dependency, name, attributes, children);
    }

    private static void ReadContent(ref WireReader reader, List<Item> children, bool isInTemplate, int depth)
    {
        while (true)
        {
            var token = reader.ReadByte();
            switch (token & ~More)
            {
                case EndElement:
                    return;
                case OpenStartElement:
                    children.Add(ReadElement(token, ref reader, isInTemplate, depth + 1));
                    break;
                case PITarget:
                    SkipProcessingInstruction(ref reader);
                    break;
                case var other:
                    children.Add(ReadCharData(other, ref reader) ?? throw Invalid($"token 0x{token:x} in an element"));
                    break;
            }
        }
    }

    /// <summary>The one whose target token was read.</summary>
    private static void SkipProcessingInstruction(ref WireReader reader)
    {
        ReadName(ref reader);
        if (reader.ReadByte() != PIData)
        {
            throw Invalid("a processing instruction without data");
        }

        ReadCountedString(ref reader);
    }

    /// <summary>
    /// The start of an element, or of a template instance, after what may come before it. Null at the end.
    /// </summary>
    private static byte? NextElement(ref WireReader reader)
    {
        while (!reader.IsEmpty)
        {
            var token = reader.ReadByte();
            switch (token & ~More)
            {
                case Eof:
                    return null;
                case FragmentHeader:
                    var major = reader.ReadByte();
                    reader.Skip(2);
                    if (major != 1)
                    {
                        throw Invalid($"version {major}");
                    }

                    break;
                case PITarget:
                    SkipProcessingInstruction(ref reader);
                    break;
                case OpenStartElement or TemplateInstance:
                    return token;
                default:
                    throw Invalid($"token 0x{token:x} in a fragment");
            }
        }

        return null;
    }

    private static Value[] ReadValues(ref WireReader reader)
    {
        var count = reader.ReadUInt32LittleEndian();
        if (count > reader.Remaining / 4)
        {
            throw Invalid($"{count} values in {reader.Remaining} bytes");
        }

        var specification = new WireReader(reader.ReadBytes((int)count * 4));
        var values = new Value[count];
        foreach (ref var value in values.AsSpan())
        {
            var length = specification.ReadUInt16LittleEndian();
            var type = specification.ReadByte();
            specification.Skip(1);
            value = new Value(type, reader.ReadBytes(length).ToArray());
        }

        return values;
    }

    /// <summary>The items of an array of values.</summary>
    private static string[] Texts(int type, byte[] bytes)
    {
        int size;
        switch (type)
        {
            case StringType:
                // Each with its terminator, and what follows the last one.
                var items = Encoding.Unicode.GetString(bytes, 0, bytes.Length & ~1).Split('\0');
                return items[^1].Length == 0 ? items[..^1] : items;
            case 0x02:
                var texts = Encoding.Latin1.GetString(bytes).Split('\0');
                return texts.Length > 1 && texts[^1].Length == 0 ? texts[..^1] : texts;
            case SidType:
                var sids = new List<string>();
                var reader = new WireReader(bytes);
                while (!reader.IsEmpty)
                {
                    sids.Add(ReadSid(ref reader));
                }

                return [.. sids];
            case 0x03 or 0x04:
                size = 1;
                break;
            case 0x05 or 0x06:
                size = 2;
                break;
            case 0x07 or 0x08 or 0x0B or 0x0D or 0x14:
                size = 4;
                break;
            case 0x09 or 0x0A or 0x0C or 0x10 or 0x11 or 0x15:
                size = 8;
                break;
            case 0x0F or 0x12:
                size = 16;
                break;
            default:
                throw Invalid($"an array of type 0x{type:x}");
        }

        return [.. bytes.Chunk(size).Select(item => Text(type, item))];
    }

    private static string ReadSid(ref WireReader reader)
    {
        var text = new StringBuilder("S-").Append(reader.ReadByte());
        var count = reader.ReadByte();
        var authority = ((ulong)reader.ReadUInt16BigEndian() << 32) | reader.ReadUInt32BigEndian();
        text.Append('-').Append(authority);
        for (var i = 0; i < count; i++)
        {
            text.Append('-').Append(reader.ReadUInt32LittleEndian());
        }

        return text.ToString();
    }

    /// <summary>The XML text of a value.</summary>
    private static string Text(int type, byte[] bytes)
    {
        if (bytes.Length == 0)
        {
            return "";
        }

        var reader = new WireReader(bytes);
        var culture = CultureInfo.InvariantCulture;
        string text;
        switch (type)
        {
            case StringType:
                return String(bytes);
            case 0x02:
                // The code page of the server is not known.
                return Encoding.Latin1.GetString(bytes).TrimEnd('\0');
            case 0x03:
                text = ((sbyte)reader.ReadByte()).ToString(culture);
                break;
            case 0x04:
                text = reader.ReadByte().ToString(culture);
                break;
            case 0x05:
                text = reader.ReadInt16LittleEndian().ToString(culture);
                break;
            case 0x06:
                text = reader.ReadUInt16LittleEndian().ToString(culture);
                break;
            case 0x07:
                text = reader.ReadInt32LittleEndian().ToString(culture);
                break;
            case 0x08:
                text = reader.ReadUInt32LittleEndian().ToString(culture);
                break;
            case 0x09:
                text = reader.ReadInt64LittleEndian().ToString(culture);
                break;
            case 0x0A:
                text = reader.ReadUInt64LittleEndian().ToString(culture);
                break;
            case 0x0B:
                text = BitConverter.Int32BitsToSingle(reader.ReadInt32LittleEndian()).ToString(culture);
                break;
            case 0x0C:
                text = BitConverter.Int64BitsToDouble(reader.ReadInt64LittleEndian()).ToString(culture);
                break;
            case 0x0D:
                // MS-EVEN6 says one byte; Windows sends the four of a BOOL.
                return System.Array.Exists(bytes, b => b != 0) ? "true" : "false";
            case 0x0E:
                return Convert.ToHexString(bytes);
            case 0x0F:
                text = reader.ReadGuid().ToString("B");
                break;
            case 0x14:
            case 0x10 when bytes.Length == 4:
                text = $"0x{reader.ReadUInt32LittleEndian():x}";
                break;
            case 0x10 or 0x15:
                text = $"0x{reader.ReadUInt64LittleEndian():x}";
                break;
            case 0x11:
                text = FileTime(reader.ReadUInt64LittleEndian());
                break;
            case 0x12:
                var fields = new ushort[8];
                foreach (ref var field in fields.AsSpan())
                {
                    field = reader.ReadUInt16LittleEndian();
                }

                text = string.Create(
                    culture,
                    $"{fields[0]:0000}-{fields[1]:00}-{fields[3]:00}T{fields[4]:00}:{fields[5]:00}:{fields[6]:00}.{fields[7]:000}Z");
                break;
            case SidType:
                // It may have less than its length says.
                return ReadSid(ref reader);
            default:
                throw Invalid($"a value of type 0x{type:x}");
        }

        return reader.IsEmpty ? text : throw Invalid($"{bytes.Length} bytes for a value of type 0x{type:x}");
    }

    /// <summary>Each node takes memory besides its text.</summary>
    private void Spend(int size)
    {
        _left -= size + 16;
        if (_left < 0)
        {
            throw Invalid("the event is too large");
        }
    }

    /// <summary>The elements of a document, or of a value that is one.</summary>
    private List<EventElement> ReadFragment(ReadOnlySpan<byte> bytes, int depth)
    {
        if (depth > MaxDepth)
        {
            throw Invalid("templates too deep");
        }

        // A value may be read many times and give nothing.
        Spend(bytes.Length);
        var output = new List<EventElement>();
        var reader = new WireReader(bytes);
        while (NextElement(ref reader) is { } token)
        {
            if (token != TemplateInstance)
            {
                Instantiate(ReadElement(token, ref reader, isInTemplate: false, depth), [], depth, output);
                continue;
            }

            reader.Skip(1 + 16); // The identifier of the template.
            var length = reader.ReadUInt32LittleEndian();
            if (length > reader.Remaining)
            {
                throw Invalid($"a template of {length} bytes in {reader.Remaining}");
            }

            var template = new WireReader(reader.ReadBytes((int)length));
            var values = ReadValues(ref reader);
            if (NextElement(ref template) is not { } start || (start & ~More) != OpenStartElement)
            {
                throw Invalid("a template without an element");
            }

            Instantiate(ReadElement(start, ref template, isInTemplate: true, depth), values, depth, output);
        }

        return output;
    }

    private Substituted Substitute(ushort id, Value[] values, int depth)
    {
        if (id >= values.Length)
        {
            throw Invalid($"no value {id}");
        }

        var (type, bytes) = values[id];
        Spend(bytes.Length);
        return type switch
        {
            NullType => new Substituted.Null(),
            BinXmlType => new Substituted.Elements(ReadFragment(bytes, depth + 1)),
            >= Array => new Substituted.Texts(Texts(type & ~Array, bytes)),
            _ => new Substituted.Text(Text(type, bytes)),
        };
    }

    /// <summary>The text of an attribute; null when the attribute is left out.</summary>
    private string? Attribute(List<Item> items, Value[] values, int depth)
    {
        var output = new StringBuilder();
        foreach (var item in items)
        {
            if (item is Item.Text text)
            {
                output.Append(text.Value);
                continue;
            }

            var substitution = (Item.Substitution)item;
            switch (Substitute(substitution.Id, values, depth))
            {
                case Substituted.Null:
                    if (substitution.IsOptional)
                    {
                        return null;
                    }

                    break;
                case Substituted.Text value:
                    output.Append(value.Value);
                    break;
                case Substituted.Texts value:
                    output.AppendJoin(' ', value.Values);
                    break;
                default:
                    throw Invalid("an element in an attribute");
            }
        }

        return output.ToString();
    }

    /// <summary>
    /// Adds an element with its values: nothing when a value that it depends on is null, and one element for each item of
    /// an array that it holds.
    /// </summary>
    private void Instantiate(Item.Element definition, Value[] values, int depth, List<EventElement> output)
    {
        if (definition.Dependency is { } dependency
            && (dependency >= values.Length || values[dependency].Type == NullType))
        {
            return;
        }

        // What it is made of takes time, even where it gives nothing: here once, and its content for each item.
        Spend(definition.Children.Count + definition.Attributes.Sum(a => 1 + a.Value.Count));
        var repeated = 1;
        var content = new Substituted?[definition.Children.Count];
        for (var i = 0; i < content.Length; i++)
        {
            if (definition.Children[i] is Item.Substitution substitution)
            {
                content[i] = Substitute(substitution.Id, values, depth);
                if (content[i] is Substituted.Null && substitution.IsOptional)
                {
                    return;
                }

                repeated = Math.Max(repeated, (content[i] as Substituted.Texts)?.Values.Length ?? 1);
            }
        }

        var attributes = new List<KeyValuePair<string, string>>();
        var size = definition.Name.Length + content.Length;
        foreach (var (name, items) in definition.Attributes)
        {
            if (Attribute(items, values, depth) is { } value)
            {
                attributes.Add(new(name, value));
                size += name.Length + value.Length + 16;
            }
        }

        for (var index = 0; index < repeated; index++)
        {
            Spend(size);
            var nodes = new List<EventNode>();
            for (var i = 0; i < content.Length; i++)
            {
                AddNodes(definition.Children[i], content[i], index);
            }

            output.Add(new EventElement(definition.Name, attributes, nodes));

            void AddNodes(Item item, Substituted? value, int occurrence)
            {
                switch (item, value)
                {
                    case (Item.Element child, _):
                        var elements = new List<EventElement>();
                        Instantiate(child, values, depth + 1, elements);
                        nodes.AddRange(elements.Select(e => new EventNode(e, null)));
                        break;

                    // Its size is already counted, and it is not one of an array: once.
                    case (_, Substituted.Elements embedded):
                        if (occurrence == 0)
                        {
                            nodes.AddRange(embedded.Values.Select(e => new EventNode(e, null)));
                        }

                        break;
                    case (Item.Text text, _):
                        AddText(text.Value);
                        break;
                    case (_, Substituted.Text text):
                        AddText(text.Value);
                        break;
                    case (_, Substituted.Texts texts):
                        AddText(occurrence < texts.Values.Length ? texts.Values[occurrence] : "");
                        break;
                }
            }

            void AddText(string text)
            {
                if (text.Length != 0)
                {
                    Spend(text.Length);
                    nodes.Add(new EventNode(null, text));
                }
            }
        }
    }

    /// <summary>What an element holds as it is encoded.</summary>
    private abstract record Item
    {
        private Item()
        {
        }

        /// <param name="Dependency">The value without which the element is left out.</param>
        /// <param name="Name">The name.</param>
        /// <param name="Attributes">The attributes: texts and substitutions.</param>
        /// <param name="Children">The content.</param>
        public sealed record Element(
            ushort? Dependency, string Name, List<(string Name, List<Item> Value)> Attributes, List<Item> Children)
            : Item;

        public sealed record Text(string Value) : Item;

        public sealed record Substitution(ushort Id, bool IsOptional) : Item;
    }

    /// <summary>The value of a substitution.</summary>
    private abstract record Substituted
    {
        private Substituted()
        {
        }

        public sealed record Null : Substituted;

        public sealed record Text(string Value) : Substituted;

        public sealed record Texts(string[] Values) : Substituted;

        public sealed record Elements(List<EventElement> Values) : Substituted;
    }

    private readonly record struct Value(byte Type, byte[] Bytes);
}
