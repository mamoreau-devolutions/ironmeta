using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.Wmio;

/// <summary><c>ObjectFlags</c> ([MS-WMIO] 2.2.6). Unknown bits are kept.</summary>
[Flags]
public enum ObjectFlags : byte
{
    None = 0,

    /// <summary>The object is a class (<c>ClassType</c>).</summary>
    Class = 0x01,

    /// <summary>The object is an instance (<c>InstanceType</c>).</summary>
    Instance = 0x02,

    /// <summary>A Decoration follows.</summary>
    Decorated = 0x04,

    /// <summary>The class is the prototype of the result object of a query.</summary>
    Prototype = 0x10,

    /// <summary>Key properties of the class are missing from the prototype.</summary>
    KeysMissing = 0x40,
}

/// <summary>The origin of an object ([MS-WMIO] 2.2.7 Decoration).</summary>
public sealed class Decoration : IEquatable<Decoration>
{
    /// <summary><c>DecServerName</c>.</summary>
    public string Server { get; set; } = "";

    /// <summary><c>DecNamespaceName</c>, such as <c>ROOT\cimv2</c>.</summary>
    public string Namespace { get; set; } = "";

    public Decoration Clone() => new() { Server = Server, Namespace = Namespace };

    public bool Equals(Decoration? other) => other is not null && Server == other.Server && Namespace == other.Namespace;

    public override bool Equals(object? obj) => Equals(obj as Decoration);

    public override int GetHashCode() => HashCode.Combine(Server, Namespace);

    public override string ToString() => $"Decoration {{ Server = {Server}, Namespace = {Namespace} }}";

    internal static Decoration Decode(ref ReadCursor src)
    {
        var server = EncodedString.Read(ref src);
        var ns = EncodedString.Read(ref src);
        return new Decoration { Server = server, Namespace = ns };
    }

    internal void Encode(WireWriter dst)
    {
        EncodedString.Write(dst, Server);
        EncodedString.Write(dst, Namespace);
    }
}

/// <summary>The class or instance of an object block ([MS-WMIO] 2.2.10 Encoding): a <see cref="ClassType"/> or an <see cref="InstanceType"/>.</summary>
public abstract class Encoding
{
    private protected Encoding()
    {
    }

    internal abstract Encoding CloneEncoding();
}

/// <summary>
/// A class encoding: the parent class, then the class itself ([MS-WMIO] 2.2.11 ClassType). The parent part of a class
/// without superclass is empty (a default <see cref="ClassAndMethods"/>).
/// </summary>
public sealed class ClassType : Encoding, IEquatable<ClassType>
{
    public ClassAndMethods Parent { get; set; } = new();

    public ClassAndMethods Current { get; set; } = new();

    /// <summary>The name of the class.</summary>
    public string? Name => Current.Class.Name;

    /// <summary>Finds a method of the class by name, case-insensitively (ASCII).</summary>
    public Method? Method(string name) => Current.Methods.Find(m => Wire.AsciiEqualsIgnoreCase(m.Name, name));

    /// <summary>
    /// A new instance of the class, every property holding the default value of the class (what
    /// <c>IWbemClassObject::SpawnInstance</c> does).
    /// </summary>
    public InstanceType SpawnInstance() => InstanceType.OfClass(Current.Class.Clone());

    /// <summary>A deep copy.</summary>
    public ClassType Clone() => new() { Parent = Parent.Clone(), Current = Current.Clone() };

    internal override Encoding CloneEncoding() => Clone();

    public bool Equals(ClassType? other) => other is not null && Parent.Equals(other.Parent) && Current.Equals(other.Current);

    public override bool Equals(object? obj) => Equals(obj as ClassType);

    public override int GetHashCode() => Current.GetHashCode();

    public override string ToString() => $"ClassType {{ Name = {Name} }}";
}

/// <summary>A property that cannot be set: unknown, or a value of another type.</summary>
public abstract class PropertyException : ArgumentException
{
    private protected PropertyException(string message)
        : base(message)
    {
    }
}

/// <summary>The class has no such property.</summary>
public sealed class UnknownPropertyException : PropertyException
{
    public UnknownPropertyException(string className, string property)
        : base($"{className} has no property {property}")
    {
        ClassName = className;
        Property = property;
    }

    public string ClassName { get; }

    public string Property { get; }
}

/// <summary>The value is of another type than the property and cannot be converted to it.</summary>
public sealed class PropertyTypeException : PropertyException
{
    public PropertyTypeException(string property, CimType expected, CimValue value)
        : base($"property {property} is of type {expected}, not {value}")
    {
        Property = property;
        Expected = expected;
        Value = value;
    }

    public string Property { get; }

    public CimType Expected { get; }

    public CimValue Value { get; }
}

/// <summary>An instance encoding: its class part, then its values ([MS-WMIO] 2.2.53 InstanceType).</summary>
public sealed partial class InstanceType : Encoding, IEquatable<InstanceType>
{
    /// <summary><c>CurrentClass</c>, without methods.</summary>
    public ClassPart Class { get; set; } = new();

    public InstancePart Instance { get; set; } = new();

    /// <summary>A new instance of <paramref name="classPart"/>, every property holding the default value of the class.</summary>
    public static InstanceType OfClass(ClassPart classPart) => new()
    {
        Class = classPart,
        Instance = new InstancePart
        {
            ClassName = classPart.Name ?? "",
            Values = classPart.Properties.ConvertAll(_ => InstanceProperty.DefaultValue()),
        },
    };

    /// <summary>The properties of the instance, in property order, with their effective values (as <see cref="Get"/>).</summary>
    public IEnumerable<(string Name, CimValue? Value)> Properties() =>
        Class.Properties.Select((property, index) => (property.Name, ValueAt(index)));

    /// <summary>The name of the class of the instance.</summary>
    public string ClassName => Instance.ClassName;

    /// <summary>
    /// Sets the property <paramref name="name"/> to <paramref name="value"/>. A <c>String</c> is accepted for a date-time
    /// or reference property, and integers are converted to the integer type of the property when they fit.
    /// </summary>
    /// <exception cref="UnknownPropertyException">The class has no such property.</exception>
    /// <exception cref="PropertyTypeException">The value cannot be converted to the type of the property.</exception>
    public void Set(string name, CimValue value)
    {
        var index = Class.Position(name) ?? throw new UnknownPropertyException(Instance.ClassName, name);
        var property = Class.Properties[index];
        if (!value.TryConform(property.CimType, out var conformed))
        {
            throw new PropertyTypeException(property.Name, property.CimType, value);
        }

        Instance.Values[index] = InstanceProperty.FromValue(conformed);
    }

    /// <summary>Sets the property <paramref name="name"/> to NULL.</summary>
    /// <exception cref="UnknownPropertyException">The class has no such property.</exception>
    public void SetNull(string name)
    {
        var index = Class.Position(name) ?? throw new UnknownPropertyException(Instance.ClassName, name);
        Instance.Values[index] = InstanceProperty.Null();
    }

    /// <summary>
    /// The effective value of the property <paramref name="name"/>: the class default for a property flagged
    /// <see cref="NdFlags.Default"/>, <c>null</c> for a NULL or unknown property.
    /// </summary>
    public CimValue? Get(string name) => Class.Position(name) is { } index ? ValueAt(index) : null;

    private CimValue? ValueAt(int index)
    {
        if (index >= Instance.Values.Count)
        {
            return null;
        }

        var slot = Instance.Values[index];
        if (slot.Nd.HasFlag(NdFlags.Null))
        {
            return null;
        }

        return slot.Nd.HasFlag(NdFlags.Default) ? Class.Properties[index].Default : slot.Value;
    }

    /// <summary>A deep copy.</summary>
    public InstanceType Clone() => new() { Class = Class.Clone(), Instance = Instance.Clone() };

    internal override Encoding CloneEncoding() => Clone();

    public bool Equals(InstanceType? other) => other is not null && Class.Equals(other.Class) && Instance.Equals(other.Instance);

    public override bool Equals(object? obj) => Equals(obj as InstanceType);

    public override int GetHashCode() => Instance.GetHashCode();

    public override string ToString() => $"InstanceType {{ ClassName = {ClassName} }}";
}

/// <summary>
/// An encoded class or instance ([MS-WMIO] 2.2.5 ObjectBlock), also the content of <c>EncodingUnitObjectBlock</c>
/// ([MS-WMIO] 2.2.2).
/// </summary>
public sealed class ObjectBlock : IEquatable<ObjectBlock>
{
    private const string Ctx = "ObjectBlock";

    /// <summary>Maximum nesting of embedded objects (object values and method signatures) accepted by the decoder.</summary>
    public const int MaxDepth = 16;

    public ObjectBlock(ObjectFlags flags, Decoration? decoration, Encoding encoding)
    {
        Flags = flags;
        Decoration = decoration;
        Encoding = encoding;
    }

    /// <summary>
    /// The <c>ObjectFlags</c>. The encoder sets <see cref="ObjectFlags.Class"/>, <see cref="ObjectFlags.Instance"/> and
    /// <see cref="ObjectFlags.Decorated"/> from <see cref="Encoding"/> and <see cref="Decoration"/>, and keeps the other bits.
    /// </summary>
    public ObjectFlags Flags { get; set; }

    public Decoration? Decoration { get; set; }

    public Encoding Encoding { get; set; }

    /// <summary>An undecorated class.</summary>
    public static ObjectBlock Class(ClassType classType) => new(ObjectFlags.Class, null, classType);

    /// <summary>An undecorated instance.</summary>
    public static ObjectBlock Instance(InstanceType instance) => new(ObjectFlags.Instance, null, instance);

    public ClassType? AsClass() => Encoding as ClassType;

    public InstanceType? AsInstance() => Encoding as InstanceType;

    /// <summary>
    /// Drops the original encodings of the class parts of this object and of its method signatures, so that the encoder
    /// re-encodes them (see <see cref="ClassPart.Encoded"/>).
    /// </summary>
    public void ClearEncodings()
    {
        static void ClearMethods(ClassAndMethods part)
        {
            part.Class.Encoded = null;
            foreach (var method in part.Methods)
            {
                method.Input?.ClearEncodings();
                method.Output?.ClearEncodings();
            }
        }

        switch (Encoding)
        {
            case ClassType classType:
                ClearMethods(classType.Parent);
                ClearMethods(classType.Current);
                break;
            case InstanceType instance:
                instance.Class.Encoded = null;
                break;
        }
    }

    /// <summary>A deep copy.</summary>
    public ObjectBlock Clone() => new(Flags, Decoration?.Clone(), Encoding.CloneEncoding());

    public bool Equals(ObjectBlock? other) =>
        other is not null && Flags == other.Flags && Equals(Decoration, other.Decoration) && Encoding.Equals(other.Encoding);

    public override bool Equals(object? obj) => Equals(obj as ObjectBlock);

    public override int GetHashCode() => HashCode.Combine(Flags, Encoding);

    public override string ToString() => $"ObjectBlock {{ Flags = {Flags}, Encoding = {Encoding} }}";

    /// <summary>Decodes an ObjectBlock from <paramref name="src"/>, advancing it past the object.</summary>
    /// <exception cref="DecodeException">The bytes are not a valid object.</exception>
    public static ObjectBlock Decode(ref WireReader src) => Decode(ref src, null);

    internal static ObjectBlock Decode(ref WireReader src, DecodeBudget? page)
    {
        var cursor = new ReadCursor(src.RemainingSpan);
        var value = DecodeDepth(ref cursor, 0, new DecodeBudget(page));
        src.Skip(cursor.Position);
        return value;
    }

    /// <summary>Decodes an ObjectBlock that spans all of <paramref name="bytes"/>.</summary>
    /// <exception cref="DecodeException">The bytes are not a valid object, or bytes follow it.</exception>
    public static ObjectBlock DecodeExact(ReadOnlySpan<byte> bytes)
    {
        var cursor = new ReadCursor(bytes);
        var value = DecodeDepth(ref cursor, 0, new DecodeBudget());
        EnsureEnd(cursor);
        return value;
    }

    internal static void EnsureEnd(ReadCursor cursor)
    {
        if (!cursor.IsEmpty)
        {
            throw DecodeException.InvalidField("decode_exact", "trailing data", "unexpected trailing bytes");
        }
    }

    internal static ObjectBlock DecodeDepth(ref ReadCursor src, int depth, DecodeBudget budget)
    {
        if (depth > MaxDepth)
        {
            throw DecodeException.Unsupported(Ctx, $"objects nested deeper than {MaxDepth} levels");
        }

        var flags = (ObjectFlags)src.ReadByte();
        var decoration = flags.HasFlag(ObjectFlags.Decorated) ? Decoration.Decode(ref src) : null;
        Encoding encoding;
        switch (flags.HasFlag(ObjectFlags.Class), flags.HasFlag(ObjectFlags.Instance))
        {
            case (true, false):
                var parent = ClassAndMethods.Decode(ref src, depth, budget);
                var current = ClassAndMethods.Decode(ref src, depth, budget);
                encoding = new ClassType { Parent = parent, Current = current };
                break;
            case (false, true):
                var classPart = ClassPart.DecodeWithLayout(ref src, depth, budget, out var layout);
                var instance = InstancePart.Decode(ref src, classPart, layout, depth, budget);
                encoding = new InstanceType { Class = classPart, Instance = instance };
                break;
            default:
                throw DecodeException.InvalidField(
                    Ctx, "ObjectFlags", $"0x{(byte)flags:x2} is neither a class nor an instance");
        }

        return new ObjectBlock(flags, decoration, encoding);
    }

    /// <summary>
    /// Decodes an <c>ObjectEncodingLength</c> followed by an ObjectBlock, as embedded in a heap. Octets after the object,
    /// within its length, are ignored.
    /// </summary>
    internal static ObjectBlock DecodeEmbedded(ref ReadCursor src, int depth, DecodeBudget budget)
    {
        long length = src.ReadUInt32();
        // Heap references can share one embedded object, at every level of nesting.
        budget.Spend(Ctx, length);
        var body = src.Split(length);
        return DecodeDepth(ref body, depth + 1, budget);
    }

    /// <summary>Appends the encoding of the object to <paramref name="dst"/>.</summary>
    /// <exception cref="EncodeException">The object is inconsistent.</exception>
    public void Encode(WireWriter dst)
    {
        var kind = Encoding is ClassType ? ObjectFlags.Class : ObjectFlags.Instance;
        var flags = (Flags & ~(ObjectFlags.Class | ObjectFlags.Instance | ObjectFlags.Decorated)) | kind;
        if (Decoration is not null)
        {
            flags |= ObjectFlags.Decorated;
        }

        dst.WriteByte((byte)flags);
        Decoration?.Encode(dst);
        switch (Encoding)
        {
            case ClassType classType:
                classType.Parent.Encode(dst);
                classType.Current.Encode(dst);
                break;
            case InstanceType instance:
                instance.Class.Encode(dst);
                instance.Instance.Encode(instance.Class, dst);
                break;
        }
    }

    /// <summary>The encoding of the object.</summary>
    /// <exception cref="EncodeException">The object is inconsistent.</exception>
    public byte[] Encode()
    {
        var dst = new WireWriter();
        Encode(dst);
        return dst.ToArray();
    }
}

/// <summary>A signed and length-prefixed object ([MS-WMIO] 2.2.1 EncodingUnit).</summary>
public sealed class EncodingUnit : IEquatable<EncodingUnit>
{
    private const string Ctx = "EncodingUnit";

    /// <summary><c>Signature</c> of an EncodingUnit ([MS-WMIO] 2.2.77).</summary>
    public const uint Signature = 0x1234_5678;

    public EncodingUnit(ObjectBlock obj)
    {
        Object = obj;
    }

    public ObjectBlock Object { get; set; }

    public static implicit operator EncodingUnit(ObjectBlock obj) => new(obj);

    public static implicit operator EncodingUnit(InstanceType instance) => new(ObjectBlock.Instance(instance));

    public bool Equals(EncodingUnit? other) => other is not null && Object.Equals(other.Object);

    public override bool Equals(object? obj) => Equals(obj as EncodingUnit);

    public override int GetHashCode() => Object.GetHashCode();

    public override string ToString() => $"EncodingUnit {{ Object = {Object} }}";

    /// <summary>Decodes an EncodingUnit; octets after the object block, within <c>ObjectEncodingLength</c>, are ignored.</summary>
    /// <exception cref="DecodeException">The bytes are not a valid encoding unit.</exception>
    public static EncodingUnit Decode(ref WireReader src) => Decode(ref src, null);

    internal static EncodingUnit Decode(ref WireReader src, DecodeBudget? page)
    {
        var cursor = new ReadCursor(src.RemainingSpan);
        var value = Decode(ref cursor, page);
        src.Skip(cursor.Position);
        return value;
    }

    /// <summary>Decodes an EncodingUnit that spans all of <paramref name="bytes"/>.</summary>
    /// <exception cref="DecodeException">The bytes are not a valid encoding unit, or bytes follow it.</exception>
    public static EncodingUnit DecodeExact(ReadOnlySpan<byte> bytes)
    {
        var cursor = new ReadCursor(bytes);
        var value = Decode(ref cursor, null);
        ObjectBlock.EnsureEnd(cursor);
        return value;
    }

    private static EncodingUnit Decode(ref ReadCursor src, DecodeBudget? page)
    {
        var signature = src.ReadUInt32();
        if (signature != Signature)
        {
            throw DecodeException.InvalidField(Ctx, "Signature", $"0x{signature:x8} instead of 0x{Signature:x8}");
        }

        long length = src.ReadUInt32();
        var body = src.Split(length);
        return new EncodingUnit(ObjectBlock.DecodeDepth(ref body, 0, new DecodeBudget(page)));
    }

    /// <summary>Appends the encoding unit to <paramref name="dst"/>.</summary>
    /// <exception cref="EncodeException">The object is inconsistent.</exception>
    public void Encode(WireWriter dst)
    {
        dst.WriteUInt32LittleEndian(Signature);
        var start = dst.Length;
        dst.WriteUInt32LittleEndian(0);
        Object.Encode(dst);
        Wire.PatchUInt32(dst, start, Wire.U32Field(Ctx, "ObjectEncodingLength", dst.Length - start - 4));
    }

    /// <summary>The encoding unit.</summary>
    /// <exception cref="EncodeException">The object is inconsistent.</exception>
    public byte[] Encode()
    {
        var dst = new WireWriter();
        Encode(dst);
        return dst.ToArray();
    }
}

/// <summary>
/// An instance sent without its class ([MS-WMIO] 2.2.3 EncodingUnitInstanceNoClass), as in
/// <c>WBEMOBJECT_INSTANCE_NOCLASS</c> of [MS-WMI] 2.2.14.4: decoding and encoding take the class of an instance sent
/// earlier.
/// </summary>
public sealed class InstanceNoClass : IEquatable<InstanceNoClass>
{
    private const string Ctx = "EncodingUnitInstanceNoClass";

    /// <summary>The <c>ObjectFlags</c>; the encoder sets <see cref="ObjectFlags.Instance"/> and <see cref="ObjectFlags.Decorated"/>.</summary>
    public ObjectFlags Flags { get; set; }

    public Decoration? Decoration { get; set; }

    public InstancePart Instance { get; set; } = new();

    public InstanceNoClass Clone() => new() { Flags = Flags, Decoration = Decoration?.Clone(), Instance = Instance.Clone() };

    public bool Equals(InstanceNoClass? other) =>
        other is not null && Flags == other.Flags && Equals(Decoration, other.Decoration) && Instance.Equals(other.Instance);

    public override bool Equals(object? obj) => Equals(obj as InstanceNoClass);

    public override int GetHashCode() => Instance.GetHashCode();

    /// <summary>
    /// Decodes an instance of <paramref name="classPart"/>; the ValueTable layout is that of the original encoding of the
    /// class when it was decoded and is unchanged, otherwise that of the <see cref="ClassPart"/> encoder (values packed
    /// in declaration order).
    /// </summary>
    /// <exception cref="DecodeException">The bytes are not a valid instance of the class.</exception>
    public static InstanceNoClass Decode(ref WireReader src, ClassPart classPart) => Decode(ref src, classPart, null);

    internal static InstanceNoClass Decode(ref WireReader src, ClassPart classPart, DecodeBudget? page)
    {
        var cursor = new ReadCursor(src.RemainingSpan);
        var budget = new DecodeBudget(page);
        var flags = (ObjectFlags)cursor.ReadByte();
        if (flags.HasFlag(ObjectFlags.Class))
        {
            throw DecodeException.InvalidField(Ctx, "ObjectFlags", "the class flag is set");
        }

        var decoration = flags.HasFlag(ObjectFlags.Decorated) ? Decoration.Decode(ref cursor) : null;
        ValueLayout layout;
        try
        {
            layout = classPart.Layout(Ctx);
        }
        catch (EncodeException e)
        {
            throw DecodeException.InvalidField(Ctx, "class", e.Message);
        }

        var instance = InstancePart.Decode(ref cursor, classPart, layout, 0, budget);
        src.Skip(cursor.Position);
        return new InstanceNoClass { Flags = flags, Decoration = decoration, Instance = instance };
    }

    /// <summary>Encodes the instance of <paramref name="classPart"/>.</summary>
    /// <exception cref="EncodeException">The class flag is set, or the instance does not match the class.</exception>
    public void Encode(ClassPart classPart, WireWriter dst)
    {
        if (Flags.HasFlag(ObjectFlags.Class))
        {
            throw new EncodeException(Ctx, "flags", "the class flag is set");
        }

        var flags = Flags | ObjectFlags.Instance;
        flags = Decoration is null ? flags & ~ObjectFlags.Decorated : flags | ObjectFlags.Decorated;
        dst.WriteByte((byte)flags);
        Decoration?.Encode(dst);
        Instance.Encode(classPart, dst);
    }
}
