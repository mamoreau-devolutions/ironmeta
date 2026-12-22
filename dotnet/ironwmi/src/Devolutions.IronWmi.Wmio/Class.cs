using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.Wmio;

/// <summary>The two bits of a <c>NullAndDefaultFlag</c> of an NdTable ([MS-WMIO] 2.2.27).</summary>
[Flags]
public enum NdFlags : byte
{
    None = 0,

    /// <summary>The value is NULL; the ValueTable entry is ignored.</summary>
    Null = 0x01,

    /// <summary>
    /// In a class, the default value is inherited from a superclass. In an instance, the property holds the default
    /// value of its class; the ValueTable entry is ignored.
    /// </summary>
    Default = 0x02,
}

/// <summary>A property of a class part ([MS-WMIO] 2.2.23 PropertyLookup and 2.2.30 PropertyInfo).</summary>
public sealed class Property : IEquatable<Property>
{
    /// <summary>A property without a default value (NdTable flags <see cref="NdFlags.Null"/>) and without qualifiers.</summary>
    public Property(string name, CimType cimType, ushort declarationOrder, uint classOfOrigin)
    {
        Name = name;
        CimType = cimType;
        DeclarationOrder = declarationOrder;
        ClassOfOrigin = classOfOrigin;
    }

    public string Name { get; set; }

    public CimType CimType { get; set; }

    /// <summary>The property was declared in a superclass (<c>Inherited</c>, 0x4000 in <c>PropertyType</c>).</summary>
    public bool Inherited { get; set; }

    /// <summary>
    /// Position of the property in the declaration of its class; it indexes the NdTable and orders the ValueTable.
    /// </summary>
    public ushort DeclarationOrder { get; set; }

    /// <summary>
    /// Index in the derivation list of the class that declares the property; the length of the derivation list for a
    /// property of the class itself.
    /// </summary>
    public uint ClassOfOrigin { get; set; }

    public List<Qualifier> Qualifiers { get; set; } = [];

    public NdFlags Nd { get; set; } = NdFlags.Null;

    /// <summary>The default value; <c>null</c> when the class defines none (<c>NoValue</c>) or <see cref="NdFlags.Null"/> is set.</summary>
    public CimValue? Default { get; set; }

    /// <summary>A deep copy.</summary>
    public Property Clone() => new(Name, CimType, DeclarationOrder, ClassOfOrigin)
    {
        Inherited = Inherited,
        Qualifiers = Wire.Clone(Qualifiers),
        Nd = Nd,
        Default = Default?.DeepClone(),
    };

    public bool Equals(Property? other) =>
        other is not null && Name == other.Name && CimType == other.CimType && Inherited == other.Inherited
        && DeclarationOrder == other.DeclarationOrder && ClassOfOrigin == other.ClassOfOrigin && Nd == other.Nd
        && Equals(Default, other.Default) && Wire.SequenceEqual(Qualifiers, other.Qualifiers);

    public override bool Equals(object? obj) => Equals(obj as Property);

    public override int GetHashCode() => HashCode.Combine(Name, CimType, DeclarationOrder);

    public override string ToString() => $"Property {{ Name = {Name}, CimType = {CimType} }}";
}

/// <summary>Offsets of the property values in a ValueTable.</summary>
internal sealed class ValueLayout
{
    public ValueLayout(uint[] offsets, int valueTableLength)
    {
        Offsets = offsets;
        ValueTableLength = valueTableLength;
    }

    /// <summary>Offset of the value of each property, in PropertyLookupTable order.</summary>
    public uint[] Offsets { get; }

    public int ValueTableLength { get; }

    /// <summary>The layout of an encoder: values packed in declaration order.</summary>
    public static ValueLayout Canonical(string context, IReadOnlyList<Property> properties)
    {
        var order = Enumerable.Range(0, properties.Count).OrderBy(i => properties[i].DeclarationOrder);
        var offsets = new uint[properties.Count];
        var offset = 0L;
        foreach (var i in order)
        {
            offsets[i] = Wire.U32Field(context, "ValueTableOffset", offset);
            offset += properties[i].CimType.InlineSize;
        }

        if (offset > int.MaxValue)
        {
            throw new EncodeException(context, "ValueTableOffset", $"{offset} does not fit in 31 bits");
        }

        return new ValueLayout(offsets, (int)offset);
    }
}

/// <summary>The data declarations of a class ([MS-WMIO] 2.2.15 ClassPart). Equality ignores <see cref="Encoded"/>.</summary>
public sealed class ClassPart : IEquatable<ClassPart>
{
    private const string Ctx = "ClassPart";

    /// <summary>Name of the class; <c>null</c> in the empty parent part of a class without superclass.</summary>
    public string? Name { get; set; }

    /// <summary>Superclasses, immediate superclass first.</summary>
    public List<string> Derivation { get; set; } = [];

    public List<Qualifier> Qualifiers { get; set; } = [];

    /// <summary>
    /// The properties, own and inherited, in PropertyLookupTable order, which must be sorted by name (see
    /// <see cref="SortProperties"/>).
    /// </summary>
    public List<Property> Properties { get; set; } = [];

    /// <summary>
    /// The octets this class part was decoded from. While the class is unchanged, the encoder writes them back verbatim:
    /// Windows rejects an instance whose class part differs from its own encoding of the class
    /// (<c>WBEM_E_INVALID_CLASS</c> from <c>PutInstance</c>), and its heaps have slack that a re-encoding drops.
    /// </summary>
    public EncodedClassPart? Encoded { get; set; }

    /// <summary>Number of octets of the NdTable of <paramref name="count"/> properties ([MS-WMIO] 2.2.26).</summary>
    public static int NdTableLength(int count) => count == 0 ? 0 : ((count - 1) / 4) + 1;

    internal static NdFlags ReadNd(ReadOnlySpan<byte> table, int index) =>
        (NdFlags)((table[index / 4] >> (2 * (index % 4))) & 0x03);

    internal static void WriteNd(Span<byte> table, int index, NdFlags flags) =>
        table[index / 4] |= (byte)((byte)flags << (2 * (index % 4)));

    /// <summary>A deep copy; the original encoding is shared.</summary>
    public ClassPart Clone() => new()
    {
        Name = Name,
        Derivation = [.. Derivation],
        Qualifiers = Wire.Clone(Qualifiers),
        Properties = Properties.ConvertAll(p => p.Clone()),
        Encoded = Encoded,
    };

    public bool Equals(ClassPart? other) =>
        other is not null && Name == other.Name && Wire.SequenceEqual(Derivation, other.Derivation)
        && Wire.SequenceEqual(Qualifiers, other.Qualifiers) && Wire.SequenceEqual(Properties, other.Properties);

    public override bool Equals(object? obj) => Equals(obj as ClassPart);

    public override int GetHashCode() => HashCode.Combine(Name, Properties.Count);

    public override string ToString() => $"ClassPart {{ Name = {Name}, Properties = {Properties.Count} }}";

    /// <summary>The original encoding, if the class has not been changed since it was decoded.</summary>
    private EncodedClassPart? UnchangedEncoding() => Encoded is { } encoded && encoded.Decoded.Equals(this) ? encoded : null;

    /// <summary>The ValueTable layout of the encoding of this class: the original one while unchanged.</summary>
    internal ValueLayout Layout(string context) => UnchangedEncoding()?.Layout ?? ValueLayout.Canonical(context, Properties);

    /// <summary>Finds a property by name, case-insensitively (ASCII) as WMI does.</summary>
    public Property? Property(string name) => Position(name) is { } i ? Properties[i] : null;

    /// <summary>Index in <see cref="Properties"/> of the property <paramref name="name"/>, compared case-insensitively.</summary>
    public int? Position(string name)
    {
        var index = Properties.FindIndex(p => Wire.AsciiEqualsIgnoreCase(p.Name, name));
        return index < 0 ? null : index;
    }

    /// <summary>
    /// Sorts the properties by name, case-insensitively, as the PropertyLookupTable requires. Instance values are kept
    /// in property order, so sort a class before creating instances of it.
    /// </summary>
    public void SortProperties() =>
        Properties = [.. Properties.OrderBy(p => p.Name.ToLowerInvariant(), StringComparer.Ordinal)];

    internal static ClassPart DecodeWithLayout(ref ReadCursor src, int depth, DecodeBudget budget, out ValueLayout layout)
    {
        var start = src.Remaining;
        var spent = budget.Spent;
        long length = src.ReadUInt32();
        if (length < 4)
        {
            throw DecodeException.InvalidField(Ctx, "EncodingLength", $"{length} is below 4");
        }

        var body = src.Split(length - 4);
        var bytes = start[..(int)length];

        body.ReadByte();
        var nameRef = body.ReadUInt32();
        long ndValueLength = body.ReadUInt32();

        long derivationLength = body.ReadUInt32();
        if (derivationLength < 4)
        {
            throw DecodeException.InvalidField(Ctx, "DerivationList", $"length {derivationLength} is below 4");
        }

        var derivationList = body.Split(derivationLength - 4);
        var derivation = new List<string>();
        while (!derivationList.IsEmpty)
        {
            derivation.Add(EncodedString.Read(ref derivationList));
            derivationList.ReadUInt32();
        }

        var qualifierSet = body.Split(body.PeekUInt32());

        long count = body.ReadUInt32();
        var lookupBytes = body.ReadSlice(count * 8);
        var ndValueTable = body.ReadSlice(ndValueLength);
        var ndLength = NdTableLength((int)count);
        if (ndLength > ndValueLength)
        {
            throw DecodeException.InvalidField(
                Ctx,
                "NdTableValueTableLength",
                $"{ndValueLength} octets cannot hold the NdTable of {count} properties");
        }

        var ndTable = ndValueTable[..ndLength];
        var valueTable = ndValueTable[ndLength..];
        var heap = new HeapReader(Heap.ReadHeap(Ctx, ref body), budget);

        var name = heap.String(Ctx, nameRef);
        var qualifiers = Qualifier.DecodeSet(ref qualifierSet, heap, depth);
        var properties = new List<Property>((int)count);
        var offsets = new uint[count];
        var lookup = new ReadCursor(lookupBytes);
        for (var i = 0; i < count; i++)
        {
            var propertyName = heap.RequiredString(Ctx, "PropertyNameRef", lookup.ReadUInt32());
            var info = heap.CursorAt(Ctx, lookup.ReadUInt32());
            var propertyType = info.ReadUInt32();
            var cimType = CimType.FromUInt32(Ctx, propertyType);
            var declarationOrder = info.ReadUInt16();
            var offset = info.ReadUInt32();
            var classOfOrigin = info.ReadUInt32();
            var propertyQualifiers = Qualifier.DecodeSet(ref info, heap, depth);
            if (declarationOrder >= count)
            {
                throw DecodeException.InvalidField(
                    Ctx,
                    "DeclarationOrder",
                    $"{declarationOrder} for {propertyName} is not below the property count {count}");
            }

            var nd = ReadNd(ndTable, declarationOrder);
            CimValue? defaultValue = null;
            if (!nd.HasFlag(NdFlags.Null))
            {
                var slot = ValueAt(Ctx, valueTable, offset, cimType);
                defaultValue = Cim.DecodeValue(cimType, ref slot, heap, depth);
            }

            offsets[i] = offset;
            properties.Add(new Property(propertyName, cimType, declarationOrder, classOfOrigin)
            {
                Inherited = (propertyType & CimType.InheritedFlag) != 0,
                Qualifiers = propertyQualifiers,
                Nd = nd,
                Default = defaultValue,
            });
        }

        CheckSlots(Ctx, properties, offsets, valueTable.Length);
        var classPart = new ClassPart
        {
            Name = name,
            Derivation = derivation,
            Qualifiers = qualifiers,
            Properties = properties,
        };
        layout = new ValueLayout(offsets, valueTable.Length);
        classPart.Encoded = new EncodedClassPart(
            bytes.ToArray(), layout, classPart.Clone(), bytes.Length + budget.Spent - spent);
        return classPart;
    }

    /// <summary>
    /// Checks that every property has its own NdTable entry and its own slot of the value table: a class whose
    /// properties share either is ambiguous (a value written for one would change another), so it is refused.
    /// </summary>
    private static void CheckSlots(string context, List<Property> properties, uint[] offsets, int valueTableLength)
    {
        var orders = properties.Select(p => p.DeclarationOrder).Order().ToArray();
        for (var i = 1; i < orders.Length; i++)
        {
            if (orders[i - 1] == orders[i])
            {
                throw DecodeException.InvalidField(context, "DeclarationOrder", "two properties share one");
            }
        }

        var slots = properties
            .Select((p, i) => (Start: (long)offsets[i], End: (long)offsets[i] + p.CimType.InlineSize))
            .Order()
            .ToArray();
        if (slots.Any(slot => slot.End > valueTableLength))
        {
            throw DecodeException.InvalidField(context, "ValueTableOffset", "a value is outside the value table");
        }

        for (var i = 1; i < slots.Length; i++)
        {
            if (slots[i].Start < slots[i - 1].End)
            {
                throw DecodeException.InvalidField(context, "ValueTableOffset", "two values overlap");
            }
        }
    }

    /// <summary>The NdTable index of <paramref name="property"/>, checked against the property count.</summary>
    internal static int NdIndex(string context, Property property, int count)
    {
        int index = property.DeclarationOrder;
        if (index >= count)
        {
            throw new EncodeException(
                context,
                "DeclarationOrder",
                $"{index} for {property.Name} is not below the property count {count}");
        }

        return index;
    }

    /// <summary>The value at <paramref name="offset"/> of a ValueTable, checked against its bounds.</summary>
    internal static ReadCursor ValueAt(string context, ReadOnlySpan<byte> table, uint offset, CimType type)
    {
        if ((long)offset + type.InlineSize > table.Length)
        {
            throw DecodeException.InvalidField(
                context, "ValueTableOffset", $"value at {offset} outside of a {table.Length}-byte ValueTable");
        }

        return new ReadCursor(table.Slice((int)offset, type.InlineSize));
    }

    internal static ClassPart Decode(ref ReadCursor src, int depth, DecodeBudget budget) =>
        DecodeWithLayout(ref src, depth, budget, out _);

    internal void Encode(WireWriter dst)
    {
        if (UnchangedEncoding() is { } encoded)
        {
            dst.WriteBytes(encoded.Bytes.Span);
            return;
        }

        var count = Properties.Count;
        var layout = ValueLayout.Canonical(Ctx, Properties);
        var heap = new HeapBuilder();
        var nameRef = heap.PushOptionalString(Name);

        var derivation = new WireWriter();
        derivation.WriteUInt32LittleEndian(0);
        foreach (var superclass in Derivation)
        {
            EncodedString.Write(derivation, superclass);
            derivation.WriteUInt32LittleEndian(
                Wire.U32Field(Ctx, "ClassNameEncoding", EncodedString.EncodedLength(superclass)));
        }

        Wire.PatchUInt32(derivation, 0, Wire.U32Field(Ctx, "DerivationList", derivation.Length));

        var qualifiers = new WireWriter();
        Qualifier.EncodeSet(Qualifiers, heap, qualifiers);

        var lookup = new WireWriter(4 + (8 * count));
        lookup.WriteUInt32LittleEndian(Wire.U32Field(Ctx, "PropertyCount", count));
        var ndTable = new byte[NdTableLength(count)];
        for (var i = 0; i < count; i++)
        {
            var property = Properties[i];
            lookup.WriteUInt32LittleEndian(heap.PushString(property.Name));
            lookup.WriteUInt32LittleEndian(PushPropertyInfo(property, layout.Offsets[i], heap));
            WriteNd(ndTable, NdIndex(Ctx, property, count), property.Nd);
        }

        var valueTable = new byte[layout.ValueTableLength];
        for (var i = 0; i < count; i++)
        {
            var property = Properties[i];
            var value = new WireWriter(16);
            if (property.Default is { } defaultValue)
            {
                Cim.EncodeValue(property.CimType, defaultValue, heap, value);
            }
            else
            {
                Cim.EncodeAbsent(property.CimType, 0xFF, value);
            }

            value.WrittenSpan.CopyTo(valueTable.AsSpan((int)layout.Offsets[i]));
        }

        var heapBytes = heap.ToArray();
        var length = 13L + derivation.Length + qualifiers.Length + lookup.Length + ndTable.Length + valueTable.Length + 4;
        dst.WriteUInt32LittleEndian(Wire.U32Field(Ctx, "EncodingLength", length + heapBytes.Length));
        dst.WriteByte(0);
        dst.WriteUInt32LittleEndian(nameRef);
        dst.WriteUInt32LittleEndian(Wire.U32Field(Ctx, "NdTableValueTableLength", ndTable.Length + valueTable.Length));
        dst.WriteBytes(derivation.WrittenSpan);
        dst.WriteBytes(qualifiers.WrittenSpan);
        dst.WriteBytes(lookup.WrittenSpan);
        dst.WriteBytes(ndTable);
        dst.WriteBytes(valueTable);
        Heap.WriteHeap(dst, heapBytes);
    }

    /// <summary>Pushes the PropertyInfo of <paramref name="property"/> and the items its qualifiers reference.</summary>
    private static uint PushPropertyInfo(Property property, uint offset, HeapBuilder heap)
    {
        var size = 14 + Qualifier.SetLength(property.Qualifiers);
        var heapRef = heap.Reserve(size);
        var info = new WireWriter((int)Math.Min(size, int.MaxValue));
        var inherited = property.Inherited ? CimType.InheritedFlag : 0;
        info.WriteUInt32LittleEndian(property.CimType.ToUInt32() | inherited);
        info.WriteUInt16LittleEndian(property.DeclarationOrder);
        info.WriteUInt32LittleEndian(offset);
        info.WriteUInt32LittleEndian(property.ClassOfOrigin);
        Qualifier.EncodeSet(property.Qualifiers, heap, info);
        heap.Patch(heapRef, info.WrittenSpan);
        return heapRef;
    }
}

/// <summary>The original encoding of a decoded <see cref="ClassPart"/>.</summary>
public sealed class EncodedClassPart
{
    internal EncodedClassPart(byte[] bytes, ValueLayout layout, ClassPart decoded, long decodedLength)
    {
        DecodedLength = decodedLength;
        Bytes = bytes;
        Layout = layout;
        Decoded = decoded;
    }

    /// <summary>The octets of the class part.</summary>
    public ReadOnlyMemory<byte> Bytes { get; }

    internal ValueLayout Layout { get; }

    /// <summary>What a copy of the class costs: its octets, and what it spent of the <see cref="DecodeBudget"/>.</summary>
    internal long DecodedLength { get; }

    /// <summary>The class as decoded, to detect changes.</summary>
    internal ClassPart Decoded { get; }

    public override string ToString() => $"EncodedClassPart({Bytes.Length} octets)";
}

/// <summary><c>MethodFlags</c> ([MS-WMIO] 2.2.43). Unknown bits are kept.</summary>
[Flags]
public enum MethodFlags : byte
{
    None = 0,

    /// <summary><c>WBEM_FLAVOR_ORIGIN_PROPAGATED</c>: the method is inherited from the parent class.</summary>
    Propagated = 0x20,
}

/// <summary>
/// A method ([MS-WMIO] 2.2.41 MethodDescription). The signatures are <c>__PARAMETERS</c> classes whose properties are
/// the parameters ([MS-WMIO] 2.3.3).
/// </summary>
public sealed class Method : IEquatable<Method>
{
    private const string Ctx = "MethodsPart";
    private const int MethodDescriptionLength = 24;

    public Method(string name)
    {
        Name = name;
    }

    public string Name { get; set; }

    public MethodFlags Flags { get; set; }

    /// <summary>Index in the derivation list of the class that declares the method.</summary>
    public uint Origin { get; set; }

    public List<Qualifier> Qualifiers { get; set; } = [];

    /// <summary>The input parameters; <c>null</c> for a NULL signature.</summary>
    public ObjectBlock? Input { get; set; }

    /// <summary>The output parameters and the <c>ReturnValue</c>; <c>null</c> for a NULL signature.</summary>
    public ObjectBlock? Output { get; set; }

    /// <summary>
    /// A new instance of the input parameters of the method, to fill and pass to <c>ExecMethod</c>; <c>null</c> when
    /// the method takes no input parameters.
    /// </summary>
    public InstanceType? InputParameters() => Input?.Encoding is ClassType signature ? signature.SpawnInstance() : null;

    /// <summary>A deep copy.</summary>
    public Method Clone() => new(Name)
    {
        Flags = Flags,
        Origin = Origin,
        Qualifiers = Wire.Clone(Qualifiers),
        Input = Input?.Clone(),
        Output = Output?.Clone(),
    };

    public bool Equals(Method? other) =>
        other is not null && Name == other.Name && Flags == other.Flags && Origin == other.Origin
        && Wire.SequenceEqual(Qualifiers, other.Qualifiers) && Equals(Input, other.Input) && Equals(Output, other.Output);

    public override bool Equals(object? obj) => Equals(obj as Method);

    public override int GetHashCode() => HashCode.Combine(Name, Flags, Origin);

    public override string ToString() => $"Method {{ Name = {Name} }}";

    private static ObjectBlock? DecodeSignature(scoped HeapReader heap, uint heapRef, int depth)
    {
        if (heapRef == Heap.NullRef)
        {
            return null;
        }

        var cursor = heap.CursorAt(Ctx, heapRef);
        return cursor.PeekUInt32() == 0 ? null : ObjectBlock.DecodeEmbedded(ref cursor, depth, heap.Budget);
    }

    private static uint PushSignature(HeapBuilder heap, ObjectBlock? signature)
    {
        if (signature is null)
        {
            return Heap.NullRef;
        }

        var bytes = signature.Encode();
        var block = new WireWriter(4 + bytes.Length);
        block.WriteUInt32LittleEndian(Wire.U32Field(Ctx, "MethodSignatureBlock", bytes.Length));
        block.WriteBytes(bytes);
        return heap.Push(block.WrittenSpan);
    }

    internal static List<Method> DecodeMethodsPart(ref ReadCursor src, int depth, DecodeBudget budget)
    {
        long length = src.ReadUInt32();
        if (length < 4)
        {
            throw DecodeException.InvalidField(Ctx, "EncodingLength", $"{length} is below 4");
        }

        var body = src.Split(length - 4);
        int count = body.ReadUInt16();
        body.ReadUInt16();
        var descriptions = body.Split(count * MethodDescriptionLength);
        var heap = new HeapReader(Heap.ReadHeap(Ctx, ref body), budget);

        var methods = new List<Method>(count);
        for (var i = 0; i < count; i++)
        {
            var name = heap.RequiredString(Ctx, "MethodName", descriptions.ReadUInt32());
            var flags = (MethodFlags)descriptions.ReadByte();
            descriptions.Advance(3);
            var origin = descriptions.ReadUInt32();
            var qualifiersRef = descriptions.ReadUInt32();
            var inputRef = descriptions.ReadUInt32();
            var outputRef = descriptions.ReadUInt32();
            List<Qualifier> qualifiers;
            if (qualifiersRef == Heap.NullRef)
            {
                qualifiers = [];
            }
            else
            {
                var cursor = heap.CursorAt(Ctx, qualifiersRef);
                qualifiers = Qualifier.DecodeSet(ref cursor, heap, depth);
            }

            methods.Add(new Method(name)
            {
                Flags = flags,
                Origin = origin,
                Qualifiers = qualifiers,
                Input = DecodeSignature(heap, inputRef, depth),
                Output = DecodeSignature(heap, outputRef, depth),
            });
        }

        return methods;
    }

    internal static void EncodeMethodsPart(IReadOnlyList<Method> methods, WireWriter dst)
    {
        if (methods.Count > ushort.MaxValue)
        {
            throw new EncodeException(Ctx, "MethodCount", $"{methods.Count} methods");
        }

        var heap = new HeapBuilder();
        var descriptions = new WireWriter(methods.Count * MethodDescriptionLength);
        foreach (var method in methods)
        {
            var nameRef = heap.PushString(method.Name);
            var inputRef = PushSignature(heap, method.Input);
            var outputRef = PushSignature(heap, method.Output);
            var qualifiersRef = Qualifier.PushSet(method.Qualifiers, heap);
            descriptions.WriteUInt32LittleEndian(nameRef);
            descriptions.WriteByte((byte)method.Flags);
            descriptions.WriteZeros(3);
            descriptions.WriteUInt32LittleEndian(method.Origin);
            descriptions.WriteUInt32LittleEndian(qualifiersRef);
            descriptions.WriteUInt32LittleEndian(inputRef);
            descriptions.WriteUInt32LittleEndian(outputRef);
        }

        var heapBytes = heap.ToArray();
        dst.WriteUInt32LittleEndian(
            Wire.U32Field(Ctx, "EncodingLength", 8L + descriptions.Length + 4 + heapBytes.Length));
        dst.WriteUInt16LittleEndian((ushort)methods.Count);
        dst.WriteUInt16LittleEndian(0);
        dst.WriteBytes(descriptions.WrittenSpan);
        Heap.WriteHeap(dst, heapBytes);
    }
}

/// <summary>A class part with its methods ([MS-WMIO] 2.2.14 ClassAndMethodsPart), as found in a class encoding.</summary>
public sealed class ClassAndMethods : IEquatable<ClassAndMethods>
{
    public ClassPart Class { get; set; } = new();

    public List<Method> Methods { get; set; } = [];

    /// <summary>A deep copy.</summary>
    public ClassAndMethods Clone() => new() { Class = Class.Clone(), Methods = Methods.ConvertAll(m => m.Clone()) };

    public bool Equals(ClassAndMethods? other) =>
        other is not null && Class.Equals(other.Class) && Wire.SequenceEqual(Methods, other.Methods);

    public override bool Equals(object? obj) => Equals(obj as ClassAndMethods);

    public override int GetHashCode() => Class.GetHashCode();

    public override string ToString() => $"ClassAndMethods {{ Class = {Class}, Methods = {Methods.Count} }}";

    internal static ClassAndMethods Decode(ref ReadCursor src, int depth, DecodeBudget budget)
    {
        var classPart = ClassPart.Decode(ref src, depth, budget);
        var methods = Method.DecodeMethodsPart(ref src, depth, budget);
        return new ClassAndMethods { Class = classPart, Methods = methods };
    }

    internal void Encode(WireWriter dst)
    {
        Class.Encode(dst);
        Method.EncodeMethodsPart(Methods, dst);
    }
}
