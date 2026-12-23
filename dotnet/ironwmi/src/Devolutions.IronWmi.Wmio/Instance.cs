using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.Wmio;

/// <summary>The value of one property in an instance.</summary>
public sealed class InstanceProperty : IEquatable<InstanceProperty>
{
    /// <summary>
    /// <see cref="NdFlags.Null"/>: the value is NULL. <see cref="NdFlags.Default"/>: the property holds the default value
    /// of its class.
    /// </summary>
    public NdFlags Nd { get; set; }

    /// <summary>The value, read only when <see cref="Nd"/> is empty; <c>null</c> also for a NULL heap reference.</summary>
    public CimValue? Value { get; set; }

    /// <summary>A property set to <paramref name="value"/>.</summary>
    public static InstanceProperty FromValue(CimValue value) => new() { Nd = NdFlags.None, Value = value };

    /// <summary>A NULL property.</summary>
    public static InstanceProperty Null() => new() { Nd = NdFlags.Null };

    /// <summary>A property that holds the default value of its class.</summary>
    public static InstanceProperty DefaultValue() => new() { Nd = NdFlags.Default };

    /// <summary>
    /// The state of <paramref name="property"/> in a new instance: the default value of the class, which is NULL (both flags,
    /// as Windows writes it) when the class gives none. Some providers read the slot of a property that has only
    /// <see cref="NdFlags.Default"/>.
    /// </summary>
    public static InstanceProperty DefaultOf(Property property) =>
        new() { Nd = property.Default is null ? NdFlags.Default | NdFlags.Null : NdFlags.Default };

    /// <summary>A deep copy.</summary>
    public InstanceProperty Clone() => new() { Nd = Nd, Value = Value?.DeepClone() };

    public bool Equals(InstanceProperty? other) => other is not null && Nd == other.Nd && Equals(Value, other.Value);

    public override bool Equals(object? obj) => Equals(obj as InstanceProperty);

    public override int GetHashCode() => HashCode.Combine(Nd, Value);

    public override string ToString() => $"InstanceProperty {{ Nd = {Nd}, Value = {Value} }}";
}

/// <summary>The instance-specific part of an instance encoding: everything of <c>InstanceType</c> after <c>CurrentClass</c>.</summary>
public sealed class InstancePart : IEquatable<InstancePart>
{
    private const string Ctx = "InstanceType";
    private const string Refreshed = "RefreshedSingleInstance";

    /// <summary><c>InstPropQualSetFlag</c> without property qualifier sets.</summary>
    public const byte InstPropQualSetNone = 1;

    /// <summary><c>InstPropQualSetFlag</c> followed by one qualifier set per property.</summary>
    public const byte InstPropQualSetPresent = 2;

    /// <summary><c>InstanceFlags</c>: reserved, zero.</summary>
    public byte Flags { get; set; }

    /// <summary><c>InstanceClassName</c>.</summary>
    public string ClassName { get; set; } = "";

    /// <summary>The property values, in the PropertyLookupTable order of the class.</summary>
    public List<InstanceProperty> Values { get; set; } = [];

    /// <summary>Instance qualifiers.</summary>
    public List<Qualifier> Qualifiers { get; set; } = [];

    /// <summary>
    /// Instance-level property qualifiers, one set per property in PropertyLookupTable order
    /// (<c>InstPropQualSetFlag</c> 2); <c>null</c> when there are none (flag 1).
    /// </summary>
    public List<List<Qualifier>>? PropertyQualifiers { get; set; }

    /// <summary>A deep copy.</summary>
    public InstancePart Clone() => new()
    {
        Flags = Flags,
        ClassName = ClassName,
        Values = Values.ConvertAll(v => v.Clone()),
        Qualifiers = Wire.Clone(Qualifiers),
        PropertyQualifiers = PropertyQualifiers?.ConvertAll(Wire.Clone),
    };

    public bool Equals(InstancePart? other)
    {
        if (other is null || Flags != other.Flags || ClassName != other.ClassName
            || !Wire.SequenceEqual(Values, other.Values) || !Wire.SequenceEqual(Qualifiers, other.Qualifiers))
        {
            return false;
        }

        if (PropertyQualifiers is null || other.PropertyQualifiers is null)
        {
            return PropertyQualifiers is null && other.PropertyQualifiers is null;
        }

        if (PropertyQualifiers.Count != other.PropertyQualifiers.Count)
        {
            return false;
        }

        for (var i = 0; i < PropertyQualifiers.Count; i++)
        {
            if (!Wire.SequenceEqual(PropertyQualifiers[i], other.PropertyQualifiers[i]))
            {
                return false;
            }
        }

        return true;
    }

    public override bool Equals(object? obj) => Equals(obj as InstancePart);

    public override int GetHashCode() => HashCode.Combine(ClassName, Values.Count);

    public override string ToString() => $"InstancePart {{ ClassName = {ClassName}, Values = {Values.Count} }}";

    internal static InstancePart Decode(
        ref ReadCursor src, ClassPart classPart, ValueLayout layout, int depth, DecodeBudget budget)
    {
        var count = classPart.Properties.Count;
        long length = src.ReadUInt32();
        if (length < 4)
        {
            throw DecodeException.InvalidField(Ctx, "EncodingLength", $"{length} is below 4");
        }

        var body = src.Split(length - 4);
        var flags = body.ReadByte();
        var nameRef = body.ReadUInt32();
        var ndTable = body.ReadSlice(ClassPart.NdTableLength(count));
        var valueTable = body.ReadSlice(layout.ValueTableLength);
        var qualifierSet = SplitQualifierSet(ref body);
        var propertySets = ReadPropertySets(Ctx, ref body, count, out var hasPropertySets);
        var heap = new HeapReader(Heap.ReadHeap(Ctx, ref body), budget);

        var className = heap.RequiredString(Ctx, "InstanceClassName", nameRef);
        var values = DecodeValues(Ctx, classPart, layout, ndTable, valueTable, heap, depth);
        var qualifiers = Qualifier.DecodeSet(ref qualifierSet, heap, depth);
        var propertyQualifiers = hasPropertySets ? DecodePropertySets(propertySets, count, heap, depth) : null;
        return new InstancePart
        {
            Flags = flags,
            ClassName = className,
            Values = values,
            Qualifiers = qualifiers,
            PropertyQualifiers = propertyQualifiers,
        };
    }

    /// <summary>
    /// Reads the <c>InstPropQualSetFlag</c> and, with flag 2, the octets of the <paramref name="count"/> property
    /// qualifier sets that follow it (decoded once the heap is known).
    /// </summary>
    private static ReadOnlySpan<byte> ReadPropertySets(string context, ref ReadCursor src, int count, out bool present)
    {
        var flag = src.ReadByte();
        switch (flag)
        {
            case InstPropQualSetNone:
                present = false;
                return default;
            case InstPropQualSetPresent:
                present = true;
                var start = src.Remaining;
                for (var i = 0; i < count; i++)
                {
                    SplitQualifierSet(ref src);
                }

                return start[..(start.Length - src.Length)];
            default:
                throw DecodeException.InvalidField(context, "InstPropQualSetFlag", $"unknown flag {flag}");
        }
    }

    private static List<List<Qualifier>> DecodePropertySets(
        ReadOnlySpan<byte> bytes, int count, scoped HeapReader heap, int depth)
    {
        var sets = new List<List<Qualifier>>(count);
        var cursor = new ReadCursor(bytes);
        for (var i = 0; i < count; i++)
        {
            var set = SplitQualifierSet(ref cursor);
            sets.Add(Qualifier.DecodeSet(ref set, heap, depth));
        }

        return sets;
    }

    private static List<InstanceProperty> DecodeValues(
        string context,
        ClassPart classPart,
        ValueLayout layout,
        ReadOnlySpan<byte> ndTable,
        ReadOnlySpan<byte> valueTable,
        scoped HeapReader heap,
        int depth)
    {
        var count = classPart.Properties.Count;
        var values = new List<InstanceProperty>(count);
        for (var i = 0; i < Math.Min(count, layout.Offsets.Length); i++)
        {
            var property = classPart.Properties[i];
            int index = property.DeclarationOrder;
            if (index >= count)
            {
                throw DecodeException.InvalidField(context, "DeclarationOrder", $"{index}");
            }

            var nd = ClassPart.ReadNd(ndTable, index);
            CimValue? value = null;
            if (nd == NdFlags.None)
            {
                var slot = ClassPart.ValueAt(context, valueTable, layout.Offsets[i], property.CimType);
                value = Cim.DecodeValue(property.CimType, ref slot, heap, depth);
            }

            values.Add(new InstanceProperty { Nd = nd, Value = value });
        }

        return values;
    }

    internal void Encode(ClassPart classPart, WireWriter dst)
    {
        var count = classPart.Properties.Count;
        CheckValueCount(Ctx, count);
        var layout = classPart.Layout(Ctx);
        var heap = new HeapBuilder();
        var nameRef = heap.PushString(ClassName);
        var (ndTable, valueTable) = EncodeValues(Ctx, classPart, layout, heap, refreshed: false);
        var qualifiers = EncodeQualifiers(Ctx, count, heap);

        var heapBytes = heap.ToArray();
        var length = 4L + 1 + 4 + ndTable.Length + valueTable.Length + qualifiers.Length + 4 + heapBytes.Length;
        dst.WriteUInt32LittleEndian(Wire.U32Field(Ctx, "EncodingLength", length));
        dst.WriteByte(Flags);
        dst.WriteUInt32LittleEndian(nameRef);
        dst.WriteBytes(ndTable);
        dst.WriteBytes(valueTable);
        dst.WriteBytes(qualifiers.WrittenSpan);
        Heap.WriteHeap(dst, heapBytes);
    }

    private void CheckValueCount(string context, int count)
    {
        if (Values.Count != count)
        {
            throw new EncodeException(context, "values", $"{Values.Count} values for {count} properties");
        }
    }

    private (byte[] NdTable, byte[] ValueTable) EncodeValues(
        string context, ClassPart classPart, ValueLayout layout, HeapBuilder heap, bool refreshed)
    {
        var count = classPart.Properties.Count;
        var ndTable = new byte[ClassPart.NdTableLength(count)];
        var valueTable = new byte[layout.ValueTableLength];
        for (var i = 0; i < Math.Min(count, layout.Offsets.Length); i++)
        {
            var property = classPart.Properties[i];
            var slot = Values[i];
            ClassPart.WriteNd(ndTable, ClassPart.NdIndex(context, property, count), slot.Nd);
            var value = new WireWriter(16);
            if (slot.Nd != NdFlags.None)
            {
                Cim.EncodeAbsent(property.CimType, 0, value);
            }
            else if (slot.Value is { } v)
            {
                Cim.EncodeValue(property.CimType, v, heap, value);
            }
            else if (refreshed || property.CimType.IsHeapRef)
            {
                Cim.EncodeAbsent(property.CimType, 0xFF, value);
            }
            else
            {
                throw new EncodeException(
                    context, "values", $"{property.Name} has no value and neither the NULL nor the DEFAULT flag");
            }

            value.WrittenSpan.CopyTo(valueTable.AsSpan((int)layout.Offsets[i]));
        }

        return (ndTable, valueTable);
    }

    private WireWriter EncodeQualifiers(string context, int count, HeapBuilder heap)
    {
        var qualifiers = new WireWriter();
        Qualifier.EncodeSet(Qualifiers, heap, qualifiers);
        if (PropertyQualifiers is null)
        {
            qualifiers.WriteByte(InstPropQualSetNone);
        }
        else
        {
            if (PropertyQualifiers.Count != count)
            {
                throw new EncodeException(
                    context, "property_qualifiers", $"{PropertyQualifiers.Count} qualifier sets for {count} properties");
            }

            qualifiers.WriteByte(InstPropQualSetPresent);
            foreach (var set in PropertyQualifiers)
            {
                Qualifier.EncodeSet(set, heap, qualifiers);
            }
        }

        return qualifiers;
    }

    /// <summary>
    /// Decodes a <c>RefreshedSingleInstance</c> of <paramref name="classPart"/> ([MS-WMI] 2.2.19): the size of the
    /// instance heap, the NdTable, the ValueTable, the instance qualifier set, then (as Windows sends it, beyond the list
    /// of [MS-WMI]) the <c>InstPropQualSetFlag</c> with its property qualifier sets and the instance heap with its
    /// <c>HeapLength</c>. There is no class name: it is that of <paramref name="classPart"/>.
    /// </summary>
    /// <exception cref="DecodeException">The bytes are not a valid instance of the class.</exception>
    public static InstancePart DecodeRefreshed(ReadOnlySpan<byte> bytes, ClassPart classPart) =>
        DecodeRefreshed(bytes, classPart, null);

    internal static InstancePart DecodeRefreshed(ReadOnlySpan<byte> bytes, ClassPart classPart, DecodeBudget? page)
    {
        var budget = new DecodeBudget(page);
        var count = classPart.Properties.Count;
        ValueLayout layout;
        try
        {
            layout = classPart.Layout(Refreshed);
        }
        catch (EncodeException e)
        {
            throw DecodeException.InvalidField(Refreshed, "class", e.Message);
        }

        var src = new ReadCursor(bytes);
        long heapLength = src.ReadUInt32() & ~Heap.HighBit;
        var ndTable = src.ReadSlice(ClassPart.NdTableLength(count));
        var valueTable = src.ReadSlice(layout.ValueTableLength);
        var qualifierSet = SplitQualifierSet(ref src);
        var propertySets = ReadPropertySets(Refreshed, ref src, count, out var hasPropertySets);
        var heapBytes = Heap.ReadHeap(Refreshed, ref src);
        if (heapBytes.Length != heapLength)
        {
            throw DecodeException.InvalidField(
                Refreshed, "InstanceHeap", $"{heapLength} octets announced, {heapBytes.Length} in the heap");
        }

        var heap = new HeapReader(heapBytes, budget);
        var values = DecodeValues(Refreshed, classPart, layout, ndTable, valueTable, heap, 0);
        var qualifiers = Qualifier.DecodeSet(ref qualifierSet, heap, 0);
        var propertyQualifiers = hasPropertySets ? DecodePropertySets(propertySets, count, heap, 0) : null;
        return new InstancePart
        {
            Flags = 0,
            ClassName = classPart.Name ?? "",
            Values = values,
            Qualifiers = qualifiers,
            PropertyQualifiers = propertyQualifiers,
        };
    }

    /// <summary>Encodes the instance of <paramref name="classPart"/> as a <c>RefreshedSingleInstance</c>, the mirror of <see cref="DecodeRefreshed"/>.</summary>
    /// <exception cref="EncodeException">The instance does not match the class.</exception>
    public byte[] EncodeRefreshed(ClassPart classPart)
    {
        var count = classPart.Properties.Count;
        CheckValueCount(Refreshed, count);
        var layout = classPart.Layout(Refreshed);
        var heap = new HeapBuilder();
        var (ndTable, valueTable) = EncodeValues(Refreshed, classPart, layout, heap, refreshed: true);
        var qualifiers = EncodeQualifiers(Refreshed, count, heap);
        var heapBytes = heap.ToArray();
        var dst = new WireWriter();
        dst.WriteUInt32LittleEndian(Wire.U32Field(Refreshed, "InstanceHeap", heapBytes.Length));
        dst.WriteBytes(ndTable);
        dst.WriteBytes(valueTable);
        dst.WriteBytes(qualifiers.WrittenSpan);
        Heap.WriteHeap(dst, heapBytes);
        return dst.ToArray();
    }

    /// <summary>Splits off a QualifierSet, its EncodingLength included, for decoding once the heap is known.</summary>
    private static ReadCursor SplitQualifierSet(ref ReadCursor src) => src.Split(src.PeekUInt32());
}
