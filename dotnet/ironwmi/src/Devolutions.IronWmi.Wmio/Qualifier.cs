using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.Wmio;

/// <summary><c>QualifierFlavor</c> ([MS-WMIO] 2.2.62). Unknown bits are kept.</summary>
[Flags]
public enum QualifierFlavor : byte
{
    None = 0,

    /// <summary><c>WBEM_FLAVOR_FLAG_PROPAGATE_TO_INSTANCE</c>.</summary>
    PropagateToInstance = 0x01,

    /// <summary><c>WBEM_FLAVOR_FLAG_PROPAGATE_TO_DERIVED_CLASS</c> (ToSubclass).</summary>
    PropagateToDerivedClass = 0x02,

    /// <summary><c>WBEM_FLAVOR_NOT_OVERRIDABLE</c>.</summary>
    NotOverridable = 0x10,

    /// <summary><c>WBEM_FLAVOR_ORIGIN_PROPAGATED</c>: inherited, not set locally.</summary>
    OriginPropagated = 0x20,

    /// <summary><c>WBEM_FLAVOR_ORIGIN_SYSTEM</c>.</summary>
    OriginSystem = 0x40,

    /// <summary><c>WBEM_FLAVOR_AMENDED</c> (Translatable).</summary>
    Amended = 0x80,
}

/// <summary>A qualifier ([MS-WMIO] 2.2.60).</summary>
public sealed class Qualifier : IEquatable<Qualifier>
{
    private const string Ctx = "QualifierSet";

    public Qualifier(string name, QualifierFlavor flavor, CimType cimType, CimValue value)
    {
        Name = name;
        Flavor = flavor;
        CimType = cimType;
        Value = value;
    }

    public string Name { get; set; }

    public QualifierFlavor Flavor { get; set; }

    public CimType CimType { get; set; }

    public CimValue Value { get; set; }

    /// <summary>
    /// The <c>CIMTYPE</c> qualifier that WMI attaches to every property and parameter, with flavor
    /// <c>PropagateToInstance | PropagateToDerivedClass</c>.
    /// </summary>
    public static Qualifier CimTypeQualifier(string typeName) => new(
        "CIMTYPE",
        QualifierFlavor.PropagateToInstance | QualifierFlavor.PropagateToDerivedClass,
        CimBaseType.String,
        new CimValue.String(typeName));

    /// <summary>A boolean qualifier set to TRUE, such as <c>key</c> or <c>abstract</c>.</summary>
    public static Qualifier Flag(string name, QualifierFlavor flavor) =>
        new(name, flavor, CimBaseType.Boolean, new CimValue.Boolean(true));

    /// <summary>Finds a qualifier by name, case-insensitively (ASCII) as WMI does.</summary>
    public static Qualifier? Find(IEnumerable<Qualifier> qualifiers, string name) =>
        qualifiers.FirstOrDefault(q => Wire.AsciiEqualsIgnoreCase(q.Name, name));

    /// <summary>A deep copy.</summary>
    public Qualifier Clone() => new(Name, Flavor, CimType, Value.DeepClone());

    public bool Equals(Qualifier? other) =>
        other is not null && Name == other.Name && Flavor == other.Flavor && CimType == other.CimType
        && Value.Equals(other.Value);

    public override bool Equals(object? obj) => Equals(obj as Qualifier);

    public override int GetHashCode() => HashCode.Combine(Name, Flavor, CimType);

    public override string ToString() => $"Qualifier {{ Name = {Name}, Flavor = {Flavor}, CimType = {CimType}, Value = {Value} }}";

    /// <summary>Size, in octets, of the QualifierSet of <paramref name="qualifiers"/>, its EncodingLength included.</summary>
    internal static long SetLength(IReadOnlyList<Qualifier> qualifiers)
    {
        var length = 4L;
        foreach (var qualifier in qualifiers)
        {
            length += 9 + qualifier.CimType.InlineSize;
        }

        return length;
    }

    /// <summary>Reads a QualifierSet, resolving names and values in <paramref name="heap"/>.</summary>
    internal static List<Qualifier> DecodeSet(ref ReadCursor src, scoped HeapReader heap, int depth)
    {
        long length = src.ReadUInt32();
        if (length < 4)
        {
            throw DecodeException.InvalidField(Ctx, "EncodingLength", $"{length} is below 4");
        }

        var body = src.Split(length - 4);

        // References can share one set: count each.
        heap.Budget.Spend(Ctx, length);
        var qualifiers = new List<Qualifier>();
        while (!body.IsEmpty)
        {
            var name = heap.RequiredString(Ctx, "QualifierName", body.ReadUInt32());
            var flavor = (QualifierFlavor)body.ReadByte();
            var cimType = CimType.FromUInt32(Ctx, body.ReadUInt32());
            var value = Cim.DecodeValue(cimType, ref body, heap, depth)
                ?? throw DecodeException.Unsupported(Ctx, $"NULL value of qualifier {name}");
            qualifiers.Add(new Qualifier(name, flavor, cimType, value));
        }

        return qualifiers;
    }

    /// <summary>
    /// Writes a QualifierSet to <paramref name="dst"/>; names and values that live in a heap are pushed to
    /// <paramref name="heap"/>, in order (name, then value, for each qualifier).
    /// </summary>
    internal static void EncodeSet(IReadOnlyList<Qualifier> qualifiers, HeapBuilder heap, WireWriter dst)
    {
        dst.WriteUInt32LittleEndian(Wire.U32Field(Ctx, "EncodingLength", SetLength(qualifiers)));
        foreach (var qualifier in qualifiers)
        {
            dst.WriteUInt32LittleEndian(heap.PushString(qualifier.Name));
            dst.WriteByte((byte)qualifier.Flavor);
            dst.WriteUInt32LittleEndian(qualifier.CimType.ToUInt32());
            Cim.EncodeValue(qualifier.CimType, qualifier.Value, heap, dst);
        }
    }

    /// <summary>
    /// Pushes a QualifierSet as a heap item (as for method qualifiers) and returns its <c>HeapRef</c>; the items it
    /// references follow it.
    /// </summary>
    internal static uint PushSet(IReadOnlyList<Qualifier> qualifiers, HeapBuilder heap)
    {
        var size = SetLength(qualifiers);
        var heapRef = heap.Reserve(size);
        var block = new WireWriter((int)Math.Min(size, int.MaxValue));
        EncodeSet(qualifiers, heap, block);
        heap.Patch(heapRef, block.WrittenSpan);
        return heapRef;
    }
}
