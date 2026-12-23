using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Wmio;

/// <summary>
/// Known vectors: the examples of [MS-WMIO] 3 (classes <c>Base</c> and <c>MyClass</c>), 3.1 (an instance of
/// <c>MyClass</c>) and 3.2 (class <c>MyClass2</c> with a method), taken from the specification as published
/// (tests/vectors.rs, with the Rust vectors). The examples were edited by hand in the specification: the
/// <c>ObjectEncodingLength</c> of <c>Base</c> exceeds the octets given, objects end with garbage, the heap of
/// <c>MyClass</c> ends with 6 unreferenced octets and <c>MethodCountPadding</c> holds random values.
/// </summary>
public class VectorTests
{
    /// <summary>
    /// Offset of the first class part in the examples: signature, length, flags and the decoration ("DPRAVAT-DEV", "ROOT").
    /// </summary>
    private const int FirstPart = 8 + 1 + 13 + 6;

    internal static byte[] Vector(string name) =>
        File.ReadAllBytes(System.IO.Path.Combine(AppContext.BaseDirectory, "vectors", "wmio", name));

    internal static byte[] Base => Vector("base.bin");

    internal static byte[] MyClass => Vector("myclass.bin");

    internal static byte[] Instance => Vector("instance.bin");

    internal static byte[] MyClass2 => Vector("methods.bin");

    private static ObjectBlock DecodeObjectBlock(byte[] bytes)
    {
        var reader = new WireReader(bytes.AsSpan(8));
        return ObjectBlock.Decode(ref reader);
    }

    private static EncodingUnit DecodeUnit(byte[] bytes)
    {
        var reader = new WireReader(bytes);
        return EncodingUnit.Decode(ref reader);
    }

    private static ClassType ClassTypeOf(ObjectBlock obj) => Assert.IsType<ClassType>(obj.Encoding);

    private static Qualifier CimTypeQualifier(string name, bool propagated)
    {
        var qualifier = Qualifier.CimTypeQualifier(name);
        if (propagated)
        {
            qualifier.Flavor |= QualifierFlavor.OriginPropagated;
        }

        return qualifier;
    }

    private static Qualifier Key(bool propagated)
    {
        var flavor = QualifierFlavor.PropagateToInstance | QualifierFlavor.PropagateToDerivedClass
            | QualifierFlavor.NotOverridable;
        if (propagated)
        {
            flavor |= QualifierFlavor.OriginPropagated;
        }

        return Qualifier.Flag("key", flavor);
    }

    private static Decoration ExampleDecoration() => new() { Server = "DPRAVAT-DEV", Namespace = "ROOT" };

    private static ClassPart BasePart() => new()
    {
        Name = "Base",
        Properties = [new("Id", CimBaseType.Sint32, 0, 0) { Qualifiers = [CimTypeQualifier("sint32", false), Key(false)] }],
    };

    private static ClassPart MyClassPart()
    {
        CimType s = CimBaseType.String;
        return new ClassPart
        {
            Name = "MyClass",
            Derivation = ["Base"],
            Qualifiers = [new("Description", QualifierFlavor.None, s, new CimValue.String("MyClass Example"))],
            Properties =
            [
                new("Array", CimType.ArrayOf(CimBaseType.Uint32), 3, 1) { Qualifiers = [CimTypeQualifier("uint32", false)] },
                new("Data1", s, 1, 1)
                {
                    Qualifiers =
                    [
                        CimTypeQualifier("string", false),
                        Qualifier.Flag("read", QualifierFlavor.None),
                        Qualifier.Flag("write", QualifierFlavor.None),
                    ],
                },
                new("Data2", s, 2, 1)
                {
                    Qualifiers = [CimTypeQualifier("string", false)],
                    Nd = NdFlags.None,
                    Default = new CimValue.String("defaultValue"),
                },
                new("Id", CimBaseType.Sint32, 0, 0)
                {
                    Inherited = true,
                    Qualifiers = [CimTypeQualifier("sint32", true), Key(true)],
                    Nd = NdFlags.Null | NdFlags.Default,
                },
            ],
        };
    }

    [Fact]
    public void BaseClass()
    {
        var bytes = Base;
        // The ObjectEncodingLength (0xD0) exceeds the octets of the example.
        var e = Assert.Throws<DecodeException>(() => DecodeUnit(bytes));
        Assert.True(e.IsIncomplete);

        var obj = DecodeObjectBlock(bytes);
        Assert.Equal(ObjectFlags.Class | ObjectFlags.Decorated, obj.Flags);
        Assert.Equal(ExampleDecoration(), obj.Decoration);
        var classType = ClassTypeOf(obj);
        Assert.Equal(new ClassAndMethods(), classType.Parent);
        Assert.Equal(BasePart(), classType.Current.Class);
        Assert.Empty(classType.Current.Methods);

        // Byte-exact re-encoding, but for the unused bits of the NdTable (0x05 for one property), the random
        // MethodCountPadding of the current class (0x0034) and the garbage after the object.
        var expected = bytes[8..(8 + 1 + 19 + 29 + 12 + 0x66 + 12)];
        var ndTable = 1 + 19 + 29 + 12 + 33;
        Assert.Equal(0x05, expected[ndTable]);
        expected[ndTable] = 0x01;
        var padding = 1 + 19 + 29 + 12 + 0x66 + 6;
        Assert.Equal(0x34, expected[padding]);
        expected[padding] = 0;
        var canonical = obj.Clone();
        canonical.ClearEncodings();
        Assert.Equal(expected, canonical.Encode());

        // Unchanged, the class parts are written back as decoded (so with the original NdTable octet).
        var verbatim = obj.Encode();
        Assert.Equal(bytes[8..(8 + padding)], verbatim[..padding]);
    }

    [Fact]
    public void DerivedClass()
    {
        var bytes = MyClass;
        var unit = DecodeUnit(bytes);
        var classType = ClassTypeOf(unit.Object);
        Assert.Equal(BasePart(), classType.Parent.Class);
        Assert.Equal(MyClassPart(), classType.Current.Class);
        Assert.Empty(classType.Current.Methods);

        // The ClassPart of MyClass re-encodes byte for byte, once the 6 unreferenced octets at the end of its heap are
        // removed (EncodingLength 0x176 -> 0x170, HeapLength 0x111 -> 0x10B).
        var start = FirstPart + 0x66 + 12;
        var heapLengthAt = 13 + 14 + 17 + 36 + 17;
        var expected = bytes[start..(start + 0x176 - 6)];
        Assert.Equal(new byte[] { 0x11, 0x01, 0x00, 0x80 }, expected[heapLengthAt..(heapLengthAt + 4)]);
        BinaryPrimitives.WriteUInt32LittleEndian(expected, 0x170);
        BinaryPrimitives.WriteUInt32LittleEndian(expected.AsSpan(heapLengthAt), 0x8000_010B);
        var canonical = ObjectBlock.Class(classType.Clone());
        canonical.ClearEncodings();
        var encoded = canonical.Encode();
        var current = 1 + 0x66 + 12;
        Assert.Equal(expected, encoded[current..(current + expected.Length)]);

        // Unchanged, the ClassPart is written back with its unreferenced octets; once changed, it is re-encoded.
        var verbatim = ObjectBlock.Class(classType.Clone()).Encode();
        Assert.Equal(bytes[start..(start + 0x176)], verbatim[current..(current + 0x176)]);
        var changed = classType.Clone();
        changed.Current.Class.Qualifiers.Clear();
        var reencoded = ObjectBlock.Class(changed).Encode();
        Assert.NotEqual(bytes[start..(start + 4)], reencoded[current..(current + 4)]);

        // The model round-trips.
        Assert.Equal(unit, DecodeUnit(unit.Encode()));
    }

    [Fact]
    public void InstanceVector()
    {
        var bytes = Instance;
        var unit = DecodeUnit(bytes);
        Assert.Equal(ObjectFlags.Instance | ObjectFlags.Decorated, unit.Object.Flags);
        Assert.Equal(ExampleDecoration(), unit.Object.Decoration);
        var instance = Assert.IsType<InstanceType>(unit.Object.Encoding);
        Assert.Equal(MyClassPart(), instance.Class);
        Assert.Equal(
            new InstancePart
            {
                ClassName = "MyClass",
                Values =
                [
                    InstanceProperty.FromValue(new CimValue.Array(
                        [new CimValue.Uint32(1), new CimValue.Uint32(2), new CimValue.Uint32(3)])),
                    InstanceProperty.FromValue(new CimValue.String("StringField")),
                    InstanceProperty.DefaultValue(),
                    InstanceProperty.FromValue(new CimValue.Sint32(123)),
                ],
            },
            instance.Instance);
        Assert.Equal(new CimValue.Sint32(123), instance.Get("id"));
        Assert.Equal(new CimValue.String("defaultValue"), instance.Get("Data2"));
        Assert.Null(instance.Get("Missing"));

        // The instance part re-encodes byte for byte.
        var encoded = unit.Encode();
        const int InstancePart = 0x49;
        Assert.Equal(bytes[^InstancePart..], encoded[^InstancePart..]);
        Assert.Equal(unit, DecodeUnit(encoded));
    }

    [Fact]
    public void ClassWithMethod()
    {
        var obj = DecodeObjectBlock(MyClass2);
        var classType = ClassTypeOf(obj);
        Assert.Equal(MyClassPart(), classType.Parent.Class);
        Assert.Equal("MyClass2", classType.Current.Class.Name);
        Assert.Equal(["MyClass", "Base"], classType.Current.Class.Derivation);
        Assert.Equal(4, classType.Current.Class.Properties.Count);
        Assert.All(classType.Current.Class.Properties, p => Assert.True(p.Inherited));

        var restart = Assert.Single(classType.Current.Methods);
        Assert.Equal("Restart", restart.Name);
        Assert.Equal(2u, restart.Origin);
        Assert.Equal(
            [
                Qualifier.Flag("execute", QualifierFlavor.None),
                new Qualifier(
                    "performance",
                    QualifierFlavor.None,
                    CimType.ArrayOf(CimBaseType.String),
                    new CimValue.Array([new CimValue.String("fast"), new CimValue.String("sideffects")])),
            ],
            restart.Qualifiers);

        var input = ClassTypeOf(restart.Input!);
        Assert.Equal("__PARAMETERS", input.Current.Class.Name);
        Assert.NotNull(Qualifier.Find(input.Current.Class.Qualifiers, "abstract"));
        var serviceName = input.Current.Class.Property("ServiceName")!;
        Assert.Equal((CimType)CimBaseType.String, serviceName.CimType);
        Assert.NotNull(Qualifier.Find(serviceName.Qualifiers, "in"));
        Assert.Equal(new CimValue.Sint32(0), Qualifier.Find(serviceName.Qualifiers, "ID")!.Value);

        var output = ClassTypeOf(restart.Output!);
        Assert.Equal(["ReturnValue", "Status"], output.Current.Class.Properties.Select(p => p.Name));
        Assert.Equal((CimType)CimBaseType.Uint32, output.Current.Class.Property("ReturnValue")!.CimType);

        var encoded = obj.Encode();
        var reader = new WireReader(encoded);
        Assert.Equal(obj, ObjectBlock.Decode(ref reader));
    }

    /// <summary>As Windows spawns an instance: a property without a default value is NULL and default.</summary>
    [Fact]
    public void NewInstance()
    {
        var instance = ClassTypeOf(DecodeUnit(MyClass).Object).SpawnInstance();
        NdFlags Of(string name) => instance.Instance.Values[instance.Class.Properties.FindIndex(p => p.Name == name)].Nd;
        Assert.Equal(NdFlags.Null | NdFlags.Default, Of("Id"));
        Assert.Equal(NdFlags.Default, Of("Data2"));
        Assert.Null(instance.Get("Id"));
        Assert.Equal(new CimValue.String("defaultValue"), instance.Get("Data2"));
        instance.Set("Id", new CimValue.Sint32(5));
        Assert.Equal(NdFlags.None, Of("Id"));
        Assert.Equal(instance, ObjectBlock.DecodeExact(ObjectBlock.Instance(instance).Encode()).AsInstance());
    }
}
