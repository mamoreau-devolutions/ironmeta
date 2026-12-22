using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Wmio;

/// <summary>Round trips of objects built in code, and malformed inputs (tests/roundtrip.rs).</summary>
public class RoundtripTests
{
    private static readonly CimType StringType = CimBaseType.String;

    /// <summary><c>class Widget : Thing</c> with properties of every kind and one method.</summary>
    internal static ClassPart WidgetClass()
    {
        var classPart = new ClassPart
        {
            Name = "Widget",
            Derivation = ["Thing"],
            Qualifiers =
            [
                Qualifier.Flag("dynamic", QualifierFlavor.PropagateToInstance),
                new("provider", QualifierFlavor.None, StringType, new CimValue.String("cimwin32")),
            ],
        };
        ushort order = 0;
        void Add(string name, CimType cimType, CimValue? defaultValue)
        {
            var property = new Property(name, cimType, order, 1);
            property.Qualifiers.Add(Qualifier.CimTypeQualifier($"0x{cimType.ToUInt32():x}"));
            if (defaultValue is not null)
            {
                property.Nd = NdFlags.None;
                property.Default = defaultValue;
            }

            order++;
            classPart.Properties.Add(property);
        }

        Add("Name", StringType, null);
        Add("Flag", CimBaseType.Boolean, new CimValue.Boolean(false));
        Add("Small", CimBaseType.Sint8, new CimValue.Sint8(-1));
        Add("Byte", CimBaseType.Uint8, null);
        Add("Short", CimBaseType.Sint16, null);
        Add("Word", CimBaseType.Uint16, null);
        Add("Long", CimBaseType.Uint64, new CimValue.Uint64(1UL << 40));
        Add("Signed", CimBaseType.Sint64, null);
        Add("Ratio", CimBaseType.Real32, null);
        Add("Precise", CimBaseType.Real64, new CimValue.Real64(0.125));
        Add("Letter", CimBaseType.Char16, new CimValue.Char16('W'));
        Add("Created", CimBaseType.DateTime, null);
        Add("Owner", CimBaseType.Reference, null);
        Add("Ünïcode€", StringType, new CimValue.String("välue €"));
        Add("Tags", CimType.ArrayOf(CimBaseType.String), null);
        Add("Counts", CimType.ArrayOf(CimBaseType.Sint32), null);
        Add("Embedded", CimBaseType.Object, null);
        Add("Children", CimType.ArrayOf(CimBaseType.Object), null);
        classPart.SortProperties();
        return classPart;
    }

    private static ObjectBlock Parameters(List<Property> properties) => ObjectBlock.Class(new ClassType
    {
        Current = new ClassAndMethods
        {
            Class = new ClassPart
            {
                Name = "__PARAMETERS",
                Qualifiers = [Qualifier.Flag("abstract", QualifierFlavor.None)],
                Properties = properties,
            },
        },
    });

    internal static ObjectBlock WidgetClassObject()
    {
        var input = new Property("Force", CimBaseType.Boolean, 0, 0);
        input.Qualifiers.Add(Qualifier.Flag("in", QualifierFlavor.None));
        var output = new Property("ReturnValue", CimBaseType.Uint32, 0, 0);
        return new ObjectBlock(
            ObjectFlags.Class | ObjectFlags.Decorated,
            new Decoration { Server = "SERVER", Namespace = "ROOT\\cimv2" },
            new ClassType
            {
                Parent = new ClassAndMethods { Class = new ClassPart { Name = "Thing" } },
                Current = new ClassAndMethods
                {
                    Class = WidgetClass(),
                    Methods =
                    [
                        new("Reset")
                        {
                            Origin = 1,
                            Qualifiers = [Qualifier.Flag("Implemented", QualifierFlavor.PropagateToDerivedClass)],
                            Input = Parameters([input]),
                            Output = Parameters([output]),
                        },
                        new("Ping") { Flags = MethodFlags.Propagated },
                    ],
                },
            });
    }

    internal static byte[] RoundtripUnit(ObjectBlock obj)
    {
        var unit = new EncodingUnit(obj);
        var bytes = unit.Encode();
        Assert.Equal(unit, EncodingUnit.DecodeExact(bytes));
        return bytes;
    }

    [Fact]
    public void ClassRoundtrip()
    {
        var bytes = RoundtripUnit(WidgetClassObject());
        Assert.Equal(EncodingUnit.Signature, BinaryPrimitives.ReadUInt32LittleEndian(bytes));
        Assert.Equal((uint)(bytes.Length - 8), BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4)));
    }

    internal static InstanceType WidgetInstance()
    {
        var classPart = WidgetClass();
        var embedded = ObjectBlock.Instance(new InstanceType
        {
            Class = new ClassPart { Name = "Part", Properties = [new("Size", CimBaseType.Uint32, 0, 0)] },
            Instance = new InstancePart
            {
                ClassName = "Part",
                Values = [InstanceProperty.FromValue(new CimValue.Uint32(7))],
            },
        });
        InstanceProperty ValueOf(string name) => name switch
        {
            "Name" => InstanceProperty.FromValue(new CimValue.String("w1")),
            "Flag" => InstanceProperty.FromValue(new CimValue.Boolean(true)),
            "Small" => InstanceProperty.DefaultValue(),
            "Byte" => InstanceProperty.FromValue(new CimValue.Uint8(0xAB)),
            "Short" => InstanceProperty.FromValue(new CimValue.Sint16(-2)),
            "Word" => InstanceProperty.Null(),
            "Long" => InstanceProperty.FromValue(new CimValue.Uint64(ulong.MaxValue)),
            "Signed" => InstanceProperty.FromValue(new CimValue.Sint64(-3)),
            "Ratio" => InstanceProperty.FromValue(new CimValue.Real32(0.5f)),
            "Precise" => InstanceProperty.DefaultValue(),
            "Letter" => InstanceProperty.FromValue(new CimValue.Char16(0x263A)),
            "Created" => InstanceProperty.FromValue(new CimValue.DateTime("20261220101500.000000+060")),
            "Owner" => InstanceProperty.FromValue(new CimValue.Reference("Thing.Name=\"owner\"")),
            "Ünïcode€" => InstanceProperty.FromValue(new CimValue.String("ѧ")),
            "Tags" => InstanceProperty.FromValue(new CimValue.Array(
                [new CimValue.String("key"), new CimValue.String(""), new CimValue.String("tag")])),
            "Counts" => InstanceProperty.FromValue(
                new CimValue.Array([new CimValue.Sint32(-1), new CimValue.Sint32(9)])),
            "Embedded" => InstanceProperty.FromValue(new CimValue.Object(embedded.Clone())),
            "Children" => InstanceProperty.FromValue(new CimValue.Array(
                [new CimValue.Object(embedded.Clone()), new CimValue.Object(WidgetClassObject())])),
            _ => throw new InvalidOperationException($"unexpected property {name}"),
        };
        return new InstanceType
        {
            Class = classPart,
            Instance = new InstancePart
            {
                ClassName = "Widget",
                Values = classPart.Properties.ConvertAll(p => ValueOf(p.Name)),
                Qualifiers = [Qualifier.Flag("Volatile", QualifierFlavor.None)],
            },
        };
    }

    [Fact]
    public void InstanceRoundtrip()
    {
        var instance = WidgetInstance();
        Assert.Equal(new CimValue.Sint8(-1), instance.Get("small"));
        Assert.Null(instance.Get("Word"));
        RoundtripUnit(ObjectBlock.Instance(instance));
    }

    [Fact]
    public void InstancePropertyQualifiersRoundtrip()
    {
        var instance = WidgetInstance();
        var sets = instance.Class.Properties.ConvertAll(_ => new List<Qualifier>());
        sets[1] = [Qualifier.Flag("test", QualifierFlavor.None)];
        instance.Instance.PropertyQualifiers = sets;
        RoundtripUnit(ObjectBlock.Instance(instance));
    }

    [Fact]
    public void InstanceWithoutClass()
    {
        var instance = WidgetInstance();
        var noClass = new InstanceNoClass
        {
            Flags = ObjectFlags.Instance | ObjectFlags.Decorated,
            Decoration = new Decoration(),
            Instance = instance.Instance.Clone(),
        };
        var writer = new WireWriter();
        noClass.Encode(instance.Class, writer);
        var buf = writer.ToArray();
        var reader = new WireReader(buf);
        Assert.Equal(noClass, InstanceNoClass.Decode(ref reader, instance.Class));
        Assert.True(reader.IsEmpty);

        // It is the tail of the full encoding.
        var full = new ObjectBlock(ObjectFlags.Instance, new Decoration(), instance).Encode();
        var instancePart = buf.Length - 1 - 4;
        Assert.Equal(buf[(1 + 4)..], full[^instancePart..]);
    }

    [Fact]
    public void InvalidInstancesAreRejected()
    {
        var instance = WidgetInstance();
        instance.Instance.Values.RemoveAt(instance.Instance.Values.Count - 1);
        Assert.Throws<EncodeException>(() => ObjectBlock.Instance(instance).Encode());

        instance = WidgetInstance();
        var index = instance.Class.Position("Byte")!.Value;
        instance.Instance.Values[index] = new InstanceProperty();
        Assert.Throws<EncodeException>(() => ObjectBlock.Instance(instance).Encode());

        instance = WidgetInstance();
        instance.Instance.PropertyQualifiers = [[]];
        Assert.Throws<EncodeException>(() => ObjectBlock.Instance(instance).Encode());
    }

    [Fact]
    public void NestingIsLimited()
    {
        static InstanceType Leaf() => new()
        {
            Class = new ClassPart { Name = "Node", Properties = [new("Child", CimBaseType.Object, 0, 0)] },
            Instance = new InstancePart { ClassName = "Node", Values = [InstanceProperty.Null()] },
        };

        var obj = ObjectBlock.Instance(Leaf());
        for (var depth = 1; depth <= ObjectBlock.MaxDepth + 1; depth++)
        {
            var parent = Leaf();
            parent.Instance.Values[0] = InstanceProperty.FromValue(new CimValue.Object(obj));
            obj = ObjectBlock.Instance(parent);
            var bytes = obj.Encode();
            if (depth <= ObjectBlock.MaxDepth)
            {
                Assert.Equal(obj, ObjectBlock.DecodeExact(bytes));
            }
            else
            {
                Assert.Throws<DecodeException>(() => ObjectBlock.DecodeExact(bytes));
            }
        }
    }

    [Fact]
    public void MalformedObjectsAreRejected()
    {
        var bytes = new EncodingUnit(WidgetClassObject()).Encode();

        var badSignature = (byte[])bytes.Clone();
        badSignature[0] = 0;
        Assert.Throws<DecodeException>(() => EncodingUnit.DecodeExact(badSignature));

        foreach (var flags in new byte[] { 0x00, 0x03, 0x04 })
        {
            var badFlags = (byte[])bytes.Clone();
            badFlags[8] = flags;
            Assert.Throws<DecodeException>(() => EncodingUnit.DecodeExact(badFlags));
        }

        // Every truncation fails with a format error.
        for (var length = 0; length < bytes.Length; length++)
        {
            Assert.Throws<DecodeException>(() => EncodingUnit.DecodeExact(bytes.AsSpan(0, length)));
        }

        // Corrupting any octet fails, if at all, with a format error.
        for (var i = 8; i < bytes.Length; i++)
        {
            var corrupted = (byte[])bytes.Clone();
            corrupted[i] ^= 0xA5;
            try
            {
                EncodingUnit.DecodeExact(corrupted);
            }
            catch (WireFormatException)
            {
            }
        }
    }

    [Fact]
    public void SpawnAndSetMethodParameters()
    {
        var obj = WidgetClassObject();
        var classType = obj.AsClass()!;
        Assert.Equal("Widget", classType.Name);
        var method = classType.Method("reset")!;
        var input = method.InputParameters()!;
        Assert.Equal("__PARAMETERS", input.ClassName);
        Assert.Null(input.Get("Force"));
        input.Set("Force", new CimValue.Boolean(true));
        Assert.Equal(new CimValue.Boolean(true), input.Get("force"));
        Assert.Throws<PropertyTypeException>(() => input.Set("Force", new CimValue.String("yes")));
        Assert.Throws<UnknownPropertyException>(() => input.Set("Missing", new CimValue.Boolean(true)));
        Assert.Null(classType.Method("Ping")!.InputParameters());
        RoundtripUnit(ObjectBlock.Instance(input));
    }

    [Fact]
    public void ConformValues()
    {
        CimType uint32 = CimBaseType.Uint32;
        Assert.True(new CimValue.Sint32(5).TryConform(uint32, out var conformed));
        Assert.Equal(new CimValue.Uint32(5), conformed);
        Assert.False(new CimValue.Sint32(-1).TryConform(uint32, out conformed));
        Assert.Equal(new CimValue.Sint32(-1), conformed);
        Assert.True(new CimValue.String("x").TryConform(CimBaseType.Reference, out conformed));
        Assert.Equal(new CimValue.Reference("x"), conformed);
        Assert.True(new CimValue.Array([new CimValue.Sint32(1), new CimValue.Sint32(2)])
            .TryConform(CimType.ArrayOf(CimBaseType.Uint8), out conformed));
        Assert.Equal(new CimValue.Array([new CimValue.Uint8(1), new CimValue.Uint8(2)]), conformed);
        Assert.Equal(7UL, new CimValue.Uint16(7).AsUInt64());
    }

    [Fact]
    public void InstancePropertiesIterateInOrder()
    {
        var instance = WidgetInstance();
        Assert.Equal(instance.Class.Properties.Select(p => p.Name), instance.Properties().Select(p => p.Name));
        foreach (var (name, value) in instance.Properties())
        {
            Assert.Equal(instance.Get(name), value);
        }
    }

    private static ObjectBlock Blob() => ObjectBlock.Instance(new InstanceType
    {
        Class = new ClassPart { Name = "Blob", Properties = [new("Data", StringType, 0, 0)] },
        Instance = new InstancePart
        {
            ClassName = "Blob",
            Values = [InstanceProperty.FromValue(new CimValue.String(new string('x', 1 << 20)))],
        },
    });

    private static ClassPart HolderClass() => new()
    {
        Name = "Holder",
        Properties = [new("Parts", CimType.ArrayOf(CimBaseType.Object), 0, 0)],
    };

    private static CimValue.Array Parts(ObjectBlock part, int count) =>
        new(Enumerable.Range(0, count).Select(_ => (CimValue)new CimValue.Object(part)).ToList());

    /// <summary>
    /// Embedded objects decoded for one object are bounded in all (<see cref="Budget.MaxDecodedBytes"/>): heap
    /// references can share one embedded object at every level of nesting.
    /// </summary>
    [Fact]
    public void EmbeddedObjectsAreBoundedInAll()
    {
        var big = Blob();
        ObjectBlock Holder(int count) => ObjectBlock.Instance(new InstanceType
        {
            Class = HolderClass(),
            Instance = new InstancePart { ClassName = "Holder", Values = [InstanceProperty.FromValue(Parts(big, count))] },
        });

        // Each part counts twice: the embedded object and its string.
        var within = (Budget.MaxDecodedBytes / (2 << 20)) - 1;
        RoundtripUnit(Holder(within));
        var bytes = new EncodingUnit(Holder(within + 2)).Encode();
        Assert.Throws<DecodeException>(() => EncodingUnit.DecodeExact(bytes));
        // The bound is per object: the next one decodes again.
        RoundtripUnit(Holder(1));
    }

    /// <summary>
    /// Heap references can share one string: an array of 100 references to one 1 MiB string used to decode to 100 MiB
    /// from 1 MiB of input. Strings count against the budget each time they are referenced.
    /// </summary>
    [Fact]
    public void SharedStringsAreBoundedInAll()
    {
        const int Count = 100;
        var instance = ObjectBlock.Instance(new InstanceType
        {
            Class = new ClassPart
            {
                Name = "Shared",
                Properties = [new("Big", StringType, 0, 0), new("Many", CimType.ArrayOf(CimBaseType.String), 1, 0)],
            },
            Instance = new InstancePart
            {
                ClassName = "Shared",
                Values =
                [
                    InstanceProperty.FromValue(new CimValue.String(new string('y', 1 << 20))),
                    InstanceProperty.FromValue(new CimValue.Array(
                        Enumerable.Range(0, Count).Select(_ => (CimValue)new CimValue.String("x")).ToList())),
                ],
            },
        });
        var bytes = new EncodingUnit(instance).Encode();
        uint U32At(int i) => BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(i));
        // The array: its count, then references 3 octets apart (each "x" is encoded 00 'x' 00).
        var array = Enumerable.Range(0, bytes.Length - (4 * (Count + 1))).First(i =>
            U32At(i) == Count
            && Enumerable.Range(1, Count - 1).All(k => U32At(i + (4 * (k + 1))) == U32At(i + 4) + (3 * (uint)k)));
        var firstX = bytes.AsSpan().IndexOf(new byte[] { 0, (byte)'x', 0 });
        var heapBase = firstX - (int)U32At(array + 4);
        var big = bytes.AsSpan().IndexOf(new byte[] { 0, (byte)'y', (byte)'y', (byte)'y' });
        var bigRef = (uint)(big - heapBase);
        for (var k = 0; k < Count; k++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(array + (4 * (k + 1))), bigRef);
        }

        Assert.Throws<DecodeException>(() => EncodingUnit.DecodeExact(bytes));
    }

    /// <summary>
    /// The budget is per object for every decoder: instances decoded without their class (as a smart enumeration does)
    /// draw on a budget of their own.
    /// </summary>
    [Fact]
    public void TheBudgetIsRefilledForEachInstanceWithoutClass()
    {
        var part = Blob();
        var classPart = HolderClass();
        // About a quarter of the budget each.
        var noClass = new InstanceNoClass
        {
            Flags = ObjectFlags.Instance,
            Instance = new InstancePart
            {
                ClassName = "Holder",
                Values = [InstanceProperty.FromValue(Parts(part, Budget.MaxDecodedBytes / (8 << 20)))],
            },
        };
        var writer = new WireWriter();
        noClass.Encode(classPart, writer);
        var buf = writer.ToArray();
        for (var i = 0; i < 6; i++)
        {
            var reader = new WireReader(buf);
            InstanceNoClass.Decode(ref reader, classPart);
        }

        // And bounded: one over the budget is refused.
        var over = noClass.Clone();
        over.Instance.Values[0] = InstanceProperty.FromValue(Parts(part, (Budget.MaxDecodedBytes / (2 << 20)) + 2));
        writer = new WireWriter();
        over.Encode(classPart, writer);
        var overBytes = writer.ToArray();
        Assert.Throws<DecodeException>(() =>
        {
            var reader = new WireReader(overBytes);
            InstanceNoClass.Decode(ref reader, classPart);
        });
    }
}
