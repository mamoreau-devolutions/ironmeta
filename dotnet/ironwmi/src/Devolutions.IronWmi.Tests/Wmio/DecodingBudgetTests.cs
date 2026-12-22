using System.Buffers.Binary;
using System.Diagnostics;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Tests.Pdu;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Wmio;

/// <summary>Small messages that would decode to much more than they hold.</summary>
public class DecodingBudgetTests
{
    /// <summary>Many properties whose values are one array of the heap.</summary>
    [Fact]
    public void SharedArraysAreBounded()
    {
        const int count = 200;
        var bytes = SharedValues(count, CimType.ArrayOf(CimBaseType.Uint8), new CimValue.Array(
            [.. Enumerable.Repeat(new CimValue.Uint8(1), 100_000)]), new CimValue.Array([]));
        Assert.True(bytes.Length < 200_000);
        Assert.Equal(DecodeErrorKind.Unsupported, Assert.Throws<DecodeException>(() => ObjectBlock.DecodeExact(bytes)).Kind);
    }

    /// <summary>Many methods with one set of qualifiers.</summary>
    [Fact]
    public void SharedQualifiersAreBounded()
    {
        const int count = 2000;
        var classType = new ClassType();
        classType.Current.Class.Name = "A";
        classType.Current.Methods = [.. Enumerable.Range(0, count).Select(_ => new Method("key"))];
        classType.Current.Methods[0].Qualifiers =
            [.. Enumerable.Range(0, 10_000).Select(_ => Qualifier.Flag("key", QualifierFlavor.None))];
        var bytes = ObjectBlock.Class(classType).Encode();

        // The parent part and its methods, then the class part: the descriptions of the methods come next.
        var at = 1;
        for (var i = 0; i < 3; i++)
        {
            at += (int)BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(at));
        }

        at += 8;
        for (var i = 1; i < count; i++)
        {
            bytes.AsSpan(at + 12, 4).CopyTo(bytes.AsSpan(at + (i * 24) + 12));
        }

        Assert.True(bytes.Length < 250_000);
        Assert.Equal(DecodeErrorKind.Unsupported, Assert.Throws<DecodeException>(() => ObjectBlock.DecodeExact(bytes)).Kind);
    }

    /// <summary>What an array of legitimate size costs stays within the budget.</summary>
    [Fact]
    public void LargeArraysAreAccepted()
    {
        var instance = Arrays(1, CimType.ArrayOf(CimBaseType.Uint8), new CimValue.Array(
            [.. Enumerable.Repeat(new CimValue.Uint8(1), 4_000_000)]), new CimValue.Array([]));
        Assert.Equal(instance, ObjectBlock.DecodeExact(ObjectBlock.Instance(instance).Encode()).AsInstance());
    }

    /// <summary>The objects of a page share a bound: each alone is within that of an object.</summary>
    [Fact]
    public void ThePagesOfAnEnumerationAreBounded()
    {
        // 20 MB of text each.
        var bytes = SharedValues(
            1000,
            CimBaseType.String,
            new CimValue.String(new string('x', 20_000)),
            new CimValue.String(""));
        EncodingUnit unit = ObjectBlock.DecodeExact(bytes);
        var raw = Unit(bytes);
        Assert.Equal(unit, Assert.Single(EnumNextResponse.Decode(Page(raw, 1)).Objects));
        Assert.ThrowsAny<IronMeta.Core.WireFormatException>(() => EnumNextResponse.Decode(Page(raw, 30)));

        // The same in the arrays of the network-optimized enumerator.
        Assert.Equal(unit, Assert.Single(new ObjectArrayDecoder().Decode(Array(bytes, 1))));
        Assert.ThrowsAny<IronMeta.Core.WireFormatException>(() => new ObjectArrayDecoder().Decode(Array(bytes, 30)));
    }

    /// <summary>A class that is small only until it is decoded, and instances sent without it.</summary>
    [Fact]
    public void CopiesOfAClassCountAsDecoded()
    {
        const int count = 400;
        var embedded = Samples.Instance("Big", ("Name", new CimValue.String(new string('x', 40_000))));
        var small = Samples.Instance("Small");

        // The class of an instance, whose default values are all one object.
        var instance = new InstanceType
        {
            Class = new ClassPart
            {
                Name = "A",
                Properties = [.. Enumerable.Range(0, count).Select(i => new Property($"P{i:D4}", CimBaseType.Object, (ushort)i, 0)
                {
                    Nd = NdFlags.None,
                    Default = new CimValue.Object(ObjectBlock.Instance(i == 0 ? embedded : small)),
                })],
            },
        };
        instance = InstanceType.OfClass(instance.Class);
        var bytes = ObjectBlock.Instance(instance).Encode();

        // Flags; the lengths, name, derivation, qualifiers and lookup table of the class; its NdTable; the values.
        var at = 1 + 13 + 4 + 4 + 4 + (8 * count) + ClassPart.NdTableLength(count);
        for (var i = 1; i < count; i++)
        {
            bytes.AsSpan(at, 4).CopyTo(bytes.AsSpan(at + (4 * i)));
        }

        var first = ObjectBlock.DecodeExact(bytes);
        Assert.Equal(embedded, ((CimValue.Object)first.AsInstance()!.Get("P0399")!).Value.AsInstance());
        var array = new ObjectArrayEncoder().Encode(Enumerable.Repeat<EncodingUnit>(first, 11));
        Assert.True(array.Length < 200_000);
        Assert.ThrowsAny<IronMeta.Core.WireFormatException>(() => new ObjectArrayDecoder().Decode(array));
    }

    /// <summary>The time to read an instance does not grow with the square of its properties.</summary>
    [Fact]
    public void InstancesWithManyProperties()
    {
        var names = Enumerable.Range(0, 60_000).Select(i => $"P{i:D6}").ToArray();
        var instance = Samples.Instance("A", [.. names.Select(n => (n, (CimValue)new CimValue.String(n)))]);
        var start = Stopwatch.StartNew();
        Assert.Equal(names, WmiRow.From(instance).Values);
        Assert.True(start.Elapsed < TimeSpan.FromSeconds(2), $"{start.Elapsed}");
    }

    private static InstanceType Arrays(int count, CimType type, CimValue first, CimValue others) => new()
    {
        Class = new ClassPart
        {
            Name = "A",
            Properties = [.. Enumerable.Range(0, count).Select(i => new Property($"P{i:D4}", type, (ushort)i, 0))],
        },
        Instance = new InstancePart
        {
            ClassName = "A",
            Values = [.. Enumerable.Range(0, count).Select(i => InstanceProperty.FromValue(i == 0 ? first : others))],
        },
    };

    /// <summary>An object whose properties all refer to the value of the first.</summary>
    private static byte[] SharedValues(int count, CimType type, CimValue first, CimValue others)
    {
        var bytes = ObjectBlock.Instance(Arrays(count, type, first, others)).Encode();

        // The flags and the class; the length, flags and name of the instance; its NdTable.
        var at = 1 + (int)BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(1)) + 9 + ClassPart.NdTableLength(count);
        for (var i = 1; i < count; i++)
        {
            bytes.AsSpan(at, 4).CopyTo(bytes.AsSpan(at + (4 * i)));
        }

        return bytes;
    }

    private static byte[] Unit(byte[] block)
    {
        var unit = new byte[8 + block.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(unit, EncodingUnit.Signature);
        BinaryPrimitives.WriteInt32LittleEndian(unit.AsSpan(4), block.Length);
        block.CopyTo(unit, 8);
        return unit;
    }

    /// <summary>A page of <paramref name="count"/> objects, encoded as they are.</summary>
    private static byte[] Page(byte[] unit, int count) => Samples.Response(e =>
    {
        var pointer = new IronMsrpc.Dcom.MInterfacePointer(new IronMsrpc.Dcom.ObjRef.Custom(
            WmiId.IidWbemClassObject, WmiId.ClsidWbemClassObjectUnmarshaler, unit));
        e.WriteValue(
            IronMsrpc.Ndr.NdrType.ConformantVarying(IronMsrpc.Ndr.NdrType.Unique(IronMsrpc.Dcom.MInterfacePointer.Ndr)),
            new([.. Enumerable.Repeat<IronMsrpc.Dcom.MInterfacePointer?>(pointer, count)], (uint)count));
        e.WriteUInt32((uint)count);
        e.WriteUInt32(0);
    });

    /// <summary>An ObjectArray with <paramref name="count"/> instances, each with its class.</summary>
    private static byte[] Array(byte[] block, int count)
    {
        var array = new IronMeta.Core.WireWriter();
        var size = 9 + 24 + block.Length;
        array.WriteBytes(new ObjectArrayEncoder().Encode([]).AsSpan(0, 42));
        array.WriteUInt32LittleEndian((uint)count);
        for (var i = 0; i < count; i++)
        {
            array.WriteUInt32LittleEndian(9);
            array.WriteUInt32LittleEndian((uint)size - 9);
            array.WriteByte(2);
            array.WriteUInt32LittleEndian(24);
            array.WriteUInt32LittleEndian((uint)block.Length);
            array.WriteGuid(new Guid(1, 2, 3, new byte[8]));
            array.WriteBytes(block);
        }

        return array.ToArray();
    }
}
