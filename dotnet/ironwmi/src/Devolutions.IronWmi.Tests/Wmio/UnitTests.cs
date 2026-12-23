using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Wmio;

/// <summary>The <c>#[cfg(test)]</c> unit tests of string.rs, heap.rs, cim.rs, qualifier.rs and class.rs.</summary>
public class UnitTests
{
    private static void StringRoundtrip(string s, byte[] expected)
    {
        var writer = new WireWriter();
        EncodedString.Write(writer, s);
        Assert.Equal(expected, writer.ToArray());
        Assert.Equal(expected.Length, EncodedString.EncodedLength(s));
        var reader = new WireReader(expected);
        Assert.Equal(s, EncodedString.Read(ref reader));
        Assert.True(reader.IsEmpty);
    }

    private static DecodeException ReadStringError(byte[] bytes)
    {
        try
        {
            var reader = new WireReader(bytes);
            EncodedString.Read(ref reader);
        }
        catch (DecodeException e)
        {
            return e;
        }

        throw new InvalidOperationException("no error");
    }

    [Fact]
    public void CompressedStrings()
    {
        // [MS-WMIO] 3: the class name "Base".
        StringRoundtrip("Base", [0x00, 0x42, 0x61, 0x73, 0x65, 0x00]);
        StringRoundtrip("", [0x00, 0x00]);
        StringRoundtrip("é", [0x00, 0xE9, 0x00]);
    }

    [Fact]
    public void Utf16Strings() => StringRoundtrip("€1", [0x01, 0xAC, 0x20, 0x31, 0x00, 0x00, 0x00]);

    [Fact]
    public void MalformedStrings()
    {
        Assert.True(ReadStringError([0x00, 0x41]).IsIncomplete);
        ReadStringError([0x01, 0x41, 0x00]);
        Assert.Equal(DecodeErrorKind.InvalidField, ReadStringError([0x02, 0x00]).Kind);
    }

    [Fact]
    public void UnpairedSurrogatesAreReplaced()
    {
        var reader = new WireReader(new byte[] { 0x01, 0x00, 0xD8, 0x41, 0x00, 0x00, 0x00 });
        Assert.Equal("\uFFFDA", EncodedString.Read(ref reader));
    }

    [Fact]
    public void Dictionary()
    {
        Assert.Equal(10u, EncodedString.DictionaryIndex("CIMTYPE"));
        Assert.Equal(1u, EncodedString.DictionaryIndex("key"));
        Assert.Null(EncodedString.DictionaryIndex("Key"));
    }

    [Fact]
    public void HeapStringsAndDictionary()
    {
        var heap = new HeapBuilder();
        Assert.Equal(0u, heap.PushString("Base"));
        Assert.Equal(0x8000_000Au, heap.PushString("CIMTYPE"));
        Assert.Equal(6u, heap.PushString("Id"));
        Assert.Equal(Heap.NullRef, heap.PushOptionalString(null));
        var bytes = heap.ToArray();
        var reader = new HeapReader(bytes, new DecodeBudget());
        Assert.Equal("Base", reader.String("t", 0));
        Assert.Equal("Id", reader.String("t", 6));
        Assert.Equal("dynamic", reader.String("t", 0x8000_0007));
        Assert.Null(reader.String("t", Heap.NullRef));
        Assert.Throws<DecodeException>(() => new HeapReader(bytes, new DecodeBudget()).String("t", 0x8000_0020));
        Assert.Throws<DecodeException>(() => new HeapReader(bytes, new DecodeBudget()).String("t", 10));
        Assert.Throws<DecodeException>(
            () => new HeapReader(bytes, new DecodeBudget()).RequiredString("t", "f", Heap.NullRef));
    }

    [Fact]
    public void HeapReserveAndPatch()
    {
        var heap = new HeapBuilder();
        var slot = heap.Reserve(4);
        var s = heap.PushString("x");
        heap.Patch(slot, BitConverter.GetBytes(s));
        Assert.Equal(new byte[] { 4, 0, 0, 0, 0x00, (byte)'x', 0x00 }, heap.ToArray());
    }

    [Fact]
    public void HeapLength()
    {
        var writer = new WireWriter();
        Heap.WriteHeap(writer, [1, 2]);
        var bytes = writer.ToArray();
        Assert.Equal(new byte[] { 2, 0, 0, 0x80, 1, 2 }, bytes);
        var cursor = new ReadCursor(bytes);
        Assert.Equal(new byte[] { 1, 2 }, Heap.ReadHeap("t", ref cursor).ToArray());
        Assert.Throws<DecodeException>(() =>
        {
            var bad = new ReadCursor(new byte[] { 2, 0, 0, 0, 1, 2 });
            Heap.ReadHeap("t", ref bad);
        });
    }

    [Fact]
    public void CimTypeWireValues()
    {
        Assert.Equal(0x2008u, CimType.ArrayOf(CimBaseType.String).ToUInt32());
        Assert.Equal(0x2013u, CimType.ArrayOf(CimBaseType.Uint32).ToUInt32());
        Assert.Equal(CimType.ArrayOf(CimBaseType.Uint32), CimType.FromUInt32("t", 0x6013));
        Assert.Throws<DecodeException>(() => CimType.FromUInt32("t", 0x77));
        Assert.Equal(1, CimType.Scalar(CimBaseType.Sint8).InlineSize);
        Assert.Equal(4, CimType.ArrayOf(CimBaseType.Real64).InlineSize);
    }

    private static void ValueRoundtrip(CimType type, CimValue value)
    {
        var heap = new HeapBuilder();
        var inline = new WireWriter();
        Cim.EncodeValue(type, value, heap, inline);
        Assert.Equal(type.InlineSize, inline.Length);
        var heapBytes = heap.ToArray();
        var reader = new HeapReader(heapBytes, new DecodeBudget());
        var cursor = new ReadCursor(inline.WrittenSpan);
        Assert.Equal(value, Cim.DecodeValue(type, ref cursor, reader, 0));
    }

    [Fact]
    public void ValueRoundtrips()
    {
        ValueRoundtrip(CimBaseType.Sint8, new CimValue.Sint8(-5));
        ValueRoundtrip(CimBaseType.Uint8, new CimValue.Uint8(200));
        ValueRoundtrip(CimBaseType.Sint16, new CimValue.Sint16(-300));
        ValueRoundtrip(CimBaseType.Uint16, new CimValue.Uint16(60000));
        ValueRoundtrip(CimBaseType.Sint32, new CimValue.Sint32(-70000));
        ValueRoundtrip(CimBaseType.Uint32, new CimValue.Uint32(0xDEAD_BEEF));
        ValueRoundtrip(CimBaseType.Sint64, new CimValue.Sint64(long.MinValue));
        ValueRoundtrip(CimBaseType.Uint64, new CimValue.Uint64(ulong.MaxValue));
        ValueRoundtrip(CimBaseType.Real32, new CimValue.Real32(1.5f));
        ValueRoundtrip(CimBaseType.Real64, new CimValue.Real64(-2.25));
        ValueRoundtrip(CimBaseType.Boolean, new CimValue.Boolean(true));
        ValueRoundtrip(CimBaseType.Boolean, new CimValue.Boolean(false));
        ValueRoundtrip(CimBaseType.Char16, new CimValue.Char16(0x20AC));
        ValueRoundtrip(CimBaseType.String, new CimValue.String("Win32_Process"));
        ValueRoundtrip(CimBaseType.String, new CimValue.String("ünï€ode"));
        ValueRoundtrip(CimBaseType.DateTime, new CimValue.DateTime("20261220120000.000000+000"));
        ValueRoundtrip(CimBaseType.Reference, new CimValue.Reference("Win32_Service.Name=\"x\""));
        ValueRoundtrip(
            CimType.ArrayOf(CimBaseType.Uint32), new CimValue.Array([new CimValue.Uint32(1), new CimValue.Uint32(2)]));
        ValueRoundtrip(CimType.ArrayOf(CimBaseType.Boolean), new CimValue.Array([new CimValue.Boolean(true)]));
        ValueRoundtrip(CimType.ArrayOf(CimBaseType.Sint64), new CimValue.Array([]));
        ValueRoundtrip(
            CimType.ArrayOf(CimBaseType.String),
            new CimValue.Array([new CimValue.String("fast"), new CimValue.String("key")]));
    }

    [Fact]
    public void MismatchedValueIsRejected()
    {
        var heap = new HeapBuilder();
        var inline = new WireWriter();
        Assert.Throws<EncodeException>(() => Cim.EncodeValue(CimBaseType.Uint32, new CimValue.Sint32(1), heap, inline));
        Assert.Throws<EncodeException>(() => Cim.EncodeValue(
            CimType.ArrayOf(CimBaseType.Uint32), new CimValue.Array([new CimValue.Sint8(1)]), heap, inline));
    }

    [Fact]
    public void NullHeapReferenceIsNull()
    {
        var bytes = BitConverter.GetBytes(Heap.NullRef);
        foreach (var type in new[] { (CimType)CimBaseType.String, CimType.ArrayOf(CimBaseType.Uint8), CimBaseType.Object })
        {
            var reader = new HeapReader([], new DecodeBudget());
            var cursor = new ReadCursor(bytes);
            Assert.Null(Cim.DecodeValue(type, ref cursor, reader, 0));
        }
    }

    [Fact]
    public void ValuesHaveNoDictionaryReferences()
    {
        foreach (var text in new[] { "", "key", "read" })
        {
            var inline = new WireWriter();
            Cim.EncodeValue(CimBaseType.String, new CimValue.String(text), new HeapBuilder(), inline);
            Assert.Equal(new byte[4], inline.WrittenSpan.ToArray());
        }
    }

    [Fact]
    public void NullElements()
    {
        static CimValue Of(CimValue item) => new CimValue.Array([CimValue.Null.Instance, item, CimValue.Null.Instance]);
        foreach (var (type, value) in new (CimBaseType, CimValue)[]
        {
            (CimBaseType.String, Of(new CimValue.String("a"))),
            (CimBaseType.Reference, Of(new CimValue.Reference("A=@"))),
            (CimBaseType.DateTime, new CimValue.Array([CimValue.Null.Instance])),
        })
        {
            var heap = new HeapBuilder();
            var inline = new WireWriter();
            Cim.EncodeValue(CimType.ArrayOf(type), value, heap, inline);
            var cursor = new ReadCursor(inline.WrittenSpan);
            Assert.Equal(
                value,
                Cim.DecodeValue(CimType.ArrayOf(type), ref cursor, new HeapReader(heap.ToArray(), new DecodeBudget()), 0));
        }

        Assert.True(Of(new CimValue.String("d")).TryConform(CimType.ArrayOf(CimBaseType.DateTime), out var dates));
        Assert.Equal(Of(new CimValue.DateTime("d")), dates);

        // Numbers have no NULL, and a value that is NULL is an absent one.
        foreach (var (type, value) in new (CimType, CimValue)[]
        {
            (CimType.ArrayOf(CimBaseType.Uint8), Of(new CimValue.Uint8(1))),
            (CimBaseType.String, CimValue.Null.Instance),
        })
        {
            Assert.False(value.TryConform(type, out _));
            Assert.Throws<EncodeException>(() => Cim.EncodeValue(type, value, new HeapBuilder(), new WireWriter()));
        }
    }

    [Fact]
    public void OversizedArrayIsRejected()
    {
        // ArrayCount of 0x40000000 with no elements.
        Assert.Throws<DecodeException>(() =>
        {
            var reader = new HeapReader(new byte[] { 0x00, 0x00, 0x00, 0x40 }, new DecodeBudget());
            var cursor = new ReadCursor(new byte[4]);
            Cim.DecodeValue(CimType.ArrayOf(CimBaseType.Uint32), ref cursor, reader, 0);
        });
    }

    [Fact]
    public void KeyPropertyQualifiers()
    {
        // [MS-WMIO] 3: the qualifiers of `Base.Id`, at heap offset 0x18, and the string "sint32" at 0x34.
        var heapBytes = new List<byte>(new byte[0x18]);
        heapBytes.AddRange([
            0x1C, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x80, 0x03, 0x08, 0x00, 0x00, 0x00, 0x34, 0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x80, 0x13, 0x0B, 0x00, 0x00, 0x00, 0xFF, 0xFF,
        ]);
        heapBytes.AddRange([0x00, (byte)'s', (byte)'i', (byte)'n', (byte)'t', (byte)'3', (byte)'2', 0x00]);
        var bytes = heapBytes.ToArray();
        var heap = new HeapReader(bytes, new DecodeBudget());
        var cursor = new ReadCursor(bytes.AsSpan(0x18));
        var qualifiers = Qualifier.DecodeSet(ref cursor, heap, 0);
        Assert.Equal(
            [
                Qualifier.CimTypeQualifier("sint32"),
                Qualifier.Flag(
                    "key",
                    QualifierFlavor.PropagateToInstance | QualifierFlavor.PropagateToDerivedClass
                    | QualifierFlavor.NotOverridable),
            ],
            qualifiers);
        Assert.Equal(8, cursor.Length);

        // Pushed after 0x18 octets of other items, the set encodes to the same octets.
        var builder = new HeapBuilder();
        builder.Reserve(0x18);
        Assert.Equal(0x18u, Qualifier.PushSet(qualifiers, builder));
        Assert.Equal(bytes, builder.ToArray());
    }

    [Fact]
    public void FindQualifierIsCaseInsensitive()
    {
        Qualifier[] qualifiers = [Qualifier.Flag("Key", QualifierFlavor.None)];
        Assert.NotNull(Qualifier.Find(qualifiers, "key"));
        Assert.Null(Qualifier.Find(qualifiers, "abstract"));
    }

    [Fact]
    public void ShortQualifierEncodingLengthIsRejected() =>
        Assert.Throws<DecodeException>(() =>
        {
            var heap = new HeapReader([], new DecodeBudget());
            var cursor = new ReadCursor(new byte[] { 3, 0, 0, 0 });
            Qualifier.DecodeSet(ref cursor, heap, 0);
        });

    [Fact]
    public void NdTableSizeAndBits()
    {
        Assert.Equal(0, ClassPart.NdTableLength(0));
        Assert.Equal(1, ClassPart.NdTableLength(1));
        Assert.Equal(1, ClassPart.NdTableLength(4));
        Assert.Equal(2, ClassPart.NdTableLength(5));
        // [MS-WMIO] 3: the NdTable 0x47 of MyClass.
        byte[] table = [0x47];
        Assert.Equal(NdFlags.Null | NdFlags.Default, ClassPart.ReadNd(table, 0));
        Assert.Equal(NdFlags.Null, ClassPart.ReadNd(table, 1));
        Assert.Equal(NdFlags.None, ClassPart.ReadNd(table, 2));
        Assert.Equal(NdFlags.Null, ClassPart.ReadNd(table, 3));
        var rebuilt = new byte[1];
        NdFlags[] flags = [NdFlags.Null | NdFlags.Default, NdFlags.Null, NdFlags.None, NdFlags.Null];
        for (var i = 0; i < flags.Length; i++)
        {
            ClassPart.WriteNd(rebuilt, i, flags[i]);
        }

        Assert.Equal(table, rebuilt);
    }

    [Fact]
    public void CanonicalLayoutFollowsDeclarationOrder()
    {
        Property[] properties =
        [
            new("Array", CimType.ArrayOf(CimBaseType.Uint32), 3, 1),
            new("Flag", CimBaseType.Boolean, 1, 1),
            new("Big", CimBaseType.Uint64, 2, 1),
            new("Id", CimBaseType.Sint32, 0, 0),
        ];
        var layout = ValueLayout.Canonical("t", properties);
        Assert.Equal(new uint[] { 14, 4, 6, 0 }, layout.Offsets);
        Assert.Equal(18, layout.ValueTableLength);
    }

    [Fact]
    public void MethodsPartRoundtrip()
    {
        List<Method> methods =
        [
            new("Restart")
            {
                Origin = 2,
                Qualifiers = [Qualifier.Flag("execute", QualifierFlavor.None)],
            },
        ];
        var writer = new WireWriter();
        Method.EncodeMethodsPart(methods, writer);
        var cursor = new ReadCursor(writer.WrittenSpan);
        Assert.Equal(methods, Method.DecodeMethodsPart(ref cursor, 0, new DecodeBudget()));

        var empty = new WireWriter();
        Method.EncodeMethodsPart([], empty);
        Assert.Equal(new byte[] { 0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80 }, empty.ToArray());
    }

    [Fact]
    public void DeclarationOrderOutOfRangeIsRejected()
    {
        var classPart = new ClassPart { Name = "C", Properties = [new("P", CimBaseType.Uint8, 1, 0)] };
        Assert.Throws<EncodeException>(() => classPart.Encode(new WireWriter()));
    }
}
