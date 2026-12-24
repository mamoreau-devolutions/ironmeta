using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Tests.Ndr;

/// <summary>The vectors of the Rust crate <c>ironmsrpc-ndr</c>, most from MS-RPCE and MIDL-generated stubs.</summary>
public class NdrTests
{
    private const NdrSyntax Ndr20 = NdrSyntax.Ndr20;
    private const NdrSyntax Ndr64 = NdrSyntax.Ndr64;

    public static TheoryData<NdrSyntax> Both => [Ndr20, Ndr64];

    /// <summary>Encodes, decodes and encodes again: the same bytes hold the same value.</summary>
    private static byte[] RoundTrip<T>(NdrSyntax syntax, NdrType<T> type, T value)
    {
        var bytes = type.Encode(syntax, value);
        Assert.Equal(bytes, type.Encode(syntax, type.Decode(syntax, bytes)));
        return bytes;
    }

    private static byte[] Concat(params byte[][] parts) => [.. parts.SelectMany(p => p)];

    private static byte[] Le(params uint[] values)
    {
        var bytes = new byte[values.Length * 4];
        for (var i = 0; i < values.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(i * 4), values[i]);
        }

        return bytes;
    }

    private sealed class StructWithPad
    {
        public int L { get; set; }

        public short S { get; set; }

        public static readonly NdrType<StructWithPad> Ndr = Struct<StructWithPad>()
            .Field(I32, s => s.L, (s, v) => s.L = v)
            .Field(I16, s => s.S, (s, v) => s.S = v);
    }

    [Fact]
    public void Ndr64TrailingGap()
    {
        // MS-RPCE 4.8: the structure is padded to 8 bytes in NDR64, a multiple of its alignment (4).
        var value = new StructWithPad { L = -1, S = 2 };
        Assert.Equal([0xFF, 0xFF, 0xFF, 0xFF, 2, 0], RoundTrip(Ndr20, StructWithPad.Ndr, value));
        Assert.Equal([0xFF, 0xFF, 0xFF, 0xFF, 2, 0, 0, 0], RoundTrip(Ndr64, StructWithPad.Ndr, value));
    }

    [Fact]
    public void RpcUnicodeString()
    {
        // MS-RPCE 4.7.
        Assert.Equal(
            [
                6, 0, 6, 0, // Length, MaximumLength
                0, 0, 2, 0, // referent ID
                3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, // maximum count, offset, actual count
                (byte)'a', 0, (byte)'b', 0, (byte)'c', 0,
            ],
            RoundTrip(Ndr20, UnicodeString, "abc"));
        Assert.Equal(
            [
                6, 0, 6, 0, 0, 0, 0, 0, // Length, MaximumLength, padding to the pointer
                0, 0, 2, 0, 0, 0, 0, 0, // referent ID
                3, 0, 0, 0, 0, 0, 0, 0, // maximum count
                0, 0, 0, 0, 0, 0, 0, 0, // offset
                3, 0, 0, 0, 0, 0, 0, 0, // actual count
                (byte)'a', 0, (byte)'b', 0, (byte)'c', 0,
            ],
            RoundTrip(Ndr64, UnicodeString, "abc"));
        foreach (var syntax in new[] { Ndr20, Ndr64 })
        {
            foreach (var value in new[] { null, "", "abc", "wïde" })
            {
                RoundTrip(syntax, UnicodeString, value);
                Assert.Equal(value, UnicodeString.Decode(syntax, UnicodeString.Encode(syntax, value)));
            }
        }
    }

    [Fact]
    public void RpcUnicodeStringIgnoresExtraCapacity()
    {
        // MaximumLength 8 (4 characters), Length 2 (1 character).
        byte[] bytes = [2, 0, 8, 0, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, (byte)'x', 0];
        Assert.Equal("x", UnicodeString.Decode(Ndr20, bytes));
    }

    // The srvsvc NetrShareEnum call (MS-SRVS 3.1.4.8) at level 1: unique pointers, a union, a conformant array of
    // structures whose members point to strings.
    private sealed class ShareInfo1
    {
        public string? NetName { get; set; }

        public uint Type { get; set; }

        public string? Remark { get; set; }

        public static readonly NdrType<ShareInfo1> Ndr = Struct<ShareInfo1>()
            .Field(Unique(WideString), s => s.NetName, (s, v) => s.NetName = v)
            .Field(U32, s => s.Type, (s, v) => s.Type = v)
            .Field(Unique(WideString), s => s.Remark, (s, v) => s.Remark = v);
    }

    private sealed class ShareInfo1Container
    {
        public uint EntriesRead { get; set; }

        public ShareInfo1[]? Buffer { get; set; }

        public static readonly NdrType<ShareInfo1Container> Ndr = Struct<ShareInfo1Container>()
            .Field(U32, s => s.EntriesRead, (s, v) => s.EntriesRead = v)
            .Field(Unique(Conformant(ShareInfo1.Ndr)), s => s.Buffer, (s, v) => s.Buffer = v);
    }

    private abstract record ShareEnumUnion
    {
        public sealed record Level1(ShareInfo1Container? Container) : ShareEnumUnion;

        public sealed record Level2(uint? Value) : ShareEnumUnion;

        public static readonly NdrUnion<ShareEnumUnion> Ndr = Union<ShareEnumUnion>(NdrDiscriminant.UInt32)
            .Arm<Level1, ShareInfo1Container?>(1, Unique(ShareInfo1Container.Ndr), a => a.Container, v => new(v))
            .Arm<Level2, uint?>(2, UniqueValue(U32), a => a.Value, v => new(v));
    }

    private sealed class ShareEnumStruct
    {
        public uint Level { get; set; }

        public ShareEnumUnion ShareInfo { get; set; } = new ShareEnumUnion.Level1(null);

        public static readonly NdrType<ShareEnumStruct> Ndr = Struct<ShareEnumStruct>()
            .Field(U32, s => s.Level, (s, v) => s.Level = v)
            .Field(ShareEnumUnion.Ndr, s => s.ShareInfo, (s, v) => s.ShareInfo = v);
    }

    private static byte[] EncodeShareEnumRequest(NdrSyntax syntax)
    {
        var e = new NdrEncoder(syntax);
        e.WriteValue(Unique(WideString), "\\\\srv");
        e.WriteValue(ShareEnumStruct.Ndr, new ShareEnumStruct
        {
            Level = 1,
            ShareInfo = new ShareEnumUnion.Level1(new ShareInfo1Container()),
        });
        e.WriteValue(U32, uint.MaxValue);
        e.WriteValue(UniqueValue(U32), 0u);
        return e.ToArray();
    }

    private static void CheckShareEnumRequest(NdrSyntax syntax, byte[] bytes)
    {
        var d = new NdrDecoder(syntax, bytes);
        Assert.Equal("\\\\srv", d.ReadValue(Unique(WideString)));
        var info = d.ReadValue(ShareEnumStruct.Ndr);
        Assert.Equal(1u, info.Level);
        var container = Assert.IsType<ShareEnumUnion.Level1>(info.ShareInfo).Container;
        Assert.Equal(0u, container?.EntriesRead);
        Assert.Null(container?.Buffer);
        Assert.Equal(uint.MaxValue, d.ReadValue(U32));
        Assert.Equal(0u, d.ReadValue(UniqueValue(U32)));
        Assert.Equal(0, d.Remaining);
    }

    [Fact]
    public void ShareEnumRequest()
    {
        var bytes = EncodeShareEnumRequest(Ndr20);
        Assert.Equal(
            [
                0x00, 0x00, 0x02, 0x00, // ServerName referent ID
                6, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, // maximum count, offset, actual count
                (byte)'\\', 0, (byte)'\\', 0, (byte)'s', 0, (byte)'r', 0, (byte)'v', 0, 0, 0,
                1, 0, 0, 0, // Level
                1, 0, 0, 0, // union discriminant
                0x04, 0x00, 0x02, 0x00, // Level1 container referent ID
                0, 0, 0, 0, // EntriesRead
                0, 0, 0, 0, // Buffer: null
                0xFF, 0xFF, 0xFF, 0xFF, // PreferedMaximumLength
                0x08, 0x00, 0x02, 0x00, // ResumeHandle referent ID
                0, 0, 0, 0, // *ResumeHandle
            ],
            bytes);
        CheckShareEnumRequest(Ndr20, bytes);

        bytes = EncodeShareEnumRequest(Ndr64);
        Assert.Equal(
            [
                0x00, 0x00, 0x02, 0x00, 0, 0, 0, 0, // ServerName referent ID
                6, 0, 0, 0, 0, 0, 0, 0, // maximum count
                0, 0, 0, 0, 0, 0, 0, 0, // offset
                6, 0, 0, 0, 0, 0, 0, 0, // actual count
                (byte)'\\', 0, (byte)'\\', 0, (byte)'s', 0, (byte)'r', 0, (byte)'v', 0, 0, 0,
                0, 0, 0, 0, // padding to the structure alignment (8, from the union's pointer arms)
                1, 0, 0, 0, // Level
                0, 0, 0, 0, // padding to the union alignment
                1, 0, 0, 0, // union discriminant
                0, 0, 0, 0, // padding to the arm alignment
                0x04, 0x00, 0x02, 0x00, 0, 0, 0, 0, // Level1 container referent ID
                0, 0, 0, 0, // EntriesRead
                0, 0, 0, 0, // padding to the pointer
                0, 0, 0, 0, 0, 0, 0, 0, // Buffer: null
                0xFF, 0xFF, 0xFF, 0xFF, // PreferedMaximumLength
                0, 0, 0, 0, // padding to the pointer
                0x08, 0x00, 0x02, 0x00, 0, 0, 0, 0, // ResumeHandle referent ID
                0, 0, 0, 0, // *ResumeHandle
            ],
            bytes);
        CheckShareEnumRequest(Ndr64, bytes);
    }

    [Fact]
    public void ShareEnumResponseOrder()
    {
        var info = new ShareEnumStruct
        {
            Level = 1,
            ShareInfo = new ShareEnumUnion.Level1(new ShareInfo1Container
            {
                EntriesRead = 2,
                Buffer =
                [
                    new ShareInfo1 { NetName = "C$", Type = 0x8000_0000, Remark = "" },
                    new ShareInfo1 { NetName = "IPC$", Type = 0x8000_0003 },
                ],
            }),
        };
        Assert.Equal(
            [
                1, 0, 0, 0, 1, 0, 0, 0, // Level, discriminant
                0x00, 0x00, 0x02, 0x00, // container referent ID
                2, 0, 0, 0, // EntriesRead
                0x04, 0x00, 0x02, 0x00, // Buffer referent ID
                2, 0, 0, 0, // conformance of the array
                0x08, 0x00, 0x02, 0x00, 0, 0, 0, 0x80, 0x0C, 0x00, 0x02, 0x00, // [0]: netname, type, remark
                0x10, 0x00, 0x02, 0x00, 3, 0, 0, 0x80, 0, 0, 0, 0, // [1]: netname, type, null remark
                3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, (byte)'C', 0, (byte)'$', 0, 0, 0, // [0].netname
                0, 0, // alignment
                1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, // [0].remark
                0, 0, // alignment
                5, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, // [1].netname
                (byte)'I', 0, (byte)'P', 0, (byte)'C', 0, (byte)'$', 0, 0, 0,
            ],
            RoundTrip(Ndr20, ShareEnumStruct.Ndr, info));
        var decoded = ShareEnumStruct.Ndr.Decode(Ndr64, RoundTrip(Ndr64, ShareEnumStruct.Ndr, info));
        Assert.Equivalent(info, decoded, strict: true);
        var other = new ShareEnumStruct { Level = 2, ShareInfo = new ShareEnumUnion.Level2(7) };
        RoundTrip(Ndr20, ShareEnumStruct.Ndr, other);
    }

    private sealed class Inner
    {
        public ushort? Q { get; set; }

        public static readonly NdrType<Inner> Ndr =
            Struct<Inner>().Field(UniqueValue(U16), s => s.Q, (s, v) => s.Q = v);
    }

    private sealed class Outer
    {
        public Inner? A { get; set; }

        public uint? B { get; set; }

        public byte C { get; set; }

        public static readonly NdrType<Outer> Ndr = Struct<Outer>()
            .Field(Unique(Inner.Ndr), s => s.A, (s, v) => s.A = v)
            .Field(UniqueValue(U32), s => s.B, (s, v) => s.B = v)
            .Field(Ref(U8), s => s.C, (s, v) => s.C = v);
    }

    [Fact]
    public void DeferredReferentsAreDepthFirst()
    {
        var value = new Outer { A = new Inner { Q = 7 }, B = 9, C = 1 };
        Assert.Equal(
            [
                0x00, 0x00, 0x02, 0x00, 0x04, 0x00, 0x02, 0x00, 0x08, 0x00, 0x02, 0x00, // a, b, c
                0x0C, 0x00, 0x02, 0x00, // *a: q
                7, 0, // *q, before *b
                0, 0, 9, 0, 0, 0, // *b
                1, // *c
            ],
            RoundTrip(Ndr20, Outer.Ndr, value));
        RoundTrip(Ndr64, Outer.Ndr, value);

        // An embedded reference pointer is never null.
        Assert.Throws<WireFormatException>(() => Outer.Ndr.Decode(Ndr20, new byte[12]));
    }

    private sealed class Counted
    {
        public uint Count { get; set; }

        public ushort[] Data { get; set; } = [];

        public static readonly NdrType<Counted> Ndr = Struct<Counted>()
            .Field(U32, s => s.Count, (s, v) => s.Count = v)
            .Field(Conformant(U16), s => s.Data, (s, v) => s.Data = v);
    }

    private sealed class Nested
    {
        public byte Tag { get; set; }

        public Counted Counted { get; set; } = new();

        public static readonly NdrType<Nested> Ndr = Struct<Nested>()
            .Field(U8, s => s.Tag, (s, v) => s.Tag = v)
            .Field(NdrTests.Counted.Ndr, s => s.Counted, (s, v) => s.Counted = v);
    }

    [Fact]
    public void ConformanceIsHoisted()
    {
        var value = new Counted { Count = 3, Data = [1, 2, 3] };
        Assert.Equal(
            [3, 0, 0, 0, 3, 0, 0, 0, 1, 0, 2, 0, 3, 0], RoundTrip(Ndr20, Counted.Ndr, value));
        Assert.Equal(
            [3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1, 0, 2, 0, 3, 0], RoundTrip(Ndr64, Counted.Ndr, value));

        // The maximum count of a nested conformant structure goes in front of the outermost one.
        var nested = new Nested { Tag = 5, Counted = value };
        Assert.Equal(
            [3, 0, 0, 0, 5, 0, 0, 0, 3, 0, 0, 0, 1, 0, 2, 0, 3, 0], RoundTrip(Ndr20, Nested.Ndr, nested));
        RoundTrip(Ndr64, Nested.Ndr, nested);
        RoundTrip(Ndr20, Unique(Nested.Ndr), nested);
    }

    private sealed class Named
    {
        public ushort Id { get; set; }

        public string Name { get; set; } = "";

        public static readonly NdrType<Named> Ndr = Struct<Named>()
            .Field(U16, s => s.Id, (s, v) => s.Id = v)
            .Field(WideString, s => s.Name, (s, v) => s.Name = v);
    }

    [Fact]
    public void ConformantVaryingStringInStructure()
    {
        var value = new Named { Id = 1, Name = "ab" };
        Assert.Equal(
            [3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, (byte)'a', 0, (byte)'b', 0, 0, 0],
            RoundTrip(Ndr20, Named.Ndr, value));
        Assert.Equal(8 + 8 + 8 + 8 + 6, RoundTrip(Ndr64, Named.Ndr, value).Length);
    }

    private abstract record Value
    {
        public sealed record Short(ushort Number) : Value;

        public sealed record Hyper(ulong Number) : Value;

        public sealed record Empty : Value;

        public static readonly NdrUnion<Value> Ndr = Union<Value>(NdrDiscriminant.Enum)
            .Arm<Short, ushort>(1, U16, a => a.Number, v => new(v))
            .Arm<Hyper, ulong>(2, U64, a => a.Number, v => new(v))
            .Empty(3, () => new Empty());
    }

    [Fact]
    public void UnionAlignment()
    {
        var value = new Value.Short(0x0102);
        Assert.Equal([1, 0, 2, 1], RoundTrip(Ndr20, Value.Ndr, value));
        Assert.Equal([1, 0, 0, 0, 0, 0, 0, 0, 2, 1], RoundTrip(Ndr64, Value.Ndr, value));
        Assert.Equal(
            [2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0], RoundTrip(Ndr20, Value.Ndr, new Value.Hyper(1)));
        Assert.Equal([3, 0], RoundTrip(Ndr20, Value.Ndr, new Value.Empty()));
        Assert.Equal(2u, Value.Ndr.DiscriminantOf(new Value.Hyper(1)));
        var error = Assert.Throws<WireFormatException>(() => Value.Ndr.Decode(Ndr20, new byte[] { 9, 0 }));
        Assert.Contains("unknown arm 9", error.Message, StringComparison.Ordinal);
    }

    private sealed class Aliases
    {
        public uint? First { get; set; }

        public uint? Second { get; set; }

        public uint? Third { get; set; }

        public static readonly NdrType<Aliases> Ndr = Struct<Aliases>()
            .Field(FullValue(U32), s => s.First, (s, v) => s.First = v)
            .Field(FullValue(U32), s => s.Second, (s, v) => s.Second = v)
            .Field(FullValue(U32), s => s.Third, (s, v) => s.Third = v);
    }

    [Fact]
    public void FullPointersAlias()
    {
        // Both pointers have the same referent ID; the referent is transmitted once.
        byte[] bytes = [0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 0, 0, 42, 0, 0, 0];
        var value = Aliases.Ndr.Decode(Ndr20, bytes);
        Assert.Equal((42u, 42u, null), (value.First, value.Second, value.Third));

        // Encoding does not detect aliasing.
        Assert.Equal(
            [0, 0, 2, 0, 4, 0, 2, 0, 0, 0, 0, 0, 42, 0, 0, 0, 42, 0, 0, 0], Aliases.Ndr.Encode(Ndr20, value));
        RoundTrip(Ndr64, Aliases.Ndr, value);

        // The same referent as another type.
        var mixed = Struct<Mixed>()
            .Field(FullValue(U32), s => s.Number, (s, v) => s.Number = v)
            .Field(Full(WideString), s => s.Text, (s, v) => s.Text = v);
        byte[] twoTypes = [0, 0, 2, 0, 0, 0, 2, 0, 42, 0, 0, 0];
        Assert.Throws<WireFormatException>(() => mixed.Decode(Ndr20, twoTypes));
    }

    private sealed class Mixed
    {
        public uint? Number { get; set; }

        public string? Text { get; set; }
    }

    private sealed class Node
    {
        public uint Value { get; set; }

        public Node? Next { get; set; }

        public static readonly NdrType<Node> Ndr = Struct<Node>()
            .Field(U32, s => s.Value, (s, v) => s.Value = v)
            .Field(Unique(Recursive(() => Ndr!)), s => s.Next, (s, v) => s.Next = v);

        public static Node List(int length)
        {
            var node = new Node { Value = (uint)length };
            for (var i = length - 1; i >= 0; i--)
            {
                node = new Node { Value = (uint)i, Next = node };
            }

            return node;
        }
    }

    [Fact]
    public void LinkedList()
    {
        var list = new Node { Value = 1, Next = new Node { Value = 2, Next = new Node { Value = 3 } } };
        Assert.Equal(
            [1, 0, 0, 0, 0, 0, 2, 0, 2, 0, 0, 0, 4, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0],
            RoundTrip(Ndr20, Node.Ndr, list));
        RoundTrip(Ndr64, Node.Ndr, list);
    }

    /// <summary>A deep list fails to decode instead of overflowing the stack (a few bytes per node).</summary>
    [Fact]
    public void NestingIsBounded()
    {
        RoundTrip(Ndr20, Node.Ndr, Node.List(254));
        var bytes = Node.Ndr.Encode(Ndr20, Node.List(266));
        Assert.Throws<WireFormatException>(() => Node.Ndr.Decode(Ndr20, bytes));
    }

    /// <summary>
    /// Full pointers naming one large referent again and again: their total is bounded by the input's size.
    /// </summary>
    [Fact]
    public void FullPointerAliasesAreBounded()
    {
        static byte[]?[] Decode(int pointers, int referent)
        {
            var bytes = Concat(
                Le((uint)pointers),
                Le([.. Enumerable.Repeat(0x0002_0000u, pointers)]),
                Le((uint)referent),
                [.. Enumerable.Repeat((byte)7, referent)]);
            return Conformant(Full(ConformantBytes)).Decode(Ndr20, bytes);
        }

        var few = Decode(3, 100);
        Assert.Equal(3, few.Length);
        Assert.All(few, referent => Assert.Equal(100, referent?.Length));
        Assert.Throws<WireFormatException>(() => Decode(1000, 10_000));
    }

    /// <summary>
    /// The counts of an <c>RPC_UNICODE_STRING</c>'s buffer must match its lengths: a buffer of 1000 characters behind a
    /// <c>Length</c> of 2 is refused, as Windows refuses it.
    /// </summary>
    [Theory]
    [InlineData(4, 8, 4, 2, true)]
    [InlineData(2, 2, 1000, 1000, false)]
    [InlineData(4, 8, 4, 1, false)]
    [InlineData(4, 8, 8, 2, false)]
    [InlineData(8, 4, 2, 2, false)]
    public void UnicodeStringCountsMatchTheLengths(int length, int maximum, int maxCount, int actual, bool valid)
    {
        var bytes = Concat(
            Le((uint)(length | maximum << 16), 0x0002_0000, (uint)maxCount, 0, (uint)actual),
            [.. Enumerable.Repeat(new byte[] { 0x41, 0 }, actual).SelectMany(b => b)]);
        if (valid)
        {
            Assert.Equal("AA", UnicodeString.Decode(Ndr20, bytes));
        }
        else
        {
            Assert.Throws<WireFormatException>(() => UnicodeString.Decode(Ndr20, bytes));
        }
    }

    [Theory]
    [MemberData(nameof(Both))]
    public void PrimitivesAndArrays(NdrSyntax syntax)
    {
        RoundTrip(syntax, U64, 0x0102_0304_0506_0708ul);
        RoundTrip(syntax, I64, -2L);
        RoundTrip(syntax, F64, 1.5);
        RoundTrip(syntax, F32, -1.5f);
        RoundTrip(syntax, Bool, true);
        RoundTrip(syntax, Bool32, true);
        RoundTrip(syntax, I8, (sbyte)-3);
        RoundTrip(syntax, Fixed(U16, 3), [1, 2, 3]);
        RoundTrip(syntax, FixedBytes(3), [1, 2, 3]);
        RoundTrip(syntax, Conformant(UniqueValue(U32)), [1u, null, 3u]);
        RoundTrip(syntax, Conformant(U32), []);
        RoundTrip(syntax, AnsiString, "hello");
        Assert.Equal("hello", AnsiString.Decode(syntax, AnsiString.Encode(syntax, "hello")));
        RoundTrip(syntax, Unique(WideString), "wïde");
        RoundTrip(syntax, ConformantVarying(U8), new ConformantVaryingArray<byte>([1, 2, 3], 10, 2));
        RoundTrip(syntax, Varying(U16, 4), [1, 2]);
        RoundTrip(syntax, Enum16, (ushort)3);
        var guid = Guid.NewGuid();
        Assert.Equal(guid, Uuid.Decode(syntax, RoundTrip(syntax, Uuid, guid)));
    }

    [Fact]
    public void ArrayLayouts()
    {
        Assert.Equal([3, 0], Enum16.Encode(Ndr20, (ushort)3));
        Assert.Equal([3, 0, 0, 0], Enum16.Encode(Ndr64, (ushort)3));
        Assert.Equal([2, 0, 0, 0, 1, 2], ConformantBytes.Encode(Ndr20, [1, 2]));
        Assert.Equal([2, 0, 0, 0, 1, 2], Conformant(U8).Encode(Ndr20, [1, 2]));
        Assert.Equal([0, 0, 0, 0, 1, 0, 0, 0, 9], Varying(U8, 4).Encode(Ndr20, [9]));
        Assert.Throws<ArgumentException>(() => Varying(U8, 1).Encode(Ndr20, [1, 2]));
        Assert.Throws<ArgumentException>(() => FixedBytes(1).Encode(Ndr20, [1, 2]));
        var tooLong = new ConformantVaryingArray<byte>([1], 1, 1);
        Assert.Throws<ArgumentException>(() => ConformantVarying(U8).Encode(Ndr20, tooLong));
    }

    [Fact]
    public void ContextHandles()
    {
        var handle = new ContextHandle(0, new Guid("01020304-0506-0708-090a-0b0c0d0e0f10"));
        var bytes = RoundTrip(Ndr20, ContextHandle.Ndr, handle);
        Assert.Equal(20, bytes.Length);
        Assert.Equal([4, 3, 2, 1], bytes[4..8]);
        Assert.Equal(20, RoundTrip(Ndr64, ContextHandle.Ndr, handle).Length);
        Assert.Equal(handle, ContextHandle.Ndr.Decode(Ndr20, bytes));
        Assert.False(handle.IsNull);
        Assert.True(default(ContextHandle).IsNull);
    }

    [Theory]
    [MemberData(nameof(Both))]
    public void SecurityIdentifiers(NdrSyntax syntax)
    {
        var sid = new RpcSid(5, 21, 1, 2, 3).WithRid(500);
        Assert.Equal("S-1-5-21-1-2-3-500", sid.ToString());
        Assert.Equal(sid, RpcSid.Ndr.Decode(syntax, RoundTrip(syntax, RpcSid.Ndr, sid)));
    }

    /// <summary>The count of a SID is that of its array, and 15 at most (MS-DTYP 2.4.2.3).</summary>
    [Theory]
    [MemberData(nameof(Both))]
    public void SecurityIdentifierCounts(NdrSyntax syntax)
    {
        var longest = new RpcSid(5, new uint[15]);
        Assert.Equal(longest, RpcSid.Ndr.Decode(syntax, RpcSid.Ndr.Encode(syntax, longest)));

        foreach (var (count, parts) in new (byte, int)[] { (255, 1), (0, 1), (2, 1), (16, 16), (255, 255) })
        {
            var bytes = RpcSid.Ndr.Encode(
                syntax, new RpcSid { Revision = 1, SubAuthorityCount = count, SubAuthority = new uint[parts] });
            Assert.Throws<WireFormatException>(() => RpcSid.Ndr.Decode(syntax, bytes).WithRid(500));
        }
    }

    [Fact]
    public void HostileInput()
    {
        // Truncated input asks for more data.
        var bytes = WideString.Encode(Ndr20, "abcdef");
        for (var length = 0; length < bytes.Length; length++)
        {
            Assert.Throws<NdrIncompleteException>(() => WideString.Decode(Ndr20, bytes.AsMemory(0, length)));
        }

        // A huge count fails before allocating.
        byte[] huge = [0xFF, 0xFF, 0xFF, 0xFF, 1, 0, 0, 0];
        Assert.Throws<NdrIncompleteException>(() => Conformant(U64).Decode(Ndr20, huge));
        Assert.Throws<NdrIncompleteException>(() => ConformantBytes.Decode(Ndr20, huge));
        var ones = Enumerable.Repeat((byte)0xFF, 24).ToArray();
        Assert.Throws<WireFormatException>(() => ConformantBytes.Decode(Ndr64, ones));

        // The actual count must fit in the maximum count.
        byte[] tooLong = [1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, (byte)'a', 0, 0, 0];
        Assert.Throws<WireFormatException>(() => WideString.Decode(Ndr20, tooLong));

        // Enumerations are 16-bit values.
        Assert.Throws<WireFormatException>(() => Enum16.Decode(Ndr64, new byte[] { 0, 0, 1, 0 }));

        // Trailing data.
        Assert.Equal(1, U16.Decode(Ndr20, new byte[] { 1, 0, 0, 0 }));
        Assert.Throws<WireFormatException>(() => U16.Decode(Ndr20, new byte[] { 1, 0, 1 }));
    }

    /// <summary>Whatever the input, decoding fails with nothing else than <see cref="WireFormatException"/>.</summary>
    [Theory]
    [MemberData(nameof(Both))]
    public void MutatedInputOnlyFailsAsMalformed(NdrSyntax syntax)
    {
        var random = new Random(1);
        var node = Node.Ndr.Encode(syntax, Node.List(5));
        var info = ShareEnumStruct.Ndr.Encode(syntax, new ShareEnumStruct
        {
            Level = 1,
            ShareInfo = new ShareEnumUnion.Level1(new ShareInfo1Container
            {
                EntriesRead = 1,
                Buffer = [new ShareInfo1 { NetName = "C$", Remark = "x" }],
            }),
        });
        var pipe = Pipe(Unique(WideString)).Encode(syntax, [["a", null], ["b"]]);
        for (var i = 0; i < 20_000; i++)
        {
            Mutate(Node.Ndr, node);
            Mutate(ShareEnumStruct.Ndr, info);
            Mutate(Pipe(Unique(WideString)), pipe);
        }

        void Mutate<T>(NdrType<T> type, byte[] valid)
        {
            var bytes = valid.ToArray();
            for (var n = random.Next(1, 4); n > 0; n--)
            {
                bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
            }

            try
            {
                type.Decode(syntax, bytes.AsMemory(0, random.Next(4) == 0 ? random.Next(bytes.Length) : bytes.Length));
            }
            catch (WireFormatException)
            {
            }
        }
    }

    [Fact]
    public void TransferSyntaxIds()
    {
        Assert.Equal(Ndr20, NdrSyntaxExtensions.FromId(NdrSyntaxExtensions.Ndr20Uuid, 2));
        Assert.Equal(Ndr64, NdrSyntaxExtensions.FromId(NdrSyntaxExtensions.Ndr64Uuid, 1));
        Assert.Null(NdrSyntaxExtensions.FromId(NdrSyntaxExtensions.Ndr64Uuid, 2));
    }

    /// <summary><c>[range(1, 4)] DWORD count; [size_is(count)] ...</c>, the array's maximum count also bounded.</summary>
    private sealed class RangedRequest
    {
        public uint Count { get; set; }

        public ushort[]? Names { get; set; }

        public static readonly NdrType<RangedRequest> Ndr = Create(Ranged(U32, 1, 4), Ranged(Conformant(U16), 0, 3));

        public static readonly NdrType<RangedRequest> Unchecked = Create(U32, Conformant(U16));

        private static NdrStruct<RangedRequest> Create(NdrType<uint> count, NdrType<ushort[]> names) =>
            Struct<RangedRequest>()
                .Field(count, s => s.Count, (s, v) => s.Count = v)
                .Field(Unique(names), s => s.Names, (s, v) => s.Names = v);
    }

    [Theory]
    [MemberData(nameof(Both))]
    public void RangeChecks(NdrSyntax syntax)
    {
        RoundTrip(syntax, RangedRequest.Ndr, new RangedRequest { Count = 2, Names = [1, 2, 3] });
        foreach (var bad in new RangedRequest[]
        {
            new() { Count = 9, Names = [1] },
            new() { Count = 2, Names = [1, 2, 3, 4] },
        })
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => RangedRequest.Ndr.Encode(syntax, bad));
            var bytes = RangedRequest.Unchecked.Encode(syntax, bad);
            Assert.Throws<WireFormatException>(() => RangedRequest.Ndr.Decode(syntax, bytes));
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => Ranged(I16, -5, 5).Encode(syntax, (short)-6));
        RoundTrip(syntax, Ranged(I16, -5, 5), (short)-5);
    }

    /// <summary>
    /// <c>[range(1, 10)] T *p</c>: the range bounds the referent, known only after the inline part, and a null pointer is
    /// not checked.
    /// </summary>
    [Theory]
    [MemberData(nameof(Both))]
    public void RangeOfAPointer(NdrSyntax syntax)
    {
        var names = Ranged(Unique(Conformant(U16)), 1, 10);
        RoundTrip(syntax, names, [1, 2, 3]);
        RoundTrip(syntax, names, null);
        foreach (var outside in new[] { 0, 11 })
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => names.Encode(syntax, new ushort[outside]));
            var bytes = Unique(Conformant(U16)).Encode(syntax, new ushort[outside]);
            Assert.Throws<WireFormatException>(() => names.Decode(syntax, bytes));
        }
    }

    [Fact]
    public void Pipes()
    {
        // NDR: each chunk is its count (4 bytes) and elements; an empty chunk ends the pipe.
        ushort[][] chunks = [[1, 2, 3], [4]];
        Assert.Equal(
            [3, 0, 0, 0, 1, 0, 2, 0, 3, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0],
            RoundTrip(Ndr20, Pipe(U16), chunks));

        // NDR64: 64-bit count, elements, negated count; the last chunk is two zeros.
        var bytes = RoundTrip(Ndr64, Pipe(U16), chunks);
        Assert.Equal(
            Concat(
                [3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 3, 0, 0, 0],
                BitConverter.GetBytes(-3L),
                [1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0],
                BitConverter.GetBytes(-1L),
                new byte[16]),
            bytes);

        // The trailing count must negate the leading one.
        bytes[16] = 0xFE;
        Assert.Throws<WireFormatException>(() => Pipe(U16).Decode(Ndr64, bytes));
    }

    [Theory]
    [MemberData(nameof(Both))]
    public void PipesChunkByChunkAfterAnotherParameter(NdrSyntax syntax)
    {
        var e = new NdrEncoder(syntax);
        e.WriteValue(U8, (byte)7);
        e.WritePipeChunk(U32, [10u, 11u]);
        e.WritePipeEnd(U32);
        var bytes = e.ToArray();
        var d = new NdrDecoder(syntax, bytes);
        Assert.Equal(7, d.ReadValue(U8));
        Assert.Equal([10u, 11u], d.ReadPipeChunk(U32) ?? []);
        Assert.Null(d.ReadPipeChunk(U32));

        // A forged count: more elements than the input.
        bytes[syntax.PointerSize()] = 0xFF;
        d = new NdrDecoder(syntax, bytes);
        d.ReadValue(U8);
        Assert.Throws<NdrIncompleteException>(() => d.ReadPipeChunk(U32));
    }

    private sealed class Matrix
    {
        public byte Tag { get; set; }

        public MultiConformantArray<ushort> Cells { get; set; } = new([0, 0], []);

        public static readonly NdrType<Matrix> Ndr = Struct<Matrix>()
            .Field(U8, s => s.Tag, (s, v) => s.Tag = v)
            .Field(MultiConformant(U16, 2), s => s.Cells, (s, v) => s.Cells = v);
    }

    [Fact]
    public void MultidimensionalArrays()
    {
        var cells = new MultiConformantArray<ushort>([2, 3], [1, 2, 3, 4, 5, 6]);
        Assert.Equal(4, cells[1, 0]);
        Assert.Throws<ArgumentOutOfRangeException>(() => cells[0, 3]);
        Assert.Throws<ArgumentException>(() => new MultiConformantArray<ushort>([2, 3], [1]));

        // Both maximum counts are hoisted in front of the structure.
        var matrix = new Matrix { Tag = 9, Cells = cells };
        Assert.Equal(
            [2, 0, 0, 0, 3, 0, 0, 0, 9, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0], RoundTrip(Ndr20, Matrix.Ndr, matrix));
        RoundTrip(Ndr64, Matrix.Ndr, matrix);

        var varying = new MultiConformantVaryingArray<uint>([3, 4], [1, 0], [2, 2], [7, 8, 9, 10]);
        Assert.Equal(
            Le(3, 4, 1, 2, 0, 2, 7, 8, 9, 10), RoundTrip(Ndr20, MultiConformantVarying(U32, 2), varying));
        RoundTrip(Ndr64, MultiConformantVarying(U32, 2), varying);

        // A variance beyond its maximum count.
        var tooLong = new MultiConformantVaryingArray<uint>([3, 4], [1, 0], [3, 2], new uint[6]);
        Assert.Throws<ArgumentException>(() => MultiConformantVarying(U32, 2).Encode(Ndr20, tooLong));

        // Forged dimensions that overflow the element count.
        var e = new NdrEncoder(Ndr64);
        e.WriteCount(long.MaxValue);
        e.WriteCount(long.MaxValue);
        Assert.Throws<WireFormatException>(() => MultiConformant(U8, 2).Decode(Ndr64, e.ToArray()));
        Assert.Throws<WireFormatException>(
            () => MultiConformant(U8, 2).Decode(Ndr64, Enumerable.Repeat((byte)0xFF, 16).ToArray()));
    }

    /// <summary>
    /// Bytes of MIDL-generated stubs (procedure serialization, NDR 2.0) of <c>[in, size_is(n, m)] short cells[][]</c> and
    /// <c>[in, size_is(n, m), length_is(ln, lm)] short cells[][]</c>.
    /// </summary>
    [Fact]
    public void MultidimensionalArraysAsMidlMarshalsThem()
    {
        var cells = new MultiConformantArray<short>([2, 3], [1, 2, 3, 4, 5, 6]);
        Assert.Equal(
            [2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0], MultiConformant(I16, 2).Encode(Ndr20, cells));

        // n = 3, m = 4, ln = lm = 2: the elements [0][0], [0][1], [1][0], [1][1] of a 3 x 4 array.
        var midl = Concat(Le(3, 4, 0, 2, 0, 2), [0x10, 0, 0x11, 0, 0x14, 0, 0x15, 0]);
        var varying = MultiConformantVarying(I16, 2).Decode(Ndr20, midl);
        Assert.Equal([3L, 4L], varying.MaximumCounts);
        Assert.Equal([2L, 2L], varying.Counts);
        Assert.Equal([(short)0x10, (short)0x11, (short)0x14, (short)0x15], varying.Items);
        Assert.Equal(midl, MultiConformantVarying(I16, 2).Encode(Ndr20, varying));
    }

    /// <summary>
    /// A pipe marshaled in pieces cut anywhere, after another parameter, decodes as the whole stub does.
    /// </summary>
    [Theory]
    [MemberData(nameof(Both))]
    public void PipesInPieces(NdrSyntax syntax)
    {
        var e = new NdrEncoder(syntax);
        e.WriteValue(U16, (ushort)5);
        var pieces = new List<byte[]> { e.TakeWritten() };
        var expected = new List<uint>();
        for (var chunk = 0u; chunk < 20; chunk++)
        {
            var items = Enumerable.Range(0, (int)chunk * 3).Select(i => (uint)i * chunk).ToArray();
            expected.AddRange(items);
            if (items.Length > 0)
            {
                e.WritePipeChunk(U32, items);
            }

            pieces.Add(e.TakeWritten());
        }

        Assert.All(pieces, piece => Assert.Equal(0, piece.Length % 8));
        e.WritePipeEnd(U32);
        e.WriteValue(U8, (byte)7);
        pieces.Add(e.ToArray());
        var stub = Concat([.. pieces]);

        // Fed 5 bytes at a time.
        var d = new NdrStreamDecoder(syntax);
        var fed = new Queue<byte[]>(stub.Chunk(5));
        ushort first;
        do
        {
            d.Feed(fed.Dequeue());
        }
        while (!d.TryReadValue(U16, out first));

        Assert.Equal(5, first);
        Assert.Equal(expected, ReadPipe(d, U32, fed));
        while (fed.TryDequeue(out var piece))
        {
            d.Feed(piece);
        }

        Assert.True(d.TryReadValue(U8, out var last));
        Assert.Equal(7, last);
        Assert.True(d.Remaining.IsEmpty);

        var whole = new NdrDecoder(syntax, stub);
        whole.ReadValue(U16);
        Assert.Equal(expected, whole.ReadValue(Pipe(U32)).SelectMany(c => c));
    }

    private static List<T> ReadPipe<T>(NdrStreamDecoder decoder, NdrType<T> element, Queue<byte[]> pieces)
    {
        var items = new List<T>();
        while (true)
        {
            switch (decoder.ReadPipeChunk(element, out var chunk))
            {
                case NdrPipeRead.NeedMore:
                    decoder.Feed(pieces.Dequeue());
                    break;
                case NdrPipeRead.Chunk:
                    items.AddRange(chunk);
                    break;
                default:
                    return items;
            }
        }
    }

    private sealed class CountingType : NdrType<uint>
    {
        public int Decoded { get; private set; }

        public override int Alignment(NdrSyntax syntax) => 4;

        public override void EncodeInline(NdrEncoder encoder, uint value) => encoder.WriteUInt32(value);

        public override uint DecodeInline(NdrDecoder decoder)
        {
            Decoded++;
            return decoder.ReadUInt32();
        }
    }

    /// <summary>
    /// Each element of a pipe is decoded once, whatever the pieces its chunk comes in: a large chunk in small fragments took
    /// quadratic time.
    /// </summary>
    [Theory]
    [MemberData(nameof(Both))]
    public void AChunkInPiecesIsDecodedOnce(NdrSyntax syntax)
    {
        var expected = Enumerable.Range(0, 10_000).Select(i => (uint)i).ToArray();
        var e = new NdrEncoder(syntax);
        e.WritePipeChunk(U32, expected);
        e.WritePipeEnd(U32);
        var stub = e.ToArray();
        var counting = new CountingType();
        var items = ReadPipe(new NdrStreamDecoder(syntax), counting, new Queue<byte[]>(stub.Chunk(100)));
        Assert.Equal(expected, items);

        // At most one more try for each piece.
        Assert.InRange(counting.Decoded, 0, expected.Length + (stub.Length / 100) + 1);
    }

    /// <summary>
    /// A pipe chunk announcing as many 64-byte elements as the input has bytes: the count passes the bytes-left check, and
    /// must not reserve 64 times the input.
    /// </summary>
    [Fact]
    public void APipeChunkReservesWhatArrives()
    {
        const int Count = 1_000_000;
        var bytes = Concat(Le(Count), new byte[Count]);
        var element = Fixed(U64, 8);
        var before = GC.GetAllocatedBytesForCurrentThread();
        Assert.Throws<NdrIncompleteException>(
            () => new NdrDecoder(Ndr20, bytes).ReadPipeChunk(element));
        Assert.InRange(GC.GetAllocatedBytesForCurrentThread() - before, 0, 16 * Count);
    }
}
