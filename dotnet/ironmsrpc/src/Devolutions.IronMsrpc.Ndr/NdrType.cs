using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Ndr;

/// <summary>
/// The building blocks that describe IDL types. Meant for <c>using static</c>:
/// <code>
/// public sealed class ShareInfo1
/// {
///     public string? NetName { get; set; }
///     public uint Type { get; set; }
///
///     public static readonly NdrType&lt;ShareInfo1&gt; Ndr = Struct&lt;ShareInfo1&gt;()
///         .Field(Unique(WideString), s => s.NetName, (s, v) => s.NetName = v)
///         .Field(U32, s => s.Type, (s, v) => s.Type = v);
/// }
/// </code>
/// </summary>
public static partial class NdrType
{
    public static NdrType<byte> U8 { get; } =
        new Primitive<byte>(1, (e, v) => e.WriteByte(v), d => d.ReadByte(), v => v);

    public static NdrType<sbyte> I8 { get; } =
        new Primitive<sbyte>(1, (e, v) => e.WriteByte((byte)v), d => (sbyte)d.ReadByte(), v => v);

    /// <summary>An NDR <c>boolean</c>: one byte, any nonzero one is true. A Win32 <c>BOOL</c> is <see cref="Bool32"/>.</summary>
    public static NdrType<bool> Bool { get; } =
        new Primitive<bool>(1, (e, v) => e.WriteByte(v ? (byte)1 : (byte)0), d => d.ReadByte() != 0, v => v ? 1 : 0);

    /// <summary>A Win32 <c>BOOL</c>: 32 bits, any nonzero value is true.</summary>
    public static NdrType<bool> Bool32 { get; } =
        new Primitive<bool>(4, (e, v) => e.WriteUInt32(v ? 1u : 0), d => d.ReadUInt32() != 0, v => v ? 1 : 0);

    public static NdrType<ushort> U16 { get; } =
        new Primitive<ushort>(2, (e, v) => e.WriteUInt16(v), d => d.ReadUInt16(), v => v);

    public static NdrType<short> I16 { get; } =
        new Primitive<short>(2, (e, v) => e.WriteUInt16((ushort)v), d => (short)d.ReadUInt16(), v => v);

    public static NdrType<uint> U32 { get; } =
        new Primitive<uint>(4, (e, v) => e.WriteUInt32(v), d => d.ReadUInt32(), v => v);

    public static NdrType<int> I32 { get; } =
        new Primitive<int>(4, (e, v) => e.WriteUInt32((uint)v), d => (int)d.ReadUInt32(), v => v);

    public static NdrType<ulong> U64 { get; } =
        new Primitive<ulong>(8, (e, v) => e.WriteUInt64(v), d => d.ReadUInt64(), v => v);

    public static NdrType<long> I64 { get; } =
        new Primitive<long>(8, (e, v) => e.WriteUInt64((ulong)v), d => (long)d.ReadUInt64(), v => v);

    public static NdrType<float> F32 { get; } =
        new Primitive<float>(4, (e, v) => e.WriteSingle(v), d => d.ReadSingle(), null);

    public static NdrType<double> F64 { get; } =
        new Primitive<double>(8, (e, v) => e.WriteDouble(v), d => d.ReadDouble(), null);

    /// <summary>
    /// An enumerated value (<c>enum</c> in IDL): 16 bits in NDR, 32 bits in NDR64. Enumerations declared
    /// <c>[v1_enum]</c> are 32 bits in both: use <see cref="U32"/> for them.
    /// </summary>
    public static NdrType<ushort> Enum16 { get; } = new EnumType();

    /// <summary>The structure <c>{ unsigned long; unsigned short; unsigned short; byte[8]; }</c>.</summary>
    public static NdrType<Guid> Uuid { get; } = new UuidType();

    /// <summary>
    /// A conformant varying, null-terminated string of <c>wchar_t</c> (<c>[string] wchar_t*</c>). The terminator is added
    /// when encoding and removed when decoding.
    /// </summary>
    public static NdrType<string> WideString { get; } = new StringType(isWide: true);

    /// <summary>
    /// A conformant varying, null-terminated string of <c>char</c> (<c>[string] char*</c>), taken as UTF-8 (ASCII in
    /// practice).
    /// </summary>
    public static NdrType<string> AnsiString { get; } = new StringType(isWide: false);

    /// <summary>
    /// <c>RPC_UNICODE_STRING</c> (MS-DTYP 2.3.10): a counted UTF-16 string without terminator, null when its buffer is.
    /// <c>MaximumLength</c> is encoded equal to <c>Length</c>. Decoding holds the buffer's counts to the lengths, as Windows
    /// does; a filtering proxy otherwise decodes another string than the server.
    /// </summary>
    public static NdrType<string?> UnicodeString { get; } = new UnicodeStringType();

    /// <summary>A conformant array of bytes, <c>[size_is(n)] byte x[]</c>.</summary>
    public static NdrType<byte[]> ConformantBytes { get; } = new BytesType(null);

    /// <summary>A fixed array of bytes, <c>byte x[N]</c>.</summary>
    public static NdrType<byte[]> FixedBytes(int length) => new BytesType(length);

    /// <summary>A fixed array <c>T x[N]</c>: its elements.</summary>
    public static NdrType<T[]> Fixed<T>(NdrType<T> element, int length) => new FixedArrayType<T>(element, length);

    /// <summary>
    /// A conformant array <c>[size_is(n)] T x[]</c>: its maximum count (hoisted to the front of the enclosing structure),
    /// then its elements.
    /// </summary>
    public static NdrType<T[]> Conformant<T>(NdrType<T> element) => new ConformantArrayType<T>(element);

    /// <summary>
    /// A conformant varying array <c>[size_is(m), length_is(n)] T x[]</c>: its maximum count (hoisted), then in place its
    /// offset, actual count and elements.
    /// </summary>
    public static NdrType<ConformantVaryingArray<T>> ConformantVarying<T>(NdrType<T> element) =>
        new ConformantVaryingArrayType<T>(element);

    /// <summary>
    /// A varying array <c>[length_is(n)] T x[N]</c> of at most <paramref name="maximum"/> elements: offset, actual count,
    /// elements. The array holds the elements transmitted, and decoding refuses an offset.
    /// </summary>
    public static NdrType<T[]> Varying<T>(NdrType<T> element, int maximum) => new VaryingArrayType<T>(element, maximum);

    /// <summary>A conformant array of several dimensions, <c>[size_is(a, b)] T x[][]</c>.</summary>
    public static NdrType<MultiConformantArray<T>> MultiConformant<T>(NdrType<T> element, int dimensions) =>
        new MultiConformantArrayType<T>(element, dimensions);

    /// <summary>
    /// A conformant varying array of several dimensions, <c>[size_is(a, b), length_is(c, d)] T x[][]</c>.
    /// </summary>
    public static NdrType<MultiConformantVaryingArray<T>> MultiConformantVarying<T>(NdrType<T> element, int dimensions) =>
        new MultiConformantVaryingArrayType<T>(element, dimensions);

    /// <summary>A unique pointer: a referent ID (0 for null), then the referent.</summary>
    public static NdrType<T?> Unique<T>(NdrType<T> referent)
        where T : class => new UniqueType<T>(referent);

    /// <summary>A unique pointer to a value.</summary>
    public static NdrType<T?> UniqueValue<T>(NdrType<T> referent)
        where T : struct => new UniqueValueType<T>(referent);

    /// <summary>
    /// A reference pointer embedded in a structure: never null, but represented by a referent ID like a unique pointer. A
    /// top-level reference pointer has no representation: marshal its referent.
    /// </summary>
    public static NdrType<T> Ref<T>(NdrType<T> referent) => new RefType<T>(referent);

    /// <summary>
    /// A full pointer (<c>[ptr]</c>). A referent ID seen before names the same referent, which is not transmitted again.
    /// Encoding gives every non-null pointer its own referent ID (NDR lets a sender not detect aliasing).
    /// </summary>
    public static NdrType<T?> Full<T>(NdrType<T> referent)
        where T : class => new FullType<T>(referent);

    /// <summary>A full pointer to a value.</summary>
    public static NdrType<T?> FullValue<T>(NdrType<T> referent)
        where T : struct => new FullValueType<T>(referent);

    /// <summary>
    /// <c>[range(min, max)]</c>: bounds an integer, or the maximum count of an array, or the referent of a pointer to either.
    /// Encoding and decoding fail outside of it.
    /// </summary>
    public static NdrType<T> Ranged<T>(NdrType<T> type, long minimum, long maximum) =>
        new RangedType<T>(type, minimum, maximum);

    /// <summary>
    /// A pipe, whole: its non-empty chunks. <see cref="NdrPipeExtensions.WritePipeChunk"/> writes one chunk by chunk.
    /// </summary>
    public static NdrType<IReadOnlyList<T[]>> Pipe<T>(NdrType<T> element) => new PipeType<T>(element);

    /// <summary>The type that <paramref name="type"/> returns, looked up at first use: for recursive types.</summary>
    public static NdrType<T> Recursive<T>(Func<NdrType<T>> type) => new LazyType<T>(type);

    /// <summary>Marshals <typeparamref name="T"/> as the <typeparamref name="TWire"/> that it converts to.</summary>
    public static NdrType<T> Map<T, TWire>(NdrType<TWire> wire, Func<T, TWire> encode, Func<TWire, T> decode) =>
        new MapType<T, TWire>(wire, encode, decode);

    /// <summary>
    /// A structure: call <see cref="NdrStruct{T}.Field"/> for each member, in declaration order. It is aligned to its largest
    /// member, and NDR64 pads it to a multiple of that alignment (before its conformant array, when it ends with one).
    /// </summary>
    public static NdrStruct<T> Struct<T>()
        where T : class, new() => new(() => new T());

    /// <summary>
    /// A non-encapsulated union: call <see cref="NdrUnion{T}.Arm"/> for each arm. The discriminant is marshaled in front of
    /// the arm, even when the enclosing structure also holds it in a <c>switch_is</c> member. NDR aligns the discriminant and
    /// the arm to their own types; NDR64 aligns both to the largest alignment of the arms.
    /// </summary>
    public static NdrUnion<T> Union<T>(NdrDiscriminant discriminant)
        where T : class => new(discriminant);

    /// <summary>Encodes one value (a structure, or a single parameter) as stub data.</summary>
    public static byte[] Encode<T>(this NdrType<T> type, NdrSyntax syntax, T value)
    {
        var encoder = new NdrEncoder(syntax);
        encoder.WriteValue(type, value);
        return encoder.ToArray();
    }

    /// <summary>Decodes one value from stub data, requiring that only alignment padding follows it.</summary>
    public static T Decode<T>(this NdrType<T> type, NdrSyntax syntax, ReadOnlyMemory<byte> stub)
    {
        var decoder = new NdrDecoder(syntax, stub);
        var value = decoder.ReadValue(type);
        if (decoder.Remaining >= NdrStreamDecoder.MaxAlignment || decoder.RemainingMemory.Span.ContainsAnyExcept((byte)0))
        {
            throw new WireFormatException("unexpected bytes after the NDR value");
        }

        return value;
    }

    private sealed class Primitive<T>(
        int alignment, Action<NdrEncoder, T> write, Func<NdrDecoder, T> read, Func<T, Int128>? range)
        : NdrType<T>
    {
        public override int Alignment(NdrSyntax syntax) => alignment;

        public override void EncodeInline(NdrEncoder encoder, T value) => write(encoder, value);

        public override T DecodeInline(NdrDecoder decoder) => read(decoder);

        internal override Int128? RangeValue(T value) => range is null ? base.RangeValue(value) : range(value);
    }

    private sealed class EnumType : NdrType<ushort>
    {
        public override int Alignment(NdrSyntax syntax) => syntax.EnumSize();

        public override void EncodeInline(NdrEncoder encoder, ushort value) => encoder.WriteEnum(value);

        public override ushort DecodeInline(NdrDecoder decoder) => decoder.ReadEnum();

        internal override Int128? RangeValue(ushort value) => value;
    }

    private sealed class UuidType : NdrType<Guid>
    {
        public override int Alignment(NdrSyntax syntax) => 4;

        public override void EncodeInline(NdrEncoder encoder, Guid value)
        {
            Span<byte> bytes = stackalloc byte[16];
            value.TryWriteBytes(bytes);
            encoder.Align(4);
            encoder.WriteBytes(bytes);
        }

        public override Guid DecodeInline(NdrDecoder decoder)
        {
            decoder.Align(4);
            return new Guid(decoder.ReadBytes(16));
        }
    }

    private sealed class LazyType<T>(Func<NdrType<T>> type) : NdrType<T>
    {
        private NdrType<T>? _type;

        private NdrType<T> Type => _type ??= type();

        public override bool IsConformant => Type.IsConformant;

        internal override bool IsPointer => Type.IsPointer;

        public override int Alignment(NdrSyntax syntax) => Type.Alignment(syntax);

        public override void EncodeConformance(NdrEncoder encoder, T value) => Type.EncodeConformance(encoder, value);

        public override void EncodeInline(NdrEncoder encoder, T value) => Type.EncodeInline(encoder, value);

        public override void EncodeDeferred(NdrEncoder encoder, T value) => Type.EncodeDeferred(encoder, value);

        public override void DecodeConformance(NdrDecoder decoder) => Type.DecodeConformance(decoder);

        public override T DecodeInline(NdrDecoder decoder) => Type.DecodeInline(decoder);

        public override void DecodeDeferred(NdrDecoder decoder, ref T value) => Type.DecodeDeferred(decoder, ref value);

        internal override Int128? RangeValue(T value) => Type.RangeValue(value);
    }

    private sealed class MapType<T, TWire>(NdrType<TWire> wire, Func<T, TWire> encode, Func<TWire, T> decode) : NdrType<T>
    {
        public override bool IsConformant => wire.IsConformant;

        internal override bool IsPointer => wire.IsPointer;

        public override int Alignment(NdrSyntax syntax) => wire.Alignment(syntax);

        public override void EncodeConformance(NdrEncoder encoder, T value) =>
            wire.EncodeConformance(encoder, encode(value));

        public override void EncodeInline(NdrEncoder encoder, T value) => wire.EncodeInline(encoder, encode(value));

        public override void EncodeDeferred(NdrEncoder encoder, T value) => wire.EncodeDeferred(encoder, encode(value));

        public override void DecodeConformance(NdrDecoder decoder) => wire.DecodeConformance(decoder);

        public override T DecodeInline(NdrDecoder decoder) => decode(wire.DecodeInline(decoder));

        public override void DecodeDeferred(NdrDecoder decoder, ref T value)
        {
            var wireValue = encode(value);
            wire.DecodeDeferred(decoder, ref wireValue);
            value = decode(wireValue);
        }

        internal override Int128? RangeValue(T value) => wire.RangeValue(encode(value));
    }
}
