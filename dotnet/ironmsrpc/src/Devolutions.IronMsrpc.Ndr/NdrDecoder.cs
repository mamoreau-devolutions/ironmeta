using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Ndr;

/// <summary>
/// Reads NDR-encoded stub data. Alignment is relative to the start of the decoder, which is the start of the stub data.
/// Whatever the input, it only fails with <see cref="WireFormatException"/>.
/// </summary>
public sealed class NdrDecoder
{
    /// <summary>
    /// The deepest nesting of pointed-to values (a linked list is as deep as it is long): deeper ones would overflow the
    /// stack, which cannot be caught.
    /// </summary>
    internal const int MaxDepth = 256;

    /// <summary>
    /// How many times the input's size the referents named again by full pointers may take: a few bytes naming one large
    /// referent again and again would otherwise stand for any amount of data.
    /// </summary>
    private const int MaxAliasedFactor = 4;

    private readonly ReadOnlyMemory<byte> _input;
    private readonly Stack<long> _conformance = new();
    private Queue<ulong> _deferred = new();
    private Dictionary<ulong, (object? Value, int Size)>? _fullPointers;
    private long _aliased;
    private int _depth;

    public NdrDecoder(NdrSyntax syntax, ReadOnlyMemory<byte> input)
    {
        Syntax = syntax;
        _input = input;
    }

    public NdrSyntax Syntax { get; }

    public bool IsNdr64 => Syntax == NdrSyntax.Ndr64;

    /// <summary>The number of bytes consumed so far.</summary>
    public int Position { get; private set; }

    /// <summary>The number of bytes left to read.</summary>
    public int Remaining => _input.Length - Position;

    /// <summary>The bytes left to read.</summary>
    public ReadOnlyMemory<byte> RemainingMemory => _input[Position..];

    /// <summary>
    /// Decodes a complete value: its hoisted conformance, its inline representation and the referents of its embedded
    /// pointers. This is how a top-level parameter is unmarshaled.
    /// </summary>
    public T ReadValue<T>(NdrType<T> type)
    {
        if (_depth >= MaxDepth)
        {
            throw new WireFormatException($"NDR values nested deeper than {MaxDepth}");
        }

        // The pointers of this value are its own: those of the values around it wait in their own queues.
        var outer = _deferred;
        _deferred = new Queue<ulong>();
        _depth++;
        try
        {
            type.DecodeConformance(this);
            var value = type.DecodeInline(this);
            type.DecodeDeferred(this, ref value);
            return value;
        }
        finally
        {
            _depth--;
            _deferred = outer;
        }
    }

    /// <summary>
    /// Keeps what the inline phase of a type learned (a referent ID) for its deferred phase. Both phases visit the members
    /// of a value in the same order, so <see cref="TakeDeferred"/> returns them first in, first out.
    /// </summary>
    public void Defer(ulong state) => _deferred.Enqueue(state);

    /// <summary>Takes what the matching inline phase gave to <see cref="Defer"/>.</summary>
    public ulong TakeDeferred() => _deferred.Dequeue();

    /// <summary>
    /// How much of the value being read waits for its deferred phase: for a type whose two phases do not visit its parts in
    /// the same order, and which has to reorder what they kept.
    /// </summary>
    public int DeferredCount => _deferred.Count;

    /// <summary>Skips the padding up to the next multiple of <paramref name="alignment"/> (a power of two).</summary>
    public void Align(int alignment) => Take(-Position & (alignment - 1));

    /// <summary>Aligns in NDR64 only.</summary>
    public void AlignNdr64(int alignment)
    {
        if (IsNdr64)
        {
            Align(alignment);
        }
    }

    /// <summary>Reads raw bytes, without alignment. The result borrows the input.</summary>
    public ReadOnlySpan<byte> ReadBytes(long count) => Take(count);

    public byte ReadByte() => Take(1)[0];

    public ushort ReadUInt16() => BinaryPrimitives.ReadUInt16LittleEndian(TakeAligned(sizeof(ushort)));

    public uint ReadUInt32() => BinaryPrimitives.ReadUInt32LittleEndian(TakeAligned(sizeof(uint)));

    public ulong ReadUInt64() => BinaryPrimitives.ReadUInt64LittleEndian(TakeAligned(sizeof(ulong)));

    /// <summary>Reads an enumerated value: 16 bits in NDR, 32 bits in NDR64.</summary>
    public ushort ReadEnum()
    {
        if (!IsNdr64)
        {
            return ReadUInt16();
        }

        var value = ReadUInt32();
        return value <= ushort.MaxValue
            ? (ushort)value
            : throw new WireFormatException($"NDR enum {value} does not fit in 16 bits");
    }

    /// <summary>Reads an array maximum count, offset or actual count: 32 bits in NDR, 64 bits in NDR64.</summary>
    public long ReadCount()
    {
        if (!IsNdr64)
        {
            return ReadUInt32();
        }

        var count = ReadUInt64();
        return count <= long.MaxValue ? (long)count : throw new WireFormatException($"NDR count {count} is too large");
    }

    /// <summary>
    /// Checks that <paramref name="count"/> elements can be in the input, so that a forged count cannot make a decoder
    /// allocate or loop beyond the size of the stub. Every element takes at least one byte.
    /// </summary>
    public int CheckCount(long count) =>
        count <= Remaining ? (int)count : throw new NdrIncompleteException(count, Remaining);

    /// <summary>Reads the representation of a pointer: its referent ID, 0 for a null pointer.</summary>
    public ulong ReadPointer() => IsNdr64 ? ReadUInt64() : ReadUInt32();

    /// <summary>Records a maximum count read in front of a conformant structure.</summary>
    public void PushConformance(long maximumCount) => _conformance.Push(maximumCount);

    /// <summary>Takes the maximum count recorded last by <see cref="PushConformance"/>.</summary>
    public long PopConformance() =>
        _conformance.TryPop(out var count)
            ? count
            : throw new WireFormatException("NDR conformant array without a maximum count");

    /// <summary>The referent that a full pointer names again, if it was seen before.</summary>
    internal bool TryGetFullPointer<T>(ulong referentId, out T value)
    {
        value = default!;
        if (_fullPointers is null || !_fullPointers.TryGetValue(referentId, out var known))
        {
            return false;
        }

        _aliased += known.Size;
        if (_aliased > (long)_input.Length * MaxAliasedFactor)
        {
            throw new WireFormatException("NDR full pointers alias more than the input could hold");
        }

        value = known.Value is T referent
            ? referent
            : throw new WireFormatException($"NDR full pointer 0x{referentId:x} aliases a referent of another type");
        return true;
    }

    internal void AddFullPointer<T>(ulong referentId, T value, int size) =>
        (_fullPointers ??= [])[referentId] = (value, size);

    internal double ReadDouble() => BinaryPrimitives.ReadDoubleLittleEndian(TakeAligned(sizeof(double)));

    internal float ReadSingle() => BinaryPrimitives.ReadSingleLittleEndian(TakeAligned(sizeof(float)));

    private ReadOnlySpan<byte> TakeAligned(int size)
    {
        Align(size);
        return Take(size);
    }

    private ReadOnlySpan<byte> Take(long count)
    {
        if (count < 0 || count > Remaining)
        {
            throw new NdrIncompleteException(count, Remaining);
        }

        var bytes = _input.Span.Slice(Position, (int)count);
        Position += (int)count;
        return bytes;
    }
}
