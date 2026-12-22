using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Ndr;

/// <summary>
/// Writes NDR-encoded stub data. Alignment is relative to the start of the encoder, which is the start of the stub data.
/// </summary>
public sealed class NdrEncoder
{
    /// <summary>First referent ID, and the step between two of them, as the Microsoft stubs number them.</summary>
    private const uint FirstReferentId = 0x0002_0000;
    private const uint ReferentIdStep = 4;

    private WireWriter _writer = new();
    private uint _nextReferentId = FirstReferentId;

    public NdrEncoder(NdrSyntax syntax) => Syntax = syntax;

    public NdrSyntax Syntax { get; }

    public bool IsNdr64 => Syntax == NdrSyntax.Ndr64;

    /// <summary>The number of bytes held.</summary>
    public int Length => _writer.Length;

    public ReadOnlySpan<byte> WrittenSpan => _writer.WrittenSpan;

    public byte[] ToArray() => _writer.ToArray();

    /// <summary>
    /// Encodes a complete value: the conformance NDR hoists in front of it, its inline representation and the referents
    /// of its embedded pointers. This is how a top-level parameter is marshaled.
    /// </summary>
    public void WriteValue<T>(NdrType<T> type, T value)
    {
        type.EncodeConformance(this, value);
        type.EncodeInline(this, value);
        type.EncodeDeferred(this, value);
    }

    /// <summary>
    /// Takes what was written so far, up to a multiple of 8 bytes, and keeps the rest: what follows keeps its alignment
    /// relative to the start of the stub. Send what this returns as the stub data so far, and <see cref="ToArray"/> last.
    /// </summary>
    public byte[] TakeWritten()
    {
        var count = _writer.Length - (_writer.Length % NdrStreamDecoder.MaxAlignment);
        var taken = _writer.WrittenSpan[..count].ToArray();
        var rest = new WireWriter();
        rest.WriteBytes(_writer.WrittenSpan[count..]);
        _writer.Clear();
        _writer = rest;
        return taken;
    }

    /// <summary>Writes zero bytes up to the next multiple of <paramref name="alignment"/> (a power of two).</summary>
    public void Align(int alignment) => _writer.WriteZeros(-_writer.Length & (alignment - 1));

    /// <summary>Aligns in NDR64 only, as it does for the trailing gap of structures and the arms of unions.</summary>
    public void AlignNdr64(int alignment)
    {
        if (IsNdr64)
        {
            Align(alignment);
        }
    }

    /// <summary>Writes raw bytes, without alignment.</summary>
    public void WriteBytes(ReadOnlySpan<byte> bytes) => _writer.WriteBytes(bytes);

    public void WriteByte(byte value) => _writer.WriteByte(value);

    public void WriteUInt16(ushort value)
    {
        Align(2);
        _writer.WriteUInt16LittleEndian(value);
    }

    public void WriteUInt32(uint value)
    {
        Align(4);
        _writer.WriteUInt32LittleEndian(value);
    }

    public void WriteUInt64(ulong value)
    {
        Align(8);
        _writer.WriteUInt64LittleEndian(value);
    }

    /// <summary>Writes an enumerated value: 16 bits in NDR, 32 bits in NDR64 (<c>[v1_enum]</c> types are plain 32-bit).</summary>
    public void WriteEnum(ushort value)
    {
        if (IsNdr64)
        {
            WriteUInt32(value);
        }
        else
        {
            WriteUInt16(value);
        }
    }

    /// <summary>Writes an array maximum count, offset or actual count: 32 bits in NDR, 64 bits in NDR64.</summary>
    public void WriteCount(long count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        if (IsNdr64)
        {
            WriteUInt64((ulong)count);
        }
        else
        {
            ArgumentOutOfRangeException.ThrowIfGreaterThan(count, uint.MaxValue);
            WriteUInt32((uint)count);
        }
    }

    /// <summary>Writes the representation of a pointer: a fresh referent ID, or 0 for a null pointer.</summary>
    public void WritePointer(bool isPresent)
    {
        uint id = 0;
        if (isPresent)
        {
            id = _nextReferentId;
            _nextReferentId = unchecked(_nextReferentId + ReferentIdStep);
        }

        if (IsNdr64)
        {
            WriteUInt64(id);
        }
        else
        {
            WriteUInt32(id);
        }
    }

    internal void WriteDouble(double value)
    {
        Span<byte> bytes = stackalloc byte[sizeof(double)];
        BinaryPrimitives.WriteDoubleLittleEndian(bytes, value);
        Align(sizeof(double));
        WriteBytes(bytes);
    }

    internal void WriteSingle(float value)
    {
        Span<byte> bytes = stackalloc byte[sizeof(float)];
        BinaryPrimitives.WriteSingleLittleEndian(bytes, value);
        Align(sizeof(float));
        WriteBytes(bytes);
    }
}
