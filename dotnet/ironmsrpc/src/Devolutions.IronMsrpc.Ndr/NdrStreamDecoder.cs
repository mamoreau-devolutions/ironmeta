using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Ndr;

/// <summary>What <see cref="NdrStreamDecoder.ReadPipeChunk"/> found.</summary>
public enum NdrPipeRead
{
    /// <summary>No more elements yet: <see cref="NdrStreamDecoder.Feed"/> more stub data.</summary>
    NeedMore,

    /// <summary>Elements of the pipe, never none: a chunk, or the part of one that is there.</summary>
    Chunk,

    /// <summary>The empty chunk that ends the pipe.</summary>
    End,
}

/// <summary>
/// Decodes stub data that arrives in pieces (the response fragments of a call): each value is decoded once all its bytes are
/// there. NDR aligns every value relative to the start of the stub, at most to 8 bytes, so what is decoded is only dropped
/// by multiples of 8.
/// </summary>
public sealed class NdrStreamDecoder
{
    /// <summary>The largest alignment of NDR and NDR64.</summary>
    internal const int MaxAlignment = 8;

    /// <summary>How much waits for the end of a value: a forged count cannot make the decoder buffer more.</summary>
    private const int MaxPending = 64 * 1024 * 1024;

    private byte[] _buffer = [];
    private int _length;
    private int _position;
    private long _chunkCount;
    private long _chunkLeft;

    public NdrStreamDecoder(NdrSyntax syntax) => Syntax = syntax;

    public NdrSyntax Syntax { get; }

    /// <summary>The stub data received and not decoded yet.</summary>
    public ReadOnlyMemory<byte> Remaining => _buffer.AsMemory(_position, _length - _position);

    /// <summary>Adds the next piece of the stub.</summary>
    public void Feed(ReadOnlySpan<byte> bytes)
    {
        if ((long)_length - _position + bytes.Length > MaxPending)
        {
            throw new WireFormatException("NDR value larger than 64 MiB");
        }

        var consumed = _position - (_position % MaxAlignment);
        var kept = _length - consumed;
        var needed = kept + bytes.Length;
        if (needed > _buffer.Length)
        {
            var grown = new byte[Math.Max(needed, (int)Math.Min(_buffer.Length * 2L, MaxPending))];
            _buffer.AsSpan(consumed, kept).CopyTo(grown);
            _buffer = grown;
        }
        else
        {
            _buffer.AsSpan(consumed, kept).CopyTo(_buffer);
        }

        bytes.CopyTo(_buffer.AsSpan(kept));
        _length = needed;
        _position -= consumed;
    }

    /// <summary>
    /// Decodes with <paramref name="read"/> if the input holds all it needs; nothing is consumed otherwise.
    /// </summary>
    public bool TryRead<T>(Func<NdrDecoder, T> read, out T value)
    {
        var decoder = CreateDecoder();
        try
        {
            value = read(decoder);
        }
        catch (NdrIncompleteException)
        {
            value = default!;
            return false;
        }

        _position = decoder.Position;
        return true;
    }

    /// <summary>Decodes a complete value (as <see cref="NdrDecoder.ReadValue"/>), if it is all there.</summary>
    public bool TryReadValue<T>(NdrType<T> type, out T value) => TryRead(d => d.ReadValue(type), out value);

    /// <summary>
    /// Decodes the next elements of a pipe: those that are there, without waiting for the end of their chunk, whose size is
    /// the sender's choice. Each is decoded once, however many pieces the chunk comes in.
    /// </summary>
    public NdrPipeRead ReadPipeChunk<T>(NdrType<T> element, out T[] items)
    {
        items = [];
        while (true)
        {
            if (_chunkCount == 0)
            {
                if (!TryRead(d => ReadChunkStart(d, element), out var count))
                {
                    return NdrPipeRead.NeedMore;
                }

                if (count == 0)
                {
                    return NdrPipeRead.End;
                }

                (_chunkCount, _chunkLeft) = (count, count);
            }
            else if (_chunkLeft == 0)
            {
                var whole = _chunkCount;
                if (!TryRead(d => ReadChunkEnd(d, whole), out _))
                {
                    return NdrPipeRead.NeedMore;
                }

                _chunkCount = 0;
            }
            else
            {
                items = ReadItems(element);
                _chunkLeft -= items.Length;
                return items.Length > 0 ? NdrPipeRead.Chunk : NdrPipeRead.NeedMore;
            }
        }
    }

    private static long ReadChunkStart<T>(NdrDecoder decoder, NdrType<T> element)
    {
        var count = decoder.ReadChunkCount(element);
        if (count == 0)
        {
            decoder.ReadChunkEnd(0);
        }

        return count;
    }

    private static bool ReadChunkEnd(NdrDecoder decoder, long count)
    {
        decoder.ReadChunkEnd(count);
        return true;
    }

    private T[] ReadItems<T>(NdrType<T> element)
    {
        var decoder = CreateDecoder();
        var items = new List<T>();
        try
        {
            while (items.Count < _chunkLeft && decoder.Remaining > 0)
            {
                items.Add(decoder.ReadChunkItem(element));
                _position = decoder.Position;
            }
        }
        catch (NdrIncompleteException)
        {
            // The rest of this element comes with the next piece.
        }

        return [.. items];
    }

    private NdrDecoder CreateDecoder()
    {
        var decoder = new NdrDecoder(Syntax, _buffer.AsMemory(0, _length));
        decoder.ReadBytes(_position);
        return decoder;
    }
}
