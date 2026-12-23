using System.Buffers.Binary;

namespace Devolutions.IronPosh.Psrp;

/// <summary>
/// Cuts messages into fragments (MS-PSRP 2.2.4), each with a header of 21 bytes. Give the messages of one stream to one
/// fragmenter, in the order they are sent in.
/// </summary>
public sealed class Fragmenter
{
    public const int HeaderSize = 21;

    private readonly int _maxSize;
    private long _nextObjectId;

    /// <param name="maxSize">The largest size of a fragment, with its header.</param>
    public Fragmenter(int maxSize)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(maxSize, HeaderSize);
        _maxSize = maxSize;
    }

    /// <summary>
    /// Fragments messages into blocks of at most the largest size. Small messages share a block, as in the first request
    /// of a session.
    /// </summary>
    public IReadOnlyList<byte[]> Fragment(params ReadOnlySpan<PsrpMessage> messages)
    {
        var result = new List<byte[]>();
        var block = new MemoryStream();
        Span<byte> header = stackalloc byte[HeaderSize];
        foreach (var message in messages)
        {
            var bytes = message.Encode();
            var objectId = Interlocked.Increment(ref _nextObjectId);
            var offset = 0;
            for (var fragmentId = 0L; offset < bytes.Length; fragmentId++)
            {
                if (_maxSize - block.Length <= HeaderSize)
                {
                    result.Add(block.ToArray());
                    block.SetLength(0);
                }

                var length = Math.Min(bytes.Length - offset, _maxSize - HeaderSize - (int)block.Length);
                var isLast = offset + length == bytes.Length;
                BinaryPrimitives.WriteInt64BigEndian(header, objectId);
                BinaryPrimitives.WriteInt64BigEndian(header[8..], fragmentId);
                header[16] = (byte)((fragmentId == 0 ? 1 : 0) | (isLast ? 2 : 0));
                BinaryPrimitives.WriteInt32BigEndian(header[17..], length);
                block.Write(header);
                block.Write(bytes, offset, length);
                offset += length;
            }
        }

        if (block.Length > 0)
        {
            result.Add(block.ToArray());
        }

        return result;
    }
}

/// <summary>
/// Puts the messages of one stream together again. Fragments of different messages may alternate; those of one message
/// must come in order.
/// </summary>
/// <remarks>After an exception the stream is of no more use: what follows cannot be told from what is missing.</remarks>
public sealed class Defragmenter
{
    /// <summary>As many messages as may be incomplete at once.</summary>
    private const int MaxPending = 64;

    private readonly Dictionary<long, Pending> _pending = [];
    private readonly int _maxMessageSize;
    private long _pendingSize;

    /// <param name="maxMessageSize">
    /// The largest size of a message, and of all incomplete ones together. The peer decides how large its messages are.
    /// </param>
    public Defragmenter(int maxMessageSize = 256 << 20)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxMessageSize, PsrpMessage.HeaderSize);
        _maxMessageSize = maxMessageSize;
    }

    /// <summary>How many messages miss their last fragment.</summary>
    public int PendingCount => _pending.Count;

    /// <summary>The bytes that are held of those messages.</summary>
    public long PendingSize => _pendingSize;

    /// <summary>Takes a block of whole fragments, and returns the messages it completes.</summary>
    /// <exception cref="PsrpException">
    /// A fragment is cut, out of order or repeated, or a message too large or not valid.
    /// </exception>
    public IReadOnlyList<PsrpMessage> Add(ReadOnlyMemory<byte> block)
    {
        var result = new List<PsrpMessage>();
        while (!block.IsEmpty)
        {
            var header = block.Span;
            if (header.Length < Fragmenter.HeaderSize)
            {
                throw new PsrpException("a fragment is shorter than its header");
            }

            var objectId = BinaryPrimitives.ReadInt64BigEndian(header);
            var fragmentId = BinaryPrimitives.ReadInt64BigEndian(header[8..]);
            var isStart = (header[16] & 1) != 0;
            var isEnd = (header[16] & 2) != 0;
            var length = BinaryPrimitives.ReadUInt32BigEndian(header[17..]);
            block = block[Fragmenter.HeaderSize..];
            if (length > block.Length)
            {
                throw new PsrpException($"a fragment has {block.Length} bytes of {length}");
            }

            var data = block[..(int)length];
            block = block[(int)length..];
            if (isStart != (fragmentId == 0))
            {
                throw new PsrpException($"fragment {fragmentId} of message {objectId} has the wrong start flag");
            }

            if (Append(objectId, fragmentId, data, isEnd) is { } message)
            {
                result.Add(PsrpMessage.Decode(message));
            }
        }

        return result;
    }

    /// <summary>The whole message, when this fragment ends it.</summary>
    private ReadOnlyMemory<byte>? Append(long objectId, long fragmentId, ReadOnlyMemory<byte> data, bool isEnd)
    {
        var isKnown = _pending.TryGetValue(objectId, out var pending);
        if (fragmentId != (pending?.NextFragmentId ?? 0))
        {
            throw new PsrpException(
                $"fragment {fragmentId} of message {objectId} came instead of {pending?.NextFragmentId ?? 0}");
        }

        if (_pendingSize + data.Length > _maxMessageSize)
        {
            throw new PsrpException($"a message is larger than {_maxMessageSize} bytes");
        }

        if (!isKnown)
        {
            if (isEnd)
            {
                return data.ToArray();
            }

            if (_pending.Count == MaxPending)
            {
                throw new PsrpException($"more than {MaxPending} messages are incomplete");
            }

            pending = new Pending();
            _pending.Add(objectId, pending);
        }

        pending!.Data.Write(data.Span);
        pending.NextFragmentId++;
        _pendingSize += data.Length;
        if (!isEnd)
        {
            return null;
        }

        _pending.Remove(objectId);
        _pendingSize -= pending.Data.Length;
        return pending.Data.GetBuffer().AsMemory(0, (int)pending.Data.Length);
    }

    private sealed class Pending
    {
        public MemoryStream Data { get; } = new();

        public long NextFragmentId { get; set; }
    }
}
