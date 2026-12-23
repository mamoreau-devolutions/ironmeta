namespace Devolutions.IronSsh;

/// <summary>
/// What the server sent on one stream of a channel, until the application reads it. Used under the lock of the connection.
/// </summary>
/// <param name="credit">Allows the server to send as many bytes again.</param>
/// <param name="free">
/// How much may wait here at no cost for the window of the channel, which its two streams share: with it, a standard error
/// that no one reads does not stop the standard output.
/// </param>
internal sealed class ReceiveBuffer(Action<int> credit, int free)
{
    /// <summary>
    /// Data shorter than this is copied next to other data: a server that sends a byte at a time would otherwise take many times
    /// the memory of its data.
    /// </summary>
    private const int MinChunk = 4096;

    private const int BlockLength = 2 * MinChunk;

    private readonly Queue<Chunk> _chunks = [];

    /// <summary>The last chunk, if it is a block with room for more.</summary>
    private Chunk? _block;

    /// <summary>What was read of the first chunk.</summary>
    private int _consumed;
    private int _length;
    private int _uncredited;
    private bool _isDiscarding;
    private Func<Exception?>? _end;
    private TaskCompletionSource? _changed;

    public void Add(ReadOnlyMemory<byte> data)
    {
        if (_end is not null || _isDiscarding)
        {
            credit(data.Length);
            return;
        }

        if (!data.IsEmpty)
        {
            Append(data);
            _length += data.Length;
            _uncredited += data.Length;
            Credit();
            Wake();
        }
    }

    /// <summary>Drops what is here and what comes, as when the application only wants the other stream.</summary>
    public void Discard()
    {
        _isDiscarding = true;
        _chunks.Clear();
        _block = null;
        _consumed = 0;
        _length = 0;
        Credit();
    }

    /// <summary>
    /// Nothing more comes: once the data is read, reads fail with <paramref name="error"/>, or end when there is none.
    /// </summary>
    public void End(Func<Exception?> error)
    {
        _end ??= error;
        Wake();
    }

    /// <summary>Takes some of the data; otherwise gives what to wait for before trying again.</summary>
    public bool TryRead(Span<byte> destination, out int count, out Task changed)
    {
        changed = Task.CompletedTask;
        count = 0;
        if (_length == 0)
        {
            if (_end is null)
            {
                changed = (_changed ??= Connection.CreateSource()).Task;
                return false;
            }

            return _end() is { } error ? throw error : true;
        }

        while (count < destination.Length && _chunks.TryPeek(out var chunk))
        {
            var rest = chunk.Data.Span[_consumed..chunk.Length];
            var taken = Math.Min(rest.Length, destination.Length - count);
            rest[..taken].CopyTo(destination[count..]);
            count += taken;
            _consumed += taken;
            if (_consumed == chunk.Length)
            {
                _chunks.Dequeue();
                _consumed = 0;
                _block = _chunks.Count == 0 ? null : _block;
            }
        }

        _length -= count;
        Credit();
        return true;
    }

    private void Append(ReadOnlyMemory<byte> data)
    {
        if (data.Length >= MinChunk)
        {
            _chunks.Enqueue(new Chunk(data, data.Length));
            _block = null;
            return;
        }

        if (_block is null || _block.Room.Length - _block.Length < data.Length)
        {
            // Little at first, for the applications that read as it comes.
            var room = new byte[_chunks.Count == 0 ? Math.Max(data.Length, 256) : BlockLength];
            _block = new Chunk(room, 0) { Room = room };
            _chunks.Enqueue(_block);
        }

        data.CopyTo(_block.Room.AsMemory(_block.Length));
        _block.Length += data.Length;
    }

    private void Wake()
    {
        _changed?.TrySetResult();
        _changed = null;
    }

    private void Credit()
    {
        var kept = Math.Min(_uncredited, Math.Max(0, _length - free));
        if (_uncredited > kept)
        {
            credit(_uncredited - kept);
            _uncredited = kept;
        }
    }

    private sealed class Chunk(ReadOnlyMemory<byte> data, int length)
    {
        public ReadOnlyMemory<byte> Data { get; } = data;

        public int Length { get; set; } = length;

        /// <summary>The array of a block, to add to.</summary>
        public byte[] Room { get; init; } = [];
    }
}
