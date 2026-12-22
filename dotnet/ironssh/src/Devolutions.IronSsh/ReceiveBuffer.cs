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
    private readonly Queue<ReadOnlyMemory<byte>> _chunks = [];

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
            _chunks.Enqueue(data);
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
            var rest = chunk.Span[_consumed..];
            var taken = Math.Min(rest.Length, destination.Length - count);
            rest[..taken].CopyTo(destination[count..]);
            count += taken;
            _consumed += taken;
            if (_consumed == chunk.Length)
            {
                _chunks.Dequeue();
                _consumed = 0;
            }
        }

        _length -= count;
        Credit();
        return true;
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
}
