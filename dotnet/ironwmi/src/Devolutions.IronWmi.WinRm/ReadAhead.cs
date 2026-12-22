namespace Devolutions.IronWmi.WinRm;

/// <summary>
/// The reading side of a connection. Between two requests, a read is under way, which ends when the server closes the
/// connection.
/// </summary>
internal sealed class ReadAhead(Stream stream)
{
    private readonly byte[] _buffer = new byte[1024];
    private int _start;
    private int _end;
    private Task<int>? _read;

    /// <summary>
    /// Whether the server closed the connection since <see cref="Start"/>, or sent something without being asked.
    /// </summary>
    public bool HasEnded => _read is { IsCompleted: true };

    /// <summary>Starts to watch the connection, once a response was read.</summary>
    public void Start()
    {
        if (_read is not null)
        {
            return;
        }

        try
        {
            _read = stream.ReadAsync(_buffer.AsMemory()).AsTask();
        }
        catch (Exception e)
        {
            _read = Task.FromException<int>(e);
        }

        // Nobody waits for it when the connection is closed.
        _ = _read.ContinueWith(
            static read => _ = read.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    /// <summary>Reads from the connection. When it is canceled, the connection is of no more use.</summary>
    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        if (_read is { } read)
        {
            _end = await read.WaitAsync(cancellationToken).ConfigureAwait(false);
            _start = 0;
            _read = null;
            if (_end == 0)
            {
                return 0;
            }
        }

        if (_start == _end)
        {
            return await stream.ReadAsync(destination, cancellationToken).ConfigureAwait(false);
        }

        var count = Math.Min(_end - _start, destination.Length);
        _buffer.AsSpan(_start, count).CopyTo(destination.Span);
        _start += count;
        return count;
    }
}
