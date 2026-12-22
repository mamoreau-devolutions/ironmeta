namespace Devolutions.IronWmi.WinRm;

/// <summary>
/// What an <see cref="System.Net.Security.SslStream"/> runs over when its records travel in HTTP messages: it writes them to
/// memory, and reads those that were fed.
/// </summary>
internal sealed class RecordStream : Stream
{
    private readonly object _lock = new();
    private readonly MemoryStream _output = new();
    private byte[] _input = [];
    private int _position;
    private bool _isEnded;
    private TaskCompletionSource? _read;
    private TaskCompletionSource _starved = NewSource();

    /// <summary>Ends once a read waits for records of the peer.</summary>
    public Task Starved
    {
        get
        {
            lock (_lock)
            {
                return _starved.Task;
            }
        }
    }

    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>Gives the records of the peer.</summary>
    public void Feed(ReadOnlySpan<byte> records)
    {
        TaskCompletionSource? read;
        lock (_lock)
        {
            _input = [.. _input.AsSpan(_position), .. records];
            _position = 0;
            if (_starved.Task.IsCompleted)
            {
                _starved = NewSource();
            }

            (read, _read) = (_read, null);
        }

        read?.TrySetResult();
    }

    /// <summary>From now on, a read without records does not wait for more: it finds the end of the stream.</summary>
    public void End()
    {
        TaskCompletionSource? read;
        lock (_lock)
        {
            _isEnded = true;
            (read, _read) = (_read, null);
        }

        read?.TrySetResult();
    }

    /// <summary>The records written since the last call.</summary>
    public byte[] TakeOutput()
    {
        lock (_lock)
        {
            var output = _output.ToArray();
            _output.SetLength(0);
            return output;
        }
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        while (true)
        {
            Task read;
            lock (_lock)
            {
                if (_position < _input.Length || _isEnded || buffer.IsEmpty)
                {
                    return Take(buffer.Span);
                }

                _read ??= NewSource();
                read = _read.Task;
                _starved.TrySetResult();
            }

            await read.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>Never waits: only for after <see cref="End"/>.</summary>
    public override int Read(Span<byte> buffer)
    {
        lock (_lock)
        {
            return Take(buffer);
        }
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        lock (_lock)
        {
            _output.Write(buffer);
        }
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Write(buffer.Span);
        return ValueTask.CompletedTask;
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        Write(buffer.AsSpan(offset, count));
        return Task.CompletedTask;
    }

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            End();
        }

        base.Dispose(disposing);
    }

    private static TaskCompletionSource NewSource() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private int Take(Span<byte> buffer)
    {
        var count = Math.Min(buffer.Length, _input.Length - _position);
        _input.AsSpan(_position, count).CopyTo(buffer);
        _position += count;
        return count;
    }
}
