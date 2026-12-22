using System.Diagnostics.CodeAnalysis;

namespace Devolutions.IronSsh.Server;

/// <summary>
/// One end of an in-memory connection. Each direction holds a limited number of bytes: a write waits for the other end to read.
/// Disposing of an end ends the data of the other one, whose writes then fail.
/// </summary>
[SuppressMessage("Naming", "CA1711", Justification = "It is a stream.")]
public sealed class DuplexStream : Stream
{
    private readonly Pipe _incoming;
    private readonly Pipe _outgoing;

    private DuplexStream(Pipe incoming, Pipe outgoing) => (_incoming, _outgoing) = (incoming, outgoing);

    /// <summary>The two ends of a connection.</summary>
    public static (DuplexStream First, DuplexStream Second) Create(int capacity = 256 * 1024)
    {
        var (a, b) = (new Pipe(capacity), new Pipe(capacity));
        return (new DuplexStream(a, b), new DuplexStream(b, a));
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

    /// <summary>Ends the data of the other end, which may still write.</summary>
    public void EndWriting() => _outgoing.EndWriting();

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        _incoming.ReadAsync(buffer, cancellationToken);

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
        _outgoing.WriteAsync(buffer, cancellationToken);

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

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
            _outgoing.EndWriting();
            _incoming.EndReading();
        }

        base.Dispose(disposing);
    }

    private sealed class Pipe(int capacity)
    {
        private readonly object _lock = new();
        private readonly byte[] _buffer = new byte[capacity];
        private int _start;
        private int _length;
        private bool _isWritingEnded;
        private bool _isReadingEnded;
        private TaskCompletionSource _changed = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken)
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Task changed;
                lock (_lock)
                {
                    ObjectDisposedException.ThrowIf(_isReadingEnded, typeof(DuplexStream));
                    if (_length != 0 || _isWritingEnded || destination.IsEmpty)
                    {
                        var count = Math.Min(destination.Length, _length);
                        var first = Math.Min(count, _buffer.Length - _start);
                        _buffer.AsSpan(_start, first).CopyTo(destination.Span);
                        _buffer.AsSpan(0, count - first).CopyTo(destination.Span[first..]);
                        _start = (_start + count) % _buffer.Length;
                        _length -= count;
                        Notify();
                        return count;
                    }

                    changed = _changed.Task;
                }

                await changed.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken)
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                Task changed;
                lock (_lock)
                {
                    ObjectDisposedException.ThrowIf(_isWritingEnded, typeof(DuplexStream));
                    if (_isReadingEnded)
                    {
                        throw new IOException("The other end is closed.");
                    }

                    var count = Math.Min(source.Length, _buffer.Length - _length);
                    var end = (_start + _length) % _buffer.Length;
                    var first = Math.Min(count, _buffer.Length - end);
                    source.Span[..first].CopyTo(_buffer.AsSpan(end));
                    source.Span[first..count].CopyTo(_buffer);
                    _length += count;
                    source = source[count..];
                    if (count != 0)
                    {
                        Notify();
                    }

                    if (source.IsEmpty)
                    {
                        return;
                    }

                    changed = _changed.Task;
                }

                await changed.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public void EndWriting()
        {
            lock (_lock)
            {
                _isWritingEnded = true;
                Notify();
            }
        }

        public void EndReading()
        {
            lock (_lock)
            {
                _isReadingEnded = true;
                Notify();
            }
        }

        private void Notify()
        {
            _changed.TrySetResult();
            _changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }
}
