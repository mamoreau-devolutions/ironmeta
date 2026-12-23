using System.Net.Security;

namespace Devolutions.IronLdap.Proxy;

/// <summary>
/// A stream with a read in progress, whose bytes come first: TLS starts on a connection that was being read, and not
/// every stream can cancel a read.
/// </summary>
internal sealed class PendingReadStream(Stream inner, Task<int> pending, byte[] buffer) : Stream
{
    private Task<int>? _pending = pending;
    private int _position;

    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(
        Memory<byte> destination,
        CancellationToken cancellationToken = default)
    {
        if (_pending is null)
        {
            return await inner.ReadAsync(destination, cancellationToken).ConfigureAwait(false);
        }

        var received = await _pending.WaitAsync(cancellationToken).ConfigureAwait(false);
        var count = Math.Min(received - _position, destination.Length);
        buffer.AsSpan(_position, count).CopyTo(destination.Span);
        _position += count;
        if (_position == received)
        {
            _pending = null;
        }

        return count;
    }

    public override Task<int> ReadAsync(
        byte[] destination,
        int offset,
        int count,
        CancellationToken cancellationToken) =>
        ReadAsync(destination.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] destination, int offset, int count) =>
        ReadAsync(destination.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override ValueTask WriteAsync(
        ReadOnlyMemory<byte> source,
        CancellationToken cancellationToken = default) => inner.WriteAsync(source, cancellationToken);

    public override Task WriteAsync(byte[] source, int offset, int count, CancellationToken cancellationToken) =>
        inner.WriteAsync(source, offset, count, cancellationToken);

    public override void Write(byte[] source, int offset, int count) => inner.Write(source, offset, count);

    public override void Flush() => inner.Flush();

    public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override async ValueTask DisposeAsync()
    {
        await inner.DisposeAsync().ConfigureAwait(false);
        await base.DisposeAsync().ConfigureAwait(false);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Dispose();
            _pending.Forget();
        }

        base.Dispose(disposing);
    }
}

/// <summary>One end of the proxy: its stream, and the read in progress.</summary>
internal sealed class Peer(Stream stream) : IAsyncDisposable
{
    private byte[] _buffer = new byte[16 * 1024];

    public Stream Stream { get; private set; } = stream;

    /// <summary>The read in progress, or null.</summary>
    public Task<int>? Reading { get; private set; }

    /// <summary>Whether <see cref="TakeAsync"/> has bytes to return, or the end.</summary>
    public bool HasRead => Reading is { IsCompleted: true };

    /// <summary>Starts reading, unless a read is in progress.</summary>
    public Task<int> Read(CancellationToken cancellationToken) =>
        Reading ??= Stream.ReadAsync(_buffer, cancellationToken).AsTask();

    /// <summary>The bytes read, valid until the next read; empty at the end of the stream.</summary>
    public async ValueTask<ReadOnlyMemory<byte>> TakeAsync()
    {
        var reading = Reading!;
        Reading = null;
        return _buffer.AsMemory(0, await reading.ConfigureAwait(false));
    }

    /// <summary>Replaces the stream with TLS over it.</summary>
    public async Task<T> SecureAsync<T>(Func<Stream, Task<T>> secure)
        where T : Stream
    {
        if (Reading is { } pending)
        {
            Stream = new PendingReadStream(Stream, pending, _buffer);
            Reading = null;
            _buffer = new byte[_buffer.Length];
        }

        var tls = await secure(Stream).ConfigureAwait(false);
        Stream = tls;
        return tls;
    }

    /// <summary>
    /// Tells the peer that nothing more follows, which TLS sets apart from a connection cut by someone else.
    /// </summary>
    public async ValueTask ShutdownAsync(TimeSpan limit, CancellationToken cancellationToken)
    {
        if (Stream is not SslStream tls)
        {
            return;
        }

        try
        {
            await tls.ShutdownAsync().WaitAsync(limit, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException
            or TimeoutException)
        {
            // It is gone, or does not read.
        }
    }

    public async ValueTask DisposeAsync()
    {
        await Stream.DisposeAsync().ConfigureAwait(false);
        Reading.Forget();
    }
}

internal static class TaskExtensions
{
    /// <summary>Observes the failure of a task that nobody waits for.</summary>
    public static void Forget(this Task? task) => task?.ContinueWith(
        ended => ended.Exception,
        CancellationToken.None,
        TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
        TaskScheduler.Default);
}
