namespace Devolutions.IronSsh;

/// <summary>A stream of a channel. Reads and writes may run at the same time; the blocking ones wait for a signal only.</summary>
internal sealed class ChannelStream(SshChannel channel, ReceiveBuffer? source, bool isWritable, Action? onDispose) : Stream
{
    /// <summary>A long write queues a piece at a time, and waits for room in between.</summary>
    private const int MaxPiece = 128 * 1024;

    public override bool CanRead => source is not null;

    public override bool CanWrite => isWritable;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public SshChannel Channel => channel;

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        int count;
        while (!channel.TryRead(Source, buffer.Span, out count, out var changed))
        {
            await changed.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        return count;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(Span<byte> buffer)
    {
        int count;
        while (!channel.TryRead(Source, buffer, out count, out var changed))
        {
            // Through the task and not a monitor, so that the thread pool replaces a blocked thread at once: the connection
            // needs one to get here the data that this waits for.
            changed.GetAwaiter().GetResult();
        }

        return count;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        EnsureWritable();
        cancellationToken.ThrowIfCancellationRequested();
        for (; !buffer.IsEmpty; buffer = buffer[Math.Min(MaxPiece, buffer.Length)..])
        {
            await channel.Write(buffer.Span[..Math.Min(MaxPiece, buffer.Length)]).WaitAsync(cancellationToken)
                .ConfigureAwait(false);
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        EnsureWritable();
        for (; !buffer.IsEmpty; buffer = buffer[Math.Min(MaxPiece, buffer.Length)..])
        {
            channel.Write(buffer[..Math.Min(MaxPiece, buffer.Length)]).GetAwaiter().GetResult();
        }
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    /// <summary>Does nothing: what is written goes out by itself.</summary>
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
            onDispose?.Invoke();
        }

        base.Dispose(disposing);
    }

    private ReceiveBuffer Source => source ?? throw new NotSupportedException("The stream is for writing only.");

    private void EnsureWritable()
    {
        if (!isWritable)
        {
            throw new NotSupportedException("The stream is for reading only.");
        }
    }
}
