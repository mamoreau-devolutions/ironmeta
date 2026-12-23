using System.IO.Pipelines;

namespace Devolutions.IronLdap.Tests.Client;

/// <summary>One end of an in-memory connection, whose writes wait once the peer leaves too much unread.</summary>
internal sealed class Duplex : Stream
{
    private readonly Stream _input;
    private readonly Stream _output;
    private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private volatile Duplex? _lost;
    private volatile TaskCompletionSource? _held;

    private Duplex(PipeReader input, PipeWriter output)
    {
        _input = input.AsStream();
        _output = output.AsStream();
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

    /// <summary>Done once this end is disposed.</summary>
    public Task Disposed => _disposed.Task;

    public static (Duplex Client, Duplex Server) Create(int capacity = 64 * 1024)
    {
        var options = new PipeOptions(pauseWriterThreshold: capacity, resumeWriterThreshold: capacity / 2);
        var (up, down) = (new Pipe(options), new Pipe(options));
        return (new Duplex(down.Reader, up.Writer), new Duplex(up.Reader, down.Writer));
    }

    /// <summary>The peer is gone, but this end learns it only as it writes, and what it writes is lost.</summary>
    public void Lose(Duplex peer) => _lost = peer;

    /// <summary>Nothing leaves this end any more: a write waits until it is cancelled. Done once one waits.</summary>
    public Task HoldWrites()
    {
        var held = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _held = held;
        return held.Task;
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        _input.ReadAsync(buffer, cancellationToken);

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        _input.ReadAsync(buffer, offset, count, cancellationToken);

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_lost is { } peer)
        {
            peer.Dispose();
            return default;
        }

        if (_held is { } held)
        {
            held.TrySetResult();
            return new ValueTask(Task.Delay(Timeout.Infinite, cancellationToken));
        }

        return _output.WriteAsync(buffer, cancellationToken);
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        _output.WriteAsync(buffer, offset, count, cancellationToken);

    public override Task FlushAsync(CancellationToken cancellationToken) => _output.FlushAsync(cancellationToken);

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <summary>SslStream writes its alerts this way.</summary>
    public override void Write(byte[] buffer, int offset, int count) => _output.Write(buffer, offset, count);

    public override void Flush() => _output.Flush();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        _input.Dispose();
        _output.Dispose();
        base.Dispose(disposing);
        _disposed.TrySetResult();
    }
}
