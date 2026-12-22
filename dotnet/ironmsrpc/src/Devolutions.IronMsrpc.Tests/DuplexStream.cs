using System.IO.Pipelines;

namespace Devolutions.IronMsrpc.Tests;

/// <summary>One end of a connection in memory: it buffers 64 KiB each way, then writes wait for the other end to read.</summary>
internal sealed class DuplexStream : Stream
{
    private readonly PipeReader _reader;
    private readonly PipeWriter _writer;
    private readonly Stream _input;
    private readonly Stream _output;

    private DuplexStream(PipeReader reader, PipeWriter writer)
    {
        (_reader, _writer) = (reader, writer);
        (_input, _output) = (reader.AsStream(), writer.AsStream());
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

    /// <summary>The two ends of a connection.</summary>
    public static (Stream Client, Stream Server) Create()
    {
        // Continuations on the thread pool, as with a socket.
        var (up, down) = (new Pipe(), new Pipe());
        return (new DuplexStream(down.Reader, up.Writer), new DuplexStream(up.Reader, down.Writer));
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        _input.ReadAsync(buffer, cancellationToken);

    public override async ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var result = await _writer.WriteAsync(buffer, cancellationToken);
        if (result.IsCompleted)
        {
            throw new IOException("the other end closed the connection");
        }
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count) => _input.Read(buffer, offset, count);

    public override void Write(byte[] buffer, int offset, int count) => _output.Write(buffer, offset, count);

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        _reader.CancelPendingRead();
        _writer.Complete();
        try
        {
            _reader.Complete();
        }
        catch (InvalidOperationException)
        {
            // A read is in progress, which was just canceled.
        }

        base.Dispose(disposing);
    }
}
