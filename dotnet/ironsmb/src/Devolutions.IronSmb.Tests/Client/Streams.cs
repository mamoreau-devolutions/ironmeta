using System.IO.Pipelines;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>A stream made of two others, or over another, for the tests to override what they need.</summary>
internal abstract class TestStream : Stream
{
    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush() => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>One end of a connection in memory.</summary>
internal sealed class DuplexStream(PipeReader reader, PipeWriter writer) : TestStream
{
    /// <param name="window">How much an end may write before the other one reads.</param>
    public static (DuplexStream Client, DuplexStream Server) CreatePair(int window = 1 << 20)
    {
        var options = new PipeOptions(
            pauseWriterThreshold: window, resumeWriterThreshold: window / 2, useSynchronizationContext: false);
        var (up, down) = (new Pipe(options), new Pipe(options));
        return (new DuplexStream(down.Reader, up.Writer), new DuplexStream(up.Reader, down.Writer));
    }

    public override async ValueTask<int> ReadAsync(
        Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var result = await reader.ReadAsync(cancellationToken);
        var length = (int)Math.Min(buffer.Length, result.Buffer.Length);
        var data = result.Buffer.Slice(0, length);
        var position = 0;
        foreach (var segment in data)
        {
            segment.CopyTo(buffer[position..]);
            position += segment.Length;
        }

        reader.AdvanceTo(data.End);
        return length;
    }

    public override async ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if ((await writer.WriteAsync(buffer, cancellationToken)).IsCompleted)
        {
            throw new IOException("the other end is closed");
        }
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    protected override void Dispose(bool disposing)
    {
        writer.Complete();
        reader.CancelPendingRead();
        base.Dispose(disposing);
    }
}

/// <summary>Opens connections that the test can cut, as a network failure would.</summary>
internal sealed class SeverableConnector : IStreamConnector
{
    private readonly List<SeverableStream> _streams = [];

    public async ValueTask<ConnectedStream> ConnectAsync(
        string host, int port, CancellationToken cancellationToken = default)
    {
        var connected = await SmbTcpConnector.Instance.ConnectAsync(host, port, cancellationToken);
        var stream = new SeverableStream(connected.Stream);
        lock (_streams)
        {
            _streams.Add(stream);
        }

        return new ConnectedStream(stream);
    }

    /// <summary>Cuts the connections opened so far, or the first ones.</summary>
    /// <param name="count">How many.</param>
    /// <param name="halfOpen">The server's end stays, silent: to it, the connections look alive.</param>
    public void Sever(int count = int.MaxValue, bool halfOpen = false)
    {
        lock (_streams)
        {
            foreach (var stream in _streams.Take(count))
            {
                stream.Sever(halfOpen);
            }

            _streams.RemoveRange(0, Math.Min(count, _streams.Count));
        }
    }

    private sealed class SeverableStream(Stream inner) : TestStream
    {
        private readonly CancellationTokenSource _cut = new();
        private volatile bool _halfOpen;

        public void Sever(bool halfOpen)
        {
            _halfOpen = halfOpen;
            _cut.Cancel();
            if (!halfOpen)
            {
                inner.Dispose();
            }
        }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                return await inner.ReadAsync(buffer, _cut.Token);
            }
            catch (Exception) when (_cut.IsCancellationRequested)
            {
                return 0;
            }
        }

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            _cut.IsCancellationRequested
                ? throw new IOException("the connection was cut")
                : inner.WriteAsync(buffer, cancellationToken);

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        protected override void Dispose(bool disposing)
        {
            if (!_halfOpen)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
