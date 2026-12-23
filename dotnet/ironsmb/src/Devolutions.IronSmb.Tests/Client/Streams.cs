using System.Buffers;
using System.IO.Pipelines;
using System.Net;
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
internal sealed class DuplexStream(PipeReader reader, PipeWriter writer) : TestStream, IPeerStream
{
    private int _isClosed;

    /// <summary>The address that the test connected to.</summary>
    public IPEndPoint? Peer { get; init; }

    /// <param name="window">How much an end may write before the other one reads.</param>
    /// <param name="address">That of the server.</param>
    public static (DuplexStream Client, DuplexStream Server) CreatePair(
        int window = 1 << 20, IPEndPoint? address = null)
    {
        var options = new PipeOptions(
            pauseWriterThreshold: window, resumeWriterThreshold: window / 2, useSynchronizationContext: false);
        var (up, down) = (new Pipe(options), new Pipe(options));
        return (new DuplexStream(down.Reader, up.Writer) { Peer = address }, new DuplexStream(up.Reader, down.Writer));
    }

    public override async ValueTask<int> ReadAsync(
        Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        try
        {
            var result = await reader.ReadAsync(cancellationToken);
            ObjectDisposedException.ThrowIf(result.IsCanceled, this);
            var length = (int)Math.Min(buffer.Length, result.Buffer.Length);
            var data = result.Buffer.Slice(0, length);
            data.CopyTo(buffer.Span);
            reader.AdvanceTo(data.End);
            return length;
        }
        catch (InvalidOperationException e) when (e is not ObjectDisposedException)
        {
            throw new ObjectDisposedException("the connection is closed", e);
        }
    }

    public override async ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        FlushResult result;
        try
        {
            result = await writer.WriteAsync(buffer, cancellationToken);
        }
        catch (InvalidOperationException e)
        {
            throw new ObjectDisposedException("the connection is closed", e);
        }

        if (result.IsCompleted)
        {
            throw new IOException("the other end is closed");
        }
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    protected override void Dispose(bool disposing)
    {
        if (Interlocked.Exchange(ref _isClosed, 1) == 0)
        {
            // A read in progress ends, as that of a socket does, and so do the writes of the other end.
            writer.Complete();
            reader.CancelPendingRead();
            reader.Complete();
        }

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
        var connected = await TestNetwork.Instance.ConnectAsync(host, port, cancellationToken);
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
