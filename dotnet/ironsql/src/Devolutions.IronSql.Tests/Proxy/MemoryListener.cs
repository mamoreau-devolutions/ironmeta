using System.Collections.Concurrent;
using System.IO.Pipelines;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Tests.Proxy;

/// <summary>
/// Serves connections that stay in memory: for the tests with a time limit, or that find out whether something hangs, which
/// a slow network would look like.
/// </summary>
internal sealed class MemoryListener(Func<Stream, CancellationToken, Task> serve) : IStreamConnector, IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentQueue<Task> _connections = new();
    private CancellationTokenSource _drop = new();

    /// <summary>How the connections ended, in the order they came.</summary>
    public IReadOnlyCollection<Task> Connections => _connections;

    /// <summary>Connects, whatever the address.</summary>
    public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
        new(new ConnectedStream(Connect()));

    /// <summary>
    /// Whether the stream of a client tells that its other side closed, by <see cref="Stream.CanRead"/>. A stream in general
    /// does not, short of reading it.
    /// </summary>
    public bool TellsEnd { get; init; }

    public Stream Connect()
    {
        var (server, client) = CreatePair(TellsEnd);
        Serve(server);
        return client;
    }

    /// <summary>Serves a connection made elsewhere.</summary>
    public void Serve(Stream connection) => _connections.Enqueue(Task.Run(() => ServeAsync(connection, _drop.Token)));

    /// <summary>Stops serving the present connections, as <c>SqlServer.DropConnections</c>, and waits for their end.</summary>
    public async Task DropConnectionsAsync()
    {
        using var drop = _drop;
        _drop = new CancellationTokenSource();
        await drop.CancelAsync();
        await Task.WhenAll(_connections).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        await Task.WhenAll(_connections).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _stop.Dispose();
        _drop.Dispose();
    }

    private async Task ServeAsync(Stream stream, CancellationToken drop)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token, drop);
        await serve(stream, stop.Token);
    }

    /// <summary>The two ends of a connection.</summary>
    /// <param name="tellsEnd">See <see cref="TellsEnd"/>.</param>
    public static (Stream Server, Stream Client) CreatePair(bool tellsEnd = false)
    {
        var up = new Pipe();
        var down = new Pipe();
        var server = new End(up.Reader, down.Writer, null);
        return (server, new End(down.Reader, up.Writer, tellsEnd ? server : null));
    }

    private sealed class End(PipeReader reader, PipeWriter writer, End? watched) : Stream
    {
        private readonly Stream _input = reader.AsStream();
        private int _closed;

        public override bool CanRead => _closed == 0 && watched is not { _closed: not 0 };

        public override bool CanSeek => false;

        public override bool CanWrite => _closed == 0;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                return await _input.ReadAsync(buffer, cancellationToken);
            }
            catch (Exception e) when (
                e is InvalidOperationException
                || (e is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                throw new ObjectDisposedException("the connection is closed", e);
            }
        }

        public override void Write(byte[] buffer, int offset, int count) =>
            WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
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
                throw new IOException("the other side closed the connection");
            }
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (Interlocked.Exchange(ref _closed, 1) == 0)
            {
                // A read in progress ends, as that of a socket does.
                reader.CancelPendingRead();
                writer.Complete();
                reader.Complete();
            }

            base.Dispose(disposing);
        }
    }
}
