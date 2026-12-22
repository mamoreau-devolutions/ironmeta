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

    /// <summary>How the connections ended, in the order they came.</summary>
    public IReadOnlyCollection<Task> Connections => _connections;

    /// <summary>Connects, whatever the address.</summary>
    public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
        new(new ConnectedStream(Connect()));

    public Stream Connect()
    {
        var up = new Pipe();
        var down = new Pipe();
        _connections.Enqueue(Task.Run(() => serve(new End(up.Reader, down.Writer), _stop.Token)));
        return new End(down.Reader, up.Writer);
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        await Task.WhenAll(_connections).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _stop.Dispose();
    }

    private sealed class End(PipeReader reader, PipeWriter writer) : Stream
    {
        private readonly Stream _input = reader.AsStream();
        private int _closed;

        public override bool CanRead => _closed == 0;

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
