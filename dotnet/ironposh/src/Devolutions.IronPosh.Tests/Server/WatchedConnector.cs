using System.Collections.Concurrent;
using System.Diagnostics;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>Knows of each connection whether a request is on it, and whether the client saw that it has ended.</summary>
internal sealed class WatchedConnector(IStreamConnector inner) : IStreamConnector
{
    private static readonly TimeSpan Limit = TimeSpan.FromMinutes(1);

    /// <summary>Less than the 30 seconds after which an idle session sends a request, which would be lost.</summary>
    private static readonly TimeSpan Notice = TimeSpan.FromSeconds(10);
    private readonly ConcurrentQueue<Watched> _connections = new();

    public IReadOnlyCollection<Watched> Connections => _connections;

    public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
    {
        var connected = await inner.ConnectAsync(host, port, cancellationToken);
        var watched = new Watched(connected.Stream);
        _connections.Enqueue(watched);
        return connected with { Stream = watched };
    }

    /// <summary>
    /// Ends all connections while no request is on them, and waits until the client knows. For a client with one connection:
    /// it does not wait for output between two pipelines.
    /// </summary>
    /// <param name="end">Ends them, and is done once they are closed on the other side.</param>
    /// <returns>
    /// False when the client did not learn it: the machine lost the end of a connection, and nobody sends that again.
    /// </returns>
    public async Task<bool> EndIdleAsync(Func<Task> end)
    {
        // A request may follow the last answer, but not so long after it.
        if (!await UntilAsync(c => c.IdleTime > TimeSpan.FromMilliseconds(500), Limit))
        {
            throw new TimeoutException("the connections do not become idle");
        }

        await end();
        if (!await UntilAsync(c => c.HasEnded, Notice))
        {
            return false;
        }

        // The client learns it from what the read gives, right after this.
        await Task.Delay(100);
        return true;
    }

    private async Task<bool> UntilAsync(Func<Watched, bool> condition, TimeSpan limit)
    {
        for (var watch = Stopwatch.StartNew(); !_connections.All(condition); await Task.Delay(20))
        {
            if (watch.Elapsed > limit)
            {
                return false;
            }
        }

        return true;
    }

    internal sealed class Watched(Stream inner) : Stream
    {
        /// <summary>When the last answer came; null while a request waits for one.</summary>
        private long? _answered;
        private readonly object _gate = new();
        private volatile bool _hasEnded;

        public bool HasEnded => _hasEnded;

        /// <summary>How long nothing has used it.</summary>
        public TimeSpan IdleTime
        {
            get
            {
                lock (_gate)
                {
                    return _answered is { } since ? Stopwatch.GetElapsedTime(since) : TimeSpan.Zero;
                }
            }
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var count = 0;
            try
            {
                return count = await inner.ReadAsync(buffer, cancellationToken);
            }
            finally
            {
                if (count == 0)
                {
                    _hasEnded = true;
                }
                else
                {
                    Note(Stopwatch.GetTimestamp());
                }
            }
        }

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Note(null);
            return inner.WriteAsync(buffer, cancellationToken);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }

        private void Note(long? answered)
        {
            lock (_gate)
            {
                _answered = answered;
            }
        }
    }
}
