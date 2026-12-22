using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Server;

namespace Devolutions.IronSql.Proxy;

/// <summary>
/// The packets of a client, which can be watched while the client has nothing to say: that is how a proxy that logs in to
/// the server finds out that its client left. One reader at a time.
/// </summary>
/// <param name="inner">The connection.</param>
/// <param name="connection">Ends a read that goes on after its reader gave up.</param>
internal sealed class ReadAhead(IPacketStream inner, CancellationToken connection) : IPacketStream
{
    /// <summary>What to keep of a client that sends all the same.</summary>
    private const int MaxLength = 64 * 1024;

    private readonly byte[] _chunk = new byte[8 * 1024];
    private readonly ByteQueue _ahead = new();
    private Task<int>? _reading;
    private bool _ended;

    public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (_ahead.Length == 0 && _reading is not null)
        {
            await CollectAsync(_reading, cancellationToken).ConfigureAwait(false);
        }

        if (_ahead.Length == 0)
        {
            return _ended ? 0 : await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        var length = Math.Min(buffer.Length, _ahead.Length);
        _ahead.Span[..length].CopyTo(buffer.Span);
        _ahead.Skip(length);
        return length;
    }

    /// <summary>
    /// Returns once the client closed the connection. What it sends meanwhile is kept for the next read, and so is a read
    /// in progress when this is cancelled.
    /// </summary>
    public async Task WaitForEndAsync(CancellationToken cancellationToken)
    {
        while (!_ended)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_ahead.Length >= MaxLength)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            }

            if (_reading is null)
            {
                _reading = inner.ReadAsync(_chunk, connection).AsTask();

                // Maybe nobody waits for it any more when the connection closes.
                _ = _reading.ContinueWith(
                    static read => read.Exception,
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }

            await CollectAsync(_reading, cancellationToken).ConfigureAwait(false);
        }
    }

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken) =>
        inner.WritePacketAsync(packet, cancellationToken);

    public ValueTask CloseAsync(CancellationToken cancellationToken) => inner.CloseAsync(cancellationToken);

    private async Task CollectAsync(Task<int> reading, CancellationToken cancellationToken)
    {
        // A read that failed stays, for whoever reads next.
        var read = await reading.WaitAsync(cancellationToken).ConfigureAwait(false);
        _reading = null;
        _ended = read == 0;
        _ahead.Append(_chunk.AsSpan(0, read));
    }
}
