using System.Runtime.ExceptionServices;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Proxy;

/// <summary>
/// One connection of a proxy. Its reads and writes go on while the relay does something else; the relay looks at the tasks when
/// they complete, so that nothing here needs a lock.
/// </summary>
internal sealed class RelaySide(Stream stream) : IDisposable
{
    /// <summary>
    /// What may wait for this side to read it before the relay stops reading from it: far more than the windows of the channels
    /// let through, so only a side that asks without reading the answers gets there.
    /// </summary>
    private const int MaxUnread = 16 << 20;

    /// <summary>How much goes out in one write: its end shows that this side is still there.</summary>
    private const int MaxWrite = 32 * 1024;

    private readonly byte[] _buffer = new byte[64 * 1024];

    /// <summary>What to write next. A write that goes on has its own list.</summary>
    private List<byte[]> _output = [];
    private long _queued;
    private long _inFlight;

    /// <summary>Not 0 if something went out since <see cref="IsTakingOutput"/> last looked.</summary>
    private int _hasWritten;

    /// <summary>Nothing more goes out: this only waits for the peer to close the connection.</summary>
    private volatile bool _isAllWritten;

    private Task<int>? _reading;
    private Task? _writing;

    /// <summary>
    /// A write failed: this side takes nothing more, but what it sent before it left can still be read, until this ends.
    /// </summary>
    private (ExceptionDispatchInfo Error, Task Deadline)? _failure;

    private bool IsFull => Waiting >= MaxUnread;

    /// <summary>
    /// The side that gets what this one asks for: nothing more is read from here while too much waits there. Channel data waits
    /// for a window, but requests for nothing.
    /// </summary>
    public RelaySide? Target { get; set; }

    /// <summary>What hears of each part that went out or came in, once the connection ends.</summary>
    public LastWrites? LastWrites { get; set; }

    /// <summary>The bytes that wait for this side to read them.</summary>
    public long Waiting => _queued + _inFlight;

    /// <summary>Whether nothing is read from this side for now.</summary>
    public bool IsHeld => IsFull || Target is { IsFull: true };

    /// <summary>Whether output is on its way to this side, and some of it went out since the last call.</summary>
    public bool IsTakingOutput() =>
        Interlocked.Exchange(ref _hasWritten, 0) != 0 && (_writing is { IsCompleted: false } || _output.Count != 0);

    public void Send(byte[] output)
    {
        if (output.Length != 0 && _failure is null)
        {
            _output.Add(output);
            _queued += output.Length;
        }
    }

    /// <summary>Starts what can be, and adds to <paramref name="tasks"/> what to wait for.</summary>
    public void Start(List<Task> tasks)
    {
        if (_writing is null && _output.Count != 0)
        {
            _writing = WriteQueuedAsync();
        }

        if (_writing is not null)
        {
            tasks.Add(_writing);
        }

        if (_failure is { } failure)
        {
            tasks.Add(failure.Deadline);
        }

        if (!IsHeld)
        {
            _reading ??= stream.ReadAsync(_buffer).AsTask();
            tasks.Add(_reading);
        }
    }

    /// <summary>Ends a write that is done. Fails as it did, once there was time to read what is left.</summary>
    public async ValueTask FinishWriteAsync()
    {
        if (_writing is { IsCompleted: true } writing)
        {
            _writing = null;
            _inFlight = 0;
            try
            {
                await writing.ConfigureAwait(false);
            }
            catch (Exception e)
            {
                (_output, _queued) = ([], 0);
                _failure = (ExceptionDispatchInfo.Capture(e), Task.Delay(LastWrites.Patience));
            }
        }

        if (_failure is { Deadline.IsCompleted: true, Error: var error })
        {
            error.Throw();
        }
    }

    /// <summary>Takes what a read gave, empty at the end of the stream; null when there is none. Fails as the read did.</summary>
    public async ValueTask<ReadOnlyMemory<byte>?> TakeReadAsync()
    {
        if (IsHeld || _reading is not { IsCompleted: true } reading)
        {
            return null;
        }

        _reading = null;
        return _buffer.AsMemory(0, await reading.ConfigureAwait(false));
    }

    /// <summary>
    /// Writes what is queued, and drops what comes meanwhile: the peer may write before it reads again. Then waits for the peer to
    /// close the connection, where it learns that nothing more comes. Does not fail.
    /// </summary>
    public async Task FinishAsync()
    {
        var draining = DrainAsync();
        try
        {
            if (_writing is not null)
            {
                await _writing.ConfigureAwait(false);
            }

            await WriteQueuedAsync().ConfigureAwait(false);
            _isAllWritten = true;
            if (await IronMeta.Core.LastWrites.EndWritingAsync(stream, CancellationToken.None).ConfigureAwait(false))
            {
                await draining.ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
            // It is over, whatever a stream reports for it.
        }

        Dispose();
    }

    public void Dispose()
    {
        try
        {
            stream.Dispose();
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            // It is over all the same.
        }

        // No one waits for these any more.
        _ = _reading?.ContinueWith(
            static task => _ = task.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
        _ = _writing?.ContinueWith(
            static task => _ = task.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
    }

    private Task WriteQueuedAsync()
    {
        var output = _output;
        (_output, _inFlight, _queued) = ([], _queued, 0);
        return WriteAsync(output);
    }

    private async Task WriteAsync(List<byte[]> output)
    {
        foreach (var data in output)
        {
            for (var written = 0; written < data.Length; written += MaxWrite)
            {
                await stream.WriteAsync(data.AsMemory(written, Math.Min(MaxWrite, data.Length - written))).ConfigureAwait(false);
                Interlocked.Exchange(ref _hasWritten, 1);
                LastWrites?.OnMoved();
            }
        }

        await stream.FlushAsync().ConfigureAwait(false);
    }

    private async Task DrainAsync()
    {
        try
        {
            while (await (_reading ?? stream.ReadAsync(_buffer).AsTask()).ConfigureAwait(false) != 0)
            {
                _reading = null;

                // Then it does not hold the connection open.
                if (!_isAllWritten)
                {
                    LastWrites?.OnMoved();
                }
            }
        }
        catch (Exception) when (_isAllWritten && stream is TlsStream)
        {
            // TLS that ended its writing may read no more, and the peer is not done yet. Ends with the stream at the latest.
            await IronMeta.Core.LastWrites.DropRawAsync(stream, static () => { }, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // As above.
        }
    }
}
