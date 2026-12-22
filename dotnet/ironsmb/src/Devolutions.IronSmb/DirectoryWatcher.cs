using System.Runtime.CompilerServices;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb;

/// <summary>
/// A directory being watched for changes (<see cref="SmbTree.WatchAsync"/>). A <see cref="ReadAsync"/> cancelled before
/// the changes come leaves its request on the server, and the next call takes its answer, so no change is lost between
/// calls. Disposing it stops watching.
/// </summary>
public sealed class DirectoryWatcher : IAsyncDisposable
{
    private readonly CompletionFilter _filter;
    private readonly bool _recursive;
    private readonly CancellationTokenSource _stop = new();
    private readonly object _lock = new();
    private Task<DirectoryChanges>? _pending;

    internal DirectoryWatcher(SmbFile directory, CompletionFilter filter, bool recursive)
    {
        Directory = directory;
        _filter = filter;
        _recursive = recursive;
    }

    /// <summary>The open directory.</summary>
    public SmbFile Directory { get; }

    /// <summary>Asks for the first changes, and waits until the server watches the directory.</summary>
    internal async Task StartAsync(TimeSpan? timeout, CancellationToken cancellationToken)
    {
        var accepted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending = Directory.WaitForChangesAsync(_filter, _recursive, accepted, _stop.Token);

        // Changes already, or an error, are for the first read.
        await Task.WhenAny(accepted.Task, _pending)
            .WaitAsync(timeout ?? Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Waits for the next changes. One call at a time gets them.</summary>
    public async Task<DirectoryChanges> ReadAsync(CancellationToken cancellationToken = default)
    {
        Task<DirectoryChanges>? pending;
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_stop.IsCancellationRequested, this);
            pending = _pending ??= Directory.WaitForChangesAsync(_filter, _recursive, _stop.Token);
        }

        try
        {
            return await pending.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested && !pending.IsCanceled)
        {
            // Only this call stopped waiting: the next one takes the answer.
            pending = null;
            throw;
        }
        finally
        {
            lock (_lock)
            {
                if (pending is not null && _pending == pending)
                {
                    _pending = null;
                }
            }
        }
    }

    /// <summary>The changes, as they come, until cancelled.</summary>
    public async IAsyncEnumerable<DirectoryChanges> ReadAllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        while (true)
        {
            yield return await ReadAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        Task? pending;
        lock (_lock)
        {
            if (_stop.IsCancellationRequested)
            {
                return;
            }

            _stop.Cancel();
            pending = _pending;
        }

        if (pending is not null)
        {
            await pending.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        await Directory.DisposeAsync().ConfigureAwait(false);
        _stop.Dispose();
    }
}
