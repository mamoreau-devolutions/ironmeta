using System.Diagnostics;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Connector;

namespace Devolutions.IronWmi;

/// <summary>
/// A call that the server works on. Its failure is thrown by the members that wait for its result. Disposing it does not stop
/// the operation.
/// </summary>
public sealed class WmiPendingCall<T> : IAsyncDisposable
{
    private readonly WmiConnection _connection;
    private readonly ComObject _result;
    private readonly Func<int, CancellationToken, Task<Poll<T>>> _poll;

    internal WmiPendingCall(
        WmiConnection connection, ComObject result, Func<int, CancellationToken, Task<Poll<T>>> poll)
    {
        _connection = connection;
        _result = result;
        _poll = poll;
    }

    /// <summary>
    /// Waits at most <paramref name="wait"/> for the end of the operation, however long; not ready is not an error.
    /// </summary>
    public async Task<Poll<T>> WaitAsync(TimeSpan wait, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(wait, TimeSpan.Zero);
        var start = Stopwatch.GetTimestamp();
        while (true)
        {
            var slice = _connection.Slice(wait - Stopwatch.GetElapsedTime(start));
            var poll = await _poll(slice, cancellationToken).ConfigureAwait(false);
            if (poll.IsReady || !await WmiConnection.PauseAsync(
                wait - Stopwatch.GetElapsedTime(start), cancellationToken).ConfigureAwait(false))
            {
                return poll;
            }
        }
    }

    /// <summary>
    /// The result: null for a method without output parameters. It waits at most
    /// <see cref="WmiClientOptions.RequestTimeout"/>.
    /// </summary>
    /// <exception cref="TimeoutException">The operation goes on: wait again for its result.</exception>
    public async Task<T?> GetResultAsync(CancellationToken cancellationToken = default)
    {
        var poll = await _poll(_connection.ServerWait, cancellationToken).ConfigureAwait(false);
        return poll.IsReady
            ? poll.Value
            : throw new TimeoutException(
                $"the operation was not over within {_connection.Options.RequestTimeout.TotalSeconds} s");
    }

    public ValueTask DisposeAsync() => WmiConnection.ReleaseAsync(_result);
}
