using System.Diagnostics;
using System.Net.Sockets;

namespace Devolutions.IronSsh;

/// <summary>
/// Bounds the time to connect and log in. The time runs in <see cref="RunAsync"/> and between the calls, and stands still in
/// <see cref="AskAsync"/>, where the user may be asked.
/// </summary>
internal sealed class LoginTimer : IDisposable
{
    private readonly CancellationToken _callerToken;
    private readonly CancellationTokenSource _source;
    private readonly TimeSpan _limit;
    private readonly Stopwatch _elapsed = Stopwatch.StartNew();

    public LoginTimer(TimeSpan limit, CancellationToken cancellationToken)
    {
        _callerToken = cancellationToken;
        _limit = limit;
        _source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _source.CancelAfter(limit);
    }

    /// <summary>
    /// Waits for the network. It returns in time even when the operation ignores the cancellation, as some streams do: the
    /// caller then closes the stream.
    /// </summary>
    /// <param name="operation">What to wait for.</param>
    /// <param name="abandon">Takes a result that comes too late.</param>
    public async Task<T> RunAsync<T>(Func<CancellationToken, ValueTask<T>> operation, Action<T>? abandon = null)
    {
        try
        {
            _source.Token.ThrowIfCancellationRequested();
            var task = operation(_source.Token).AsTask();
            try
            {
                return await task.WaitAsync(_source.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                _ = task.ContinueWith(
                    late =>
                    {
                        if (late.Exception is null && !late.IsCanceled)
                        {
                            abandon?.Invoke(late.Result);
                        }
                    },
                    CancellationToken.None,
                    TaskContinuationOptions.None,
                    TaskScheduler.Default);
                throw;
            }
        }
        catch (Exception e) when (_source.IsCancellationRequested)
        {
            // A stream may report its own error for a cancelled operation.
            _callerToken.ThrowIfCancellationRequested();
            throw new SshException(SshError.Timeout, $"no connection within {_limit.TotalSeconds:0.#} s", e);
        }
        catch (Exception e) when (e is IOException and not SshException or SocketException or ObjectDisposedException)
        {
            throw new SshException(SshError.Network, e.Message, e);
        }
    }

    /// <summary>Waits for the application.</summary>
    public async Task<T> AskAsync<T>(Func<CancellationToken, ValueTask<T>> question)
    {
        _elapsed.Stop();
        _source.CancelAfter(Timeout.InfiniteTimeSpan);
        try
        {
            return await question(_callerToken).ConfigureAwait(false);
        }
        finally
        {
            _elapsed.Start();
            if (_limit != Timeout.InfiniteTimeSpan)
            {
                var left = _limit - _elapsed.Elapsed;
                _source.CancelAfter(left > TimeSpan.Zero ? left : TimeSpan.Zero);
            }
        }
    }

    public void Dispose() => _source.Dispose();
}
