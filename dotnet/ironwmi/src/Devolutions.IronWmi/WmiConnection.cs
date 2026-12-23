using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi;

/// <summary>The DCOM connections to a server, and the time limits of the calls on its objects.</summary>
internal sealed class WmiConnection : IAsyncDisposable
{
    /// <summary><c>ERROR_ACCESS_DENIED</c>, as the status of a fault.</summary>
    private const uint AccessDeniedFault = 5;

    /// <summary>What the client leaves the server to answer, at most, once its own wait is over.</summary>
    private const int MaxMargin = 5000;

    private static readonly TimeSpan MaxPause = TimeSpan.FromMilliseconds(50);

    private readonly DcomClient _dcom;

    public WmiConnection(WmiClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        Options = options;
        _dcom = new DcomClient(options.Host ?? options.ServerName, options.ToRpcOptions(), options.ResolverPort);
    }

    public WmiClientOptions Options { get; }

    /// <summary>
    /// How long a call lets the server wait for results, in milliseconds: a little less than the time the call may take, so
    /// that the server answers with what it has first.
    /// </summary>
    public int ServerWait
    {
        get
        {
            if (Options.RequestTimeout == Timeout.InfiniteTimeSpan)
            {
                return WbemTimeout.Infinite;
            }

            var limit = (int)Options.RequestTimeout.TotalMilliseconds;
            return limit - Math.Min(MaxMargin, limit / 4);
        }
    }

    /// <summary>The milliseconds that one call lets the server wait, out of a wait of <paramref name="left"/>.</summary>
    public int Slice(TimeSpan left) => (int)Math.Clamp(
        Math.Ceiling(left.TotalMilliseconds), 0, ServerWait == WbemTimeout.Infinite ? int.MaxValue : ServerWait);

    /// <summary>
    /// Between two calls of a wait: false if nothing of it is <paramref name="left"/>. The pause is for a server that answers
    /// without waiting.
    /// </summary>
    public static async ValueTask<bool> PauseAsync(TimeSpan left, CancellationToken cancellationToken)
    {
        if (left <= TimeSpan.Zero)
        {
            return false;
        }

        await Task.Delay(left < MaxPause ? left : MaxPause, cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <summary>Runs the login <paramref name="action"/>.</summary>
    /// <exception cref="TimeoutException">It took more than <see cref="WmiClientOptions.ConnectTimeout"/>.</exception>
    /// <exception cref="SecurityContextException">The server refused the credentials or the access.</exception>
    public async Task<T> LoginAsync<T>(
        Func<DcomClient, CancellationToken, Task<T>> action, CancellationToken cancellationToken)
    {
        try
        {
            return await LimitAsync(
                ct => action(_dcom, ct),
                Options.ConnectTimeout,
                $"the connection to {Options.ServerName}",
                WmiError.ServerUnavailable,
                cancellationToken).ConfigureAwait(false);
        }
        catch (RpcException e) when (e is { Error: RpcError.Fault, Status: AccessDeniedFault }
            or { Error: RpcError.Status or RpcError.Fault, Status: HResult.AccessDenied })
        {
            throw new SecurityContextException(
                SecurityError.LogonDenied, $"{Options.ServerName} refused the credentials or the access", e.Status, e);
        }
    }

    /// <summary>Makes a call.</summary>
    /// <exception cref="TimeoutException">It took more than <see cref="WmiClientOptions.RequestTimeout"/>.</exception>
    public Task<T> CallAsync<T>(ComObject target, WmiOperation<T> operation, CancellationToken cancellationToken) =>
        LimitAsync(
            ct => SendAsync(target, operation, ct),
            Options.RequestTimeout,
            operation.Name,
            WmiError.Timeout,
            cancellationToken);

    /// <summary>Makes a call that returns an interface of an object.</summary>
    /// <exception cref="TimeoutException">It took more than <see cref="WmiClientOptions.RequestTimeout"/>.</exception>
    public Task<ComObject> GetInterfaceAsync(
        ComObject target, WmiOperation<ObjRef> operation, CancellationToken cancellationToken) => LimitAsync(
        ct => SendInterfaceAsync(target, operation, ct),
        Options.RequestTimeout,
        operation.Name,
        WmiError.Timeout,
        cancellationToken);

    public Task<ComObject> UnmarshalAsync(ComObject source, ObjRef reference, CancellationToken cancellationToken) =>
        LimitAsync(
            ct => source.UnmarshalAsync(reference, ct),
            Options.RequestTimeout,
            "the unmarshaling",
            WmiError.Timeout,
            cancellationToken);

    public Task<ComObject> QueryInterfaceAsync(ComObject source, Guid iid, CancellationToken cancellationToken) =>
        LimitAsync(
            ct => source.QueryInterfaceAsync(iid, ct),
            Options.RequestTimeout,
            "QueryInterface",
            WmiError.Timeout,
            cancellationToken);

    /// <summary>Makes a call, without a time limit of its own.</summary>
    public static async Task<T> SendAsync<T>(
        ComObject target, WmiOperation<T> operation, CancellationToken cancellationToken) =>
        operation.Decode(await target
            .CallAsync(operation.Opnum, operation.Encode(new OrpcThis()), cancellationToken)
            .ConfigureAwait(false));

    /// <summary>Makes a call that returns an interface of an object, without a time limit of its own.</summary>
    public static async Task<ComObject> SendInterfaceAsync(
        ComObject target, WmiOperation<ObjRef> operation, CancellationToken cancellationToken)
    {
        var reference = await SendAsync(target, operation, cancellationToken).ConfigureAwait(false);
        return await target.UnmarshalAsync(reference, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Releases an object, if any, whatever happens: the server collects it later if that fails.</summary>
    public static async ValueTask ReleaseAsync(ComObject? target)
    {
        if (target is null)
        {
            return;
        }

        try
        {
            await target.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception)
        {
            // The connection is lost.
        }
    }

    public ValueTask DisposeAsync() => _dcom.DisposeAsync();

    private static async Task<T> LimitAsync<T>(
        Func<CancellationToken, Task<T>> action,
        TimeSpan limit,
        string what,
        int error,
        CancellationToken cancellationToken)
    {
        using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        source.CancelAfter(limit);
        try
        {
            return await action(source.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException e)
            when (source.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"{what} took more than {limit.TotalSeconds} s", e) { HResult = error };
        }
    }
}
