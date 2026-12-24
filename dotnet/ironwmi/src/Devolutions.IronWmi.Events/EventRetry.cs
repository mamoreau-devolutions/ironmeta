using System.Security.Authentication;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Events;

/// <summary>When to connect again, and how long to wait before.</summary>
public sealed class EventRetry
{
    /// <summary>How long connecting may take, and an answer beyond the time that the server waits for events.</summary>
    internal static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    /// <summary>How long a connection has to last before the next break is a new one, when there are no events.</summary>
    private static readonly TimeSpan Stable = TimeSpan.FromSeconds(60);

    /// <summary><c>nca_s_fault_context_mismatch</c>: the service started again, and does not know the handles of before.</summary>
    private const uint ContextMismatch = 0x1C00_001A;

    private readonly EventSubscriptionOptions _options;
    private long? _connected;

    internal EventRetry(EventSubscriptionOptions options)
    {
        _options = options;
        Delay = options.FirstDelay;
    }

    /// <summary>The wait after the next failure.</summary>
    internal TimeSpan Delay { get; private set; }

    /// <summary>
    /// Whether the same attempt can succeed later without a change: the server or the domain controller is not reachable, is
    /// starting, or closed the connection. A login that is refused is never one, nor an error that is not known: trying again
    /// could lock the account.
    /// </summary>
    public static bool IsTransient(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        return exception switch
        {
            TimeoutException => true,
            IOException { InnerException: AuthenticationException } => false,
            RpcException { Error: RpcError.Fault, Status: ContextMismatch } => true,
            // The client of WinRM connected again by itself, to a server that does not know the subscription.
            WsManFaultException { Fault.Subcode: { } subcode } when subcode.EndsWith(
                ":InvalidEnumerationContext", StringComparison.Ordinal) => true,
            RpcException { Error: RpcError.BindRejected } e =>
                e.RejectReason is RejectReason.TemporaryCongestion or RejectReason.LocalLimitExceeded,
            _ => unchecked((uint)WmiError.HResultOf(exception)) is
                0x8007_045B // ERROR_SHUTDOWN_IN_PROGRESS
                or 0x8007_05B4 // ERROR_TIMEOUT
                or 0x8007_06BA // RPC_S_SERVER_UNAVAILABLE
                or 0x8007_06BB // RPC_S_SERVER_TOO_BUSY
                or 0x8007_06BE // RPC_S_CALL_FAILED
                or 0x8007_06BF // RPC_S_CALL_FAILED_DNE
                or 0x8007_06D9 // EPT_S_NOT_REGISTERED
                or 0x8009_0311 // SEC_E_NO_AUTHENTICATING_AUTHORITY
                or 0x8001_0012 // RPC_E_SERVER_DIED_DNE
                or 0x8001_0007 // RPC_E_SERVER_DIED
                or 0x8001_0108 // RPC_E_DISCONNECTED
                or 0x8004_01FD // CO_E_OBJNOTCONNECTED
                or 0x8004_1015 // WBEM_E_TRANSPORT_FAILURE
                or 0x8004_1033, // WBEM_E_SHUTTING_DOWN
        };
    }

    internal void Connected()
    {
        _connected = _options.Time.GetTimestamp();
        _options.OnConnected?.Invoke();
    }

    /// <summary>The server answered, with events or not.</summary>
    internal void Answered(bool hasEvents)
    {
        if (hasEvents || (_connected is { } since && _options.Time.GetElapsedTime(since) >= Stable))
        {
            Delay = _options.FirstDelay;
        }
    }

    /// <summary>Waits for the next attempt.</summary>
    internal Task WaitAsync(Exception exception, CancellationToken cancellationToken)
    {
        _connected = null;
        var longest = _options.LongestDelay;
        var delay = Delay < longest ? Delay : longest;
        Delay = delay < longest / 2 ? delay * 2 : longest;

        // Between half of it and all of it, so that many clients of a server that comes back do not come together.
        delay *= 0.5 + (0.5 * Random.Shared.NextDouble());
        _options.OnWaiting?.Invoke(exception, delay);
        return Task.Delay(delay, cancellationToken);
    }

    /// <summary>Runs a call, unless it takes longer than <paramref name="limit"/>.</summary>
    internal static async Task<T> LimitAsync<T>(
        TimeSpan limit, string what, Func<CancellationToken, Task<T>> call, CancellationToken cancellationToken)
    {
        using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        source.CancelAfter(limit);
        try
        {
            return await call(source.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"{what} took more than {limit.TotalSeconds} s", e);
        }
    }
}
