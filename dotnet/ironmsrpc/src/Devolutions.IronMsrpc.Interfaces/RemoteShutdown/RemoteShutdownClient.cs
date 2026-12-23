using Devolutions.IronMsrpc.Connector;

namespace Devolutions.IronMsrpc.Interfaces.RemoteShutdown;

/// <summary>
/// Shuts down or restarts a computer (MS-RSP), on a connection bound to <see cref="WindowsShutdown.Interface"/>, which
/// Windows serves over TCP, or to <see cref="InitShutdown.Interface"/> or <see cref="RegistryShutdown.Interface"/>, on
/// their named pipes. The caller needs the right to shut down the computer from the network. A failed call throws an
/// <see cref="RpcException"/> with its Win32 error (<see cref="ShutdownStatus"/>).
/// </summary>
/// <remarks>
/// The protocol has nothing to document an unexpected shutdown afterwards, as the Windows tool <c>shutdown /e</c> does.
/// The <see cref="ShutdownOptions.Reason"/> and the message are those of a shutdown that this asks for.
/// </remarks>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class RemoteShutdownClient(RpcClient rpc)
{
    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>
    /// The program that the computer logs as asking for it. Only <see cref="WindowsShutdown"/> takes it.
    /// </summary>
    public string? ClientHint { get; init; }

    /// <summary>
    /// Connects to <see cref="WindowsShutdown"/> over TCP. The firewall of Windows blocks it, unless its rules
    /// "Remote Shutdown" are enabled. The caller disposes the connection.
    /// </summary>
    public static Task<RpcClient> ConnectAsync(
        string host, RpcConnectionOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        return RpcConnection.ConnectAsync(
            host,
            WindowsShutdown.Interface,
            options with { EndpointObject = WindowsShutdown.ObjectId },
            cancellationToken);
    }

    /// <summary>
    /// Shuts down or restarts the computer. The server answers at once, then waits for
    /// <see cref="ShutdownOptions.Delay"/>.
    /// </summary>
    /// <param name="options">How.</param>
    /// <param name="cancellationToken">Cancels the call, not the shutdown: see <see cref="AbortAsync"/>.</param>
    public async Task InitiateAsync(ShutdownOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (Legacy() is not { } legacy)
        {
            var flags = options.Restart ? WindowsShutdownFlags.Restart : WindowsShutdownFlags.PowerOff;
            if (options.ForceApplicationsClosed)
            {
                flags |= WindowsShutdownFlags.ForceOthers;
            }

            await CallAsync(
                WindowsShutdown.InitiateShutdown,
                (options.Message, options.DelaySeconds, (uint)flags, (uint)options.Reason, ClientHint),
                WindowsShutdown.ObjectId,
                cancellationToken).ConfigureAwait(false);
            return;
        }

        await CallAsync(
            legacy.Initiate,
            (
                null,
                options.Message,
                options.DelaySeconds,
                options.ForceApplicationsClosed,
                options.Restart,
                (uint)options.Reason),
            null,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Aborts the shutdown in progress, whoever asked for it, while it waits. Fails with
    /// <see cref="ShutdownStatus.NoShutdownInProgress"/> if there is none.
    /// </summary>
    public Task AbortAsync(CancellationToken cancellationToken = default) => Legacy() is { } legacy
        ? CallAsync(legacy.Abort, null, null, cancellationToken)
        : CallAsync(WindowsShutdown.AbortShutdown, ClientHint, WindowsShutdown.ObjectId, cancellationToken);

    /// <summary>The operations of the older interfaces, when the connection is for one of them.</summary>
    private (
        RpcOperation<(ushort?, string?, uint, bool, bool, uint), uint> Initiate, RpcOperation<ushort?, uint> Abort)?
        Legacy() =>
        Rpc.IsBound(WindowsShutdown.Interface) ? null
        : Rpc.IsBound(InitShutdown.Interface) ? (InitShutdown.InitiateShutdownEx, InitShutdown.AbortShutdown)
        : Rpc.IsBound(RegistryShutdown.Interface)
            ? (RegistryShutdown.InitiateSystemShutdownEx, RegistryShutdown.AbortSystemShutdown)
            : null;

    private async Task CallAsync<TRequest>(
        RpcOperation<TRequest, uint> operation,
        TRequest request,
        Guid? objectId,
        CancellationToken cancellationToken)
    {
        var status = await Rpc.CallAsync(
            operation.Interface,
            operation.Opnum,
            encoder => operation.Request.Encode(encoder, request),
            operation.Response.Decode,
            objectId,
            cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation.Name, status);
    }
}
