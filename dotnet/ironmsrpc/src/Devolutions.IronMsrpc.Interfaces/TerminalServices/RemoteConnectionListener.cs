using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>
/// The operations of <c>RCMListener</c> (MS-TSTS 3.5.4.2), on the named pipe
/// <see cref="RemoteConnectionManager.Pipe"/>.
/// </summary>
public static class RemoteConnectionListener
{
    public static readonly SyntaxId Interface = new("497d95a6-2d27-4bf5-9bbd-a6046957133c", 1, 0);

    /// <summary>The status is 0x80070490 for a name that is not known.</summary>
    public static readonly RpcOperation<string, (ContextHandle Listener, uint Status)> OpenListener =
        new(Interface, 0, "RpcOpenListener", Parameters(WideString), Parameters(ContextHandle.Ndr, U32));

    /// <summary>Windows returns <c>E_NOTIMPL</c>, and closes the handle with the connection.</summary>
    public static readonly RpcOperation<ContextHandle, (ContextHandle Listener, uint Status)> CloseListener =
        new(Interface, 1, "RpcCloseListener", Parameters(ContextHandle.Ndr), Parameters(ContextHandle.Ndr, U32));

    public static readonly RpcOperation<ContextHandle, uint> StopListener =
        new(Interface, 2, "RpcStopListener", Parameters(ContextHandle.Ndr), Parameters(U32));

    public static readonly RpcOperation<ContextHandle, uint> StartListener =
        new(Interface, 3, "RpcStartListener", Parameters(ContextHandle.Ndr), Parameters(U32));

    public static readonly RpcOperation<ContextHandle, (bool IsListening, uint Status)> IsListening =
        new(Interface, 4, "RpcIsListening", Parameters(ContextHandle.Ndr), Parameters(Bool32, U32));
}

/// <summary>
/// Starts and stops the listeners of a server, on a connection bound to
/// <see cref="RemoteConnectionListener.Interface"/>. <see cref="RemoteConnectionClient.GetListenersAsync"/> lists
/// them.
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class ListenerClient(RpcClient rpc)
{
    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>Lets clients connect to a listener, such as <c>RDP-Tcp</c>.</summary>
    public Task StartAsync(string name, CancellationToken cancellationToken = default) =>
        ActAsync(RemoteConnectionListener.StartListener, name, cancellationToken);

    /// <summary>Stops a listener: nobody can connect to it until it is started again.</summary>
    public Task StopAsync(string name, CancellationToken cancellationToken = default) =>
        ActAsync(RemoteConnectionListener.StopListener, name, cancellationToken);

    public Task<bool> IsListeningAsync(string name, CancellationToken cancellationToken = default) =>
        WithListenerAsync(
            name,
            async listener =>
            {
                var (isListening, status) = await Rpc
                    .CallAsync(RemoteConnectionListener.IsListening, listener, cancellationToken).ConfigureAwait(false);
                TerminalServicesTypes.ThrowIfFailed(RemoteConnectionListener.IsListening.Name, status);
                return isListening;
            },
            cancellationToken);

    private Task ActAsync(
        RpcOperation<ContextHandle, uint> operation, string name, CancellationToken cancellationToken) =>
        WithListenerAsync(
            name,
            async listener =>
            {
                var status = await Rpc.CallAsync(operation, listener, cancellationToken).ConfigureAwait(false);
                TerminalServicesTypes.ThrowIfFailed(operation.Name, status);
                return true;
            },
            cancellationToken);

    private async Task<T> WithListenerAsync<T>(
        string name, Func<ContextHandle, Task<T>> action, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(name);
        var (listener, status) = await Rpc
            .CallAsync(RemoteConnectionListener.OpenListener, name, cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(RemoteConnectionListener.OpenListener.Name, status);
        try
        {
            return await action(listener).ConfigureAwait(false);
        }
        finally
        {
            await Rpc.CloseAsync(RemoteConnectionListener.CloseListener, listener).ConfigureAwait(false);
        }
    }
}
