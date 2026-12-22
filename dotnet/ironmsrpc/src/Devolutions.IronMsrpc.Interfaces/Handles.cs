using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces;

/// <summary>Closing context handles.</summary>
internal static class Handles
{
    private static readonly TimeSpan CloseTimeout = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Closes a handle once its work is done, or failed, or was canceled. A failure is ignored: it changes nothing to the
    /// work, and the server closes the handles of a connection that ends.
    /// </summary>
    public static async Task CloseAsync<TResponse>(
        this RpcClient rpc, RpcOperation<ContextHandle, TResponse> operation, ContextHandle handle)
    {
        using var timeout = new CancellationTokenSource(CloseTimeout);
        try
        {
            await rpc.CallAsync(operation, handle, timeout.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is RpcException or OperationCanceledException or WireFormatException)
        {
            // Nothing to do about it.
        }
    }
}
