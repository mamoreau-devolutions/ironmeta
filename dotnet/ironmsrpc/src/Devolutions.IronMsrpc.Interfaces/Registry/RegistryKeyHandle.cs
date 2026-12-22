using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.Registry;

/// <summary>An open key of a <see cref="RegistryClient"/>. Disposing it closes the handle on the server.</summary>
public sealed class RegistryKeyHandle : IAsyncDisposable
{
    private readonly RpcClient _rpc;
    private readonly ContextHandle _value;
    private int _closed;

    internal RegistryKeyHandle(RpcClient rpc, ContextHandle value) => (_rpc, _value) = (rpc, value);

    /// <summary>The handle, for calls that the client does not make.</summary>
    public ContextHandle Value
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
            return _value;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0)
        {
            await _rpc.CloseAsync(RemoteRegistry.CloseKey, _value).ConfigureAwait(false);
        }
    }
}
