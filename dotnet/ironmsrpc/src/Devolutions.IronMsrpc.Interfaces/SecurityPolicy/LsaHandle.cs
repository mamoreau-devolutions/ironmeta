using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.SecurityPolicy;

/// <summary>
/// An open policy or account object of an <see cref="LsaClient"/>. Disposing it closes the handle on the server.
/// </summary>
public sealed class LsaHandle : IAsyncDisposable
{
    private readonly RpcClient _rpc;
    private readonly ContextHandle _value;
    private int _closed;

    internal LsaHandle(RpcClient rpc, ContextHandle value) => (_rpc, _value) = (rpc, value);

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
            await _rpc.CloseAsync(LocalSecurityAuthority.Close, _value).ConfigureAwait(false);
        }
    }

    /// <summary>The server closed the handle: deleting an object does.</summary>
    internal void SetClosed() => Volatile.Write(ref _closed, 1);
}
