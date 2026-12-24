using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.DirectoryReplication;

/// <summary>
/// The names and the domain controllers of a directory, on an authenticated connection bound to
/// <see cref="DirectoryReplicationService.Interface"/>:
/// <code>
/// await using var directory = await new DirectoryReplicationClient(rpc).BindAsync();
/// var names = await directory.TranslateNamesAsync(
///     DirectoryNameFormat.AccountName, DirectoryNameFormat.DistinguishedName, [@"CONTOSO\alice"]);
/// var controllers = await directory.GetDomainControllersAsync("contoso.com");
/// </code>
/// A failed call throws an <see cref="RpcException"/> with its Win32 error.
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class DirectoryReplicationClient(RpcClient rpc)
{
    /// <summary>The capabilities that this client announces.</summary>
    private const DirectoryCapabilities Capabilities = DirectoryCapabilities.Base
        | DirectoryCapabilities.DomainControllerInfoV1
        | DirectoryCapabilities.DomainControllerInfoV2
        | DirectoryCapabilities.DomainControllerInfoVFFFFFFFF
        | DirectoryCapabilities.GetReplicationInfo
        | DirectoryCapabilities.StrongEncryption;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>Opens a handle to the directory, as a client that is no domain controller.</summary>
    public async Task<RemoteDirectory> BindAsync(CancellationToken cancellationToken = default)
    {
        var request = (DirectoryReplicationService.ClientId, new DirectoryExtensions(Capabilities));
        var (extensions, handle, status) = await Rpc
            .CallAsync(DirectoryReplicationService.Bind, request, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(DirectoryReplicationService.Bind.Name, status);
        return new RemoteDirectory(Rpc, handle, extensions ?? new DirectoryExtensions());
    }
}

/// <summary>
/// An open directory: see <see cref="DirectoryReplicationClient.BindAsync"/>. Disposing it closes the handle; the
/// server also closes those of a connection that ends.
/// </summary>
public sealed partial class RemoteDirectory : IAsyncDisposable
{
    private readonly ContextHandle _handle;
    private int _isDisposed;

    internal RemoteDirectory(RpcClient rpc, ContextHandle handle, DirectoryExtensions serverExtensions) =>
        (Rpc, _handle, ServerExtensions) = (rpc, handle, serverExtensions);

    public RpcClient Rpc { get; }

    /// <summary>The capabilities of the server; empty if it did not tell.</summary>
    public DirectoryExtensions ServerExtensions { get; }

    /// <summary>The context handle, for the operations of <see cref="DirectoryReplicationService"/>.</summary>
    public ContextHandle Handle
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed != 0, this);
            return _handle;
        }
    }

    /// <summary>
    /// Translates names from a format to another. Each has its own status: one that is not found does not fail the
    /// call.
    /// </summary>
    /// <param name="offered">The format of <paramref name="names"/>.</param>
    /// <param name="desired">The format to translate them to.</param>
    /// <param name="names">At most <see cref="DirectoryReplicationService.MaxItems"/> names.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <returns>A result for each name, in the same order.</returns>
    public async Task<IReadOnlyList<TranslatedName>> TranslateNamesAsync(
        DirectoryNameFormat offered,
        DirectoryNameFormat desired,
        IReadOnlyCollection<string> names,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(names);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(names.Count, DirectoryReplicationService.MaxItems);
        var handle = Handle;
        if (names.Count == 0)
        {
            // The protocol has no request without a name.
            return [];
        }

        var request = new CrackNamesRequest { Offered = offered, Desired = desired, Names = [.. names] };
        var (_, reply, status) = await Rpc
            .CallAsync(DirectoryReplicationService.CrackNames, (handle, 1u, request), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(DirectoryReplicationService.CrackNames.Name, status);
        var items = reply.Result?.Items ?? [];
        return items.Length == names.Count
            ? items
            : throw new WireFormatException(
                $"{DirectoryReplicationService.CrackNames.Name} returned {items.Length} names for {names.Count}");
    }

    /// <summary>The domain controllers of a domain.</summary>
    /// <param name="domainName">Its DNS or NetBIOS name.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IReadOnlyList<DomainController>> GetDomainControllersAsync(
        string domainName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domainName);
        var request = new DomainControllerInfoRequest { DomainName = domainName, Level = 2 };
        var (_, reply, status) = await Rpc
            .CallAsync(DirectoryReplicationService.GetDomainControllerInfo, (Handle, 1u, request), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(DirectoryReplicationService.GetDomainControllerInfo.Name, status);
        return reply.Items ?? [];
    }

    /// <summary>Closes the handle. A failure to do so is ignored.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) == 0)
        {
            await Rpc.CloseAsync(DirectoryReplicationService.Unbind, _handle).ConfigureAwait(false);
        }
    }
}
