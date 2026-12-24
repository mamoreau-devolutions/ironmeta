using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;

namespace Devolutions.IronMsrpc.Interfaces.DirectoryReplication;

/// <content>
/// The state of the replication, and the call that starts it. Reading the state needs the right "Monitor Active
/// Directory Replication" or "Manage Replication Topology", which administrators have.
/// </content>
public sealed partial class RemoteDirectory
{
    /// <summary>The most entries that this client takes from an enumeration.</summary>
    private const int MaxEntries = 1 << 20;

    /// <summary><c>DS_REPL_INFO_FLAG_IMPROVE_LINKED_ATTRS</c>.</summary>
    private const uint LinkedAttributes = 1;

    /// <summary>
    /// The partners that the server replicates from, with the result of the last attempt: one for each partner and
    /// naming context.
    /// </summary>
    /// <param name="namingContext">This one only, such as <c>DC=contoso,DC=com</c>.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IReadOnlyList<ReplicationPartner>> GetReplicationPartnersAsync(
        string? namingContext = null, CancellationToken cancellationToken = default)
    {
        var request = new ReplicationInfoRequest { Kind = ReplicationInfoKind.Partners, ObjectName = namingContext };
        return (await GetInfoAsync<ReplicationPartners>(request, cancellationToken).ConfigureAwait(false)).Items ?? [];
    }

    /// <summary>The partners that the server notifies of its changes, which then replicate from it.</summary>
    /// <param name="namingContext">This one only.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IReadOnlyList<ReplicationPartner>> GetNotifiedPartnersAsync(
        string? namingContext = null, CancellationToken cancellationToken = default)
    {
        var request = new ReplicationInfoRequest
        {
            Kind = ReplicationInfoKind.NotifiedPartners,
            ObjectName = namingContext,
        };
        return (await GetInfoAsync<NotifiedPartners>(request, cancellationToken).ConfigureAwait(false)).Items ?? [];
    }

    /// <summary>
    /// The domain controllers that the server could not connect to or replicate from. The server looks at them from time
    /// to time only, so one that works again may still be here.
    /// </summary>
    public async Task<IReadOnlyList<ReplicationFailure>> GetReplicationFailuresAsync(
        CancellationToken cancellationToken = default)
    {
        var connections = await GetInfoAsync<ConnectionFailures>(
            new() { Kind = ReplicationInfoKind.ConnectionFailures }, cancellationToken).ConfigureAwait(false);
        var links = await GetInfoAsync<LinkFailures>(
            new() { Kind = ReplicationInfoKind.LinkFailures }, cancellationToken).ConfigureAwait(false);
        return [.. (connections.Items ?? []).Select(f => f with { IsConnection = true }), .. links.Items ?? []];
    }

    /// <summary>What the server is about to replicate.</summary>
    public async Task<ReplicationQueue> GetReplicationQueueAsync(CancellationToken cancellationToken = default)
    {
        var request = new ReplicationInfoRequest { Kind = ReplicationInfoKind.Queue };
        var queue = await GetInfoAsync<ReplicationQueue>(request, cancellationToken).ConfigureAwait(false);
        queue.Items ??= [];
        return queue;
    }

    /// <summary>
    /// How far the server is up to date with the changes of each domain controller in <paramref name="namingContext"/>.
    /// </summary>
    public Task<IReadOnlyList<ReplicationCursor>> GetReplicationCursorsAsync(
        string namingContext, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(namingContext);
        return GetPagesAsync<ReplicationCursors, ReplicationCursor>(
            new() { Kind = ReplicationInfoKind.Cursors, ObjectName = namingContext }, cancellationToken);
    }

    /// <summary>When and where each attribute of an object changed last.</summary>
    /// <param name="objectName">Its distinguished name.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IReadOnlyList<AttributeChange>> GetAttributeChangesAsync(
        string objectName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(objectName);
        var request = new ReplicationInfoRequest
        {
            Kind = ReplicationInfoKind.AttributeChanges,
            ObjectName = objectName,
            Flags = LinkedAttributes,
        };
        return (await GetInfoAsync<AttributeChanges>(request, cancellationToken).ConfigureAwait(false)).Items ?? [];
    }

    /// <summary>
    /// When and where each value of a linked attribute of an object, such as <c>member</c>, was added or removed last.
    /// Values that were removed are here for as long as the server keeps them.
    /// </summary>
    /// <param name="objectName">Its distinguished name.</param>
    /// <param name="attributeName">Null for all of its linked attributes.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IReadOnlyList<ValueChange>> GetValueChangesAsync(
        string objectName, string? attributeName = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(objectName);
        var request = new ReplicationInfoRequest
        {
            Kind = ReplicationInfoKind.ValueChanges,
            ObjectName = objectName,
            AttributeName = attributeName,
        };
        return GetPagesAsync<ValueChanges, ValueChange>(request, cancellationToken);
    }

    /// <summary>
    /// Makes the server replicate a naming context from a partner now. The task ends when that is done, or at once with
    /// <see cref="ReplicationOptions.Async"/>. This changes what the server has, and takes time and bandwidth in a
    /// large domain. It needs the right "Replication Synchronization" on the naming context.
    /// </summary>
    /// <param name="namingContext">Its distinguished name.</param>
    /// <param name="sourceGuid">The <see cref="ReplicationPartner.SettingsObjectGuid"/> of the partner.</param>
    /// <param name="options">How to replicate.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task ReplicateAsync(
        string namingContext,
        Guid sourceGuid,
        ReplicationOptions options = ReplicationOptions.None,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(namingContext);
        var request = new ReplicateRequest
        {
            NamingContext = namingContext,
            SourceGuid = sourceGuid,
            Options = options,
        };
        var status = await Rpc
            .CallAsync(DirectoryReplicationService.Replicate, (Handle, 1u, request), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(DirectoryReplicationService.Replicate.Name, status);
    }

    private async Task<T> GetInfoAsync<T>(ReplicationInfoRequest request, CancellationToken cancellationToken)
        where T : ReplicationInfo
    {
        var operation = DirectoryReplicationService.GetReplicationInfo;
        var (_, reply, status) = await Rpc
            .CallAsync(operation, (Handle, 2u, request), cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation.Name, status);
        return reply as T
            ?? throw new WireFormatException($"{operation.Name} returned information of another type");
    }

    private async Task<IReadOnlyList<TItem>> GetPagesAsync<TReply, TItem>(
        ReplicationInfoRequest request, CancellationToken cancellationToken)
        where TReply : ReplicationInfo<TItem>
    {
        var all = new List<TItem>();
        while (true)
        {
            var page = await GetInfoAsync<TReply>(request, cancellationToken).ConfigureAwait(false);
            var items = page.Items ?? [];
            all.AddRange(items);
            if (all.Count > MaxEntries)
            {
                throw new WireFormatException(
                    $"{DirectoryReplicationService.GetReplicationInfo.Name} did not end after {MaxEntries} entries");
            }

            // Also when the server does not go on: it would send the same page for ever.
            if (items.Length == 0 || page.Context == uint.MaxValue || page.Context <= request.Context)
            {
                return all;
            }

            request.Context = page.Context;
        }
    }
}
