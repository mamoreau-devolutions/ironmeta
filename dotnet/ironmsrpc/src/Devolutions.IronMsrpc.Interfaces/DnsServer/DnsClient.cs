using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;

namespace Devolutions.IronMsrpc.Interfaces.DnsServer;

/// <summary>
/// The management of a DNS server, on a connection bound to <see cref="DnsServerManagement.Interface"/>:
/// <code>
/// var client = new DnsClient(rpc);
/// foreach (var zone in await client.GetZonesAsync(new DnsZoneFilter(DnsZoneFilters.Configured)))
/// {
///     Console.WriteLine($"{zone.Name} {zone.Type}");
/// }
///
/// await client.AddRecordAsync("example.com", "host1", DnsRecord.A(3600, IPAddress.Parse("192.0.2.1")));
/// </code>
/// </summary>
/// <remarks>
/// The calls take a node by its name relative to the zone, by its absolute name with a dot at the end, or as <c>@</c>
/// for the root of the zone. One that the server refuses throws an <see cref="RpcException"/> with one of the codes
/// of <see cref="DnsError"/>.
/// </remarks>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class DnsClient(RpcClient rpc)
{
    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The name of the server in the calls. It ignores it.</summary>
    public string? ServerName { get; init; }

    /// <summary>
    /// An operation, such as those of <see cref="DnsOperation"/>, on a zone, or on the server if that is null.
    /// </summary>
    public async Task OperationAsync(
        DnsText? zone, string operation, DnsData data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(operation);
        ArgumentNullException.ThrowIfNull(data);
        var request = new DnsOperationRequest
        {
            ServerName = ServerName,
            Zone = zone,
            Operation = operation,
            Data = data,
        };
        var status = await Rpc.CallAsync(DnsServerManagement.Operation2, request, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation, status);
    }

    /// <summary>A property of a zone, or of the server if that is null.</summary>
    public async Task<DnsData> QueryAsync(
        DnsText? zone, string property, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(property);
        var request = new DnsQueryRequest { ServerName = ServerName, Zone = zone, Operation = property };
        var response = await Rpc.CallAsync(DnsServerManagement.Query2, request, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(DnsServerManagement.Query2.Name, response.Status);
        return response.Data;
    }

    /// <summary>An operation that returns data.</summary>
    public async Task<DnsData> ComplexOperationAsync(
        DnsText? zone, string operation, DnsData data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(operation);
        ArgumentNullException.ThrowIfNull(data);
        var request = new DnsComplexOperationRequest
        {
            ServerName = ServerName,
            Zone = zone,
            Operation = operation,
            Data = data,
        };
        var response = await Rpc.CallAsync(DnsServerManagement.ComplexOperation2, request, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation, response.Status);
        return response.Data;
    }

    /// <summary>
    /// One page of nodes. The status is <see cref="DnsError.MoreData"/> when more follow, from the last child of this
    /// page as <paramref name="startChild"/>. <see cref="GetRecordPagesAsync"/> does the paging.
    /// </summary>
    public async Task<DnsEnumRecordsResponse> EnumRecordsAsync(
        DnsText zone,
        DnsText node,
        DnsText? startChild,
        DnsRecordType type,
        DnsRecordSelection selection,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(zone);
        var request = new DnsEnumRecordsRequest
        {
            ServerName = ServerName,
            Zone = zone,
            Node = NodeName(node),
            StartChild = startChild,
            RecordType = type,
            Selection = selection,
        };
        var response = await Rpc.CallAsync(DnsServerManagement.EnumRecords2, request, cancellationToken)
            .ConfigureAwait(false);
        if (response.Status != DnsError.MoreData)
        {
            RpcException.ThrowIfFailed(DnsServerManagement.EnumRecords2.Name, response.Status);
        }

        return response;
    }

    /// <summary>The settings of the server.</summary>
    public async Task<DnsServerInfo> GetServerInfoAsync(CancellationToken cancellationToken = default)
    {
        var data = await QueryAsync(null, DnsOperation.ServerInfo, cancellationToken).ConfigureAwait(false);
        return data is DnsData.ServerInfo info
            ? info.Value ?? throw Missing(DnsOperation.ServerInfo)
            : throw Unexpected(DnsOperation.ServerInfo, data);
    }

    /// <summary>The settings and the state of a zone.</summary>
    public async Task<DnsZoneInfo> GetZoneInfoAsync(DnsText zone, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(zone);
        var data = await QueryAsync(zone, DnsOperation.ZoneInfo, cancellationToken).ConfigureAwait(false);
        return data is DnsData.ZoneInfo info
            ? info.Value ?? throw Missing(DnsOperation.ZoneInfo)
            : throw Unexpected(DnsOperation.ZoneInfo, data);
    }

    /// <summary>A property that is a number, of a zone, or of the server if that is null.</summary>
    public async Task<uint> QueryNumberAsync(
        DnsText? zone, string property, CancellationToken cancellationToken = default)
    {
        var data = await QueryAsync(zone, property, cancellationToken).ConfigureAwait(false);
        return data is DnsData.Number number ? number.Value : throw Unexpected(property, data);
    }

    /// <summary>
    /// A property that is a string, of a zone, or of the server if that is null. Null when it is not set.
    /// </summary>
    public async Task<DnsText?> QueryTextAsync(
        DnsText? zone, string property, CancellationToken cancellationToken = default) =>
        await QueryAsync(zone, property, cancellationToken).ConfigureAwait(false) switch
        {
            DnsData.Text text => text.Value,
            DnsData.WideText text => text.Value,
            DnsData.Null => null,
            var data => throw Unexpected(property, data),
        };

    /// <summary>A property that is a list of addresses, of a zone, or of the server if that is null.</summary>
    public async Task<IReadOnlyList<IPAddress>> QueryAddressesAsync(
        DnsText? zone, string property, CancellationToken cancellationToken = default) =>
        await QueryAsync(zone, property, cancellationToken).ConfigureAwait(false) switch
        {
            DnsData.Addresses array => array.Value?.Addresses ?? [],
            DnsData.IPv4Addresses array => array.Value?.Addresses ?? [],
            DnsData.Null => [],
            var data => throw Unexpected(property, data),
        };

    /// <summary>
    /// The zones that match a filter, such as <c>new DnsZoneFilter(DnsZoneFilters.Configured)</c>.
    /// </summary>
    public async Task<IReadOnlyList<DnsZone>> GetZonesAsync(
        DnsZoneFilter filter, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(filter);
        const string Operation = DnsOperation.EnumZones2;
        var data = await ComplexOperationAsync(null, Operation, new DnsData.ZoneFilter(filter), cancellationToken)
            .ConfigureAwait(false);
        return data is DnsData.Zones list
            ? Entries(Operation, list.Value?.Items)
            : throw Unexpected(Operation, data);
    }

    /// <summary>
    /// Every trust point, or the one of <paramref name="name"/> and its children. Servers before Windows Server 2012
    /// do not have them.
    /// </summary>
    public async Task<IReadOnlyList<DnsTrustPoint>> GetTrustPointsAsync(
        DnsText? name = null, CancellationToken cancellationToken = default)
    {
        const string Operation = DnsOperation.EnumerateTrustPoints;
        var data = await ComplexOperationAsync(null, Operation, new DnsData.Text(name), cancellationToken)
            .ConfigureAwait(false);
        return data is DnsData.TrustPoints list
            ? Entries(Operation, list.Value?.Items)
            : throw Unexpected(Operation, data);
    }

    /// <summary>The keys and digests of the trust point of that name.</summary>
    public async Task<IReadOnlyList<DnsTrustAnchor>> GetTrustAnchorsAsync(
        DnsText name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        const string Operation = DnsOperation.EnumerateTrustAnchors;
        var data = await ComplexOperationAsync(null, Operation, new DnsData.Text(name), cancellationToken)
            .ConfigureAwait(false);
        return data is DnsData.TrustAnchors list
            ? Entries(Operation, list.Value?.Items)
            : throw Unexpected(Operation, data);
    }

    /// <summary>
    /// The nodes and records of a zone, page by page as the server sends them: a zone may be too large to hold. Each
    /// page takes one call, and has a node. A server whose pages do not advance fails with a
    /// <see cref="WireFormatException"/>.
    /// </summary>
    /// <remarks>
    /// A node comes before what is below it. What is below may come before the next page of the siblings of the node.
    /// The names of the children of a node are kept until its last page: one that comes again is left out.
    /// </remarks>
    public IAsyncEnumerable<IReadOnlyList<ZoneNode>> GetRecordPagesAsync(
        DnsText zone, RecordQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(zone);
        ArgumentNullException.ThrowIfNull(query);
        return RecordPages.ReadAsync(this, zone, query, cancellationToken);
    }

    /// <summary>The pages of <see cref="GetRecordPagesAsync"/> together.</summary>
    public async Task<IReadOnlyList<ZoneNode>> GetRecordsAsync(
        DnsText zone, RecordQuery query, CancellationToken cancellationToken = default)
    {
        var nodes = new List<ZoneNode>();
        await foreach (var page in GetRecordPagesAsync(zone, query, cancellationToken).ConfigureAwait(false))
        {
            nodes.AddRange(page);
        }

        return nodes;
    }

    /// <summary>
    /// Adds a record to a node, which is made when there is none. A CNAME record takes the place of the one there.
    /// </summary>
    public Task AddRecordAsync(
        DnsText zone, DnsText node, DnsRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        return UpdateAsync(zone, node, record, null, cancellationToken);
    }

    /// <summary>
    /// Deletes a record, as it was read. Windows also reports success when there is no such record.
    /// </summary>
    public Task DeleteRecordAsync(
        DnsText zone, DnsText node, DnsRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        return UpdateAsync(zone, node, null, record, cancellationToken);
    }

    /// <summary>
    /// Puts <paramref name="newRecord"/> in the place of <paramref name="oldRecord"/>, as it was read, in one call.
    /// </summary>
    public Task ReplaceRecordAsync(
        DnsText zone,
        DnsText node,
        DnsRecord oldRecord,
        DnsRecord newRecord,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(oldRecord);
        ArgumentNullException.ThrowIfNull(newRecord);
        return UpdateAsync(zone, node, newRecord, oldRecord, cancellationToken);
    }

    /// <summary>
    /// Deletes the records of a type at a node, or all with <see cref="DnsRecordType.All"/>. It succeeds when there
    /// is none.
    /// </summary>
    public Task DeleteRecordSetAsync(
        DnsText zone, DnsText node, DnsRecordType type, CancellationToken cancellationToken = default) =>
        NodeOperationAsync(zone, node, DnsOperation.DeleteRecordSet, (uint)type, cancellationToken);

    /// <summary>
    /// Deletes a node, and all below it with <paramref name="subtree"/>. Without it, the server leaves a node that
    /// has children and still reports success. It also does when there is no such node.
    /// </summary>
    public Task DeleteNodeAsync(
        DnsText zone, DnsText node, bool subtree = false, CancellationToken cancellationToken = default) =>
        NodeOperationAsync(zone, node, DnsOperation.DeleteNode, subtree ? 1u : 0, cancellationToken);

    public Task CreateZoneAsync(NewZone zone, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(zone);
        return OperationAsync(
            null, DnsOperation.ZoneCreate, new DnsData.ZoneCreate(zone.ToCreateInfo()), cancellationToken);
    }

    /// <summary>
    /// Deletes a zone: with <c>DeleteZoneFromDs</c> when it is in the directory, for all its servers, or else with
    /// <c>DeleteZone</c>, which would leave the copy in the directory. The file of a zone in a file stays in the
    /// folder of the server.
    /// </summary>
    public async Task DeleteZoneAsync(DnsText zone, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(zone);
        var isInDirectory = await QueryNumberAsync(zone, DnsOperation.DsIntegrated, cancellationToken)
            .ConfigureAwait(false) != 0;
        await ZoneOperationAsync(
            zone,
            isInDirectory ? DnsOperation.DeleteZoneFromDs : DnsOperation.DeleteZone,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The server stops answering for the zone.</summary>
    public Task PauseZoneAsync(DnsText zone, CancellationToken cancellationToken = default) =>
        ZoneOperationAsync(zone, DnsOperation.PauseZone, cancellationToken);

    public Task ResumeZoneAsync(DnsText zone, CancellationToken cancellationToken = default) =>
        ZoneOperationAsync(zone, DnsOperation.ResumeZone, cancellationToken);

    /// <summary>Reads the zone again from its file or the directory.</summary>
    public Task ReloadZoneAsync(DnsText zone, CancellationToken cancellationToken = default) =>
        ZoneOperationAsync(zone, DnsOperation.ReloadZone, cancellationToken);

    private static WireFormatException Unexpected(string operation, DnsData data) =>
        new($"{operation} returned data of type {data.TypeId}");

    private static WireFormatException Missing(string operation) => new($"{operation} returned nothing");

    /// <summary>The entries of a list, whose pointers a server has no reason to leave null.</summary>
    private static T[] Entries<T>(string operation, T?[]? entries)
        where T : class =>
        entries is null ? throw Missing(operation) : [.. entries.Select(e => e ?? throw Missing(operation))];

    /// <summary><c>@</c> for the root of a zone, which has no name of its own.</summary>
    private static DnsText NodeName(DnsText node)
    {
        ArgumentNullException.ThrowIfNull(node);
        return node.IsEmpty ? DnsText.ZoneRoot : node;
    }

    private Task ZoneOperationAsync(DnsText zone, string operation, CancellationToken cancellationToken)
    {
        // Without a zone, it would be an operation on the server.
        ArgumentNullException.ThrowIfNull(zone);
        return OperationAsync(zone, operation, new DnsData.Null(), cancellationToken);
    }

    private Task NodeOperationAsync(
        DnsText zone, DnsText node, string operation, uint parameter, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(zone);
        ArgumentNullException.ThrowIfNull(node);
        var data = new DnsNameAndParameter { Parameter = parameter, Name = node.ToAbsolute(zone) };
        return OperationAsync(zone, operation, new DnsData.NameAndParameter(data), cancellationToken);
    }

    private async Task UpdateAsync(
        DnsText zone, DnsText node, DnsRecord? add, DnsRecord? delete, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(zone);
        var request = new DnsUpdateRecordRequest
        {
            ServerName = ServerName,
            Zone = zone,
            Node = NodeName(node),
            Add = add,
            Delete = delete,
        };
        var status = await Rpc.CallAsync(DnsServerManagement.UpdateRecord2, request, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(DnsServerManagement.UpdateRecord2.Name, status);
    }
}
