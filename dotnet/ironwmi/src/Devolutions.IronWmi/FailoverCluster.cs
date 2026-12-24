using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi;

/// <summary>A node of a failover cluster.</summary>
/// <param name="Name">Its name, without the domain.</param>
/// <param name="State">0 is up, 1 is down, 2 is paused, 3 is joining; -1 when it does not tell.</param>
public sealed record ClusterNode(string Name, int State);

/// <summary>A virtual machine that a cluster keeps running.</summary>
/// <param name="Id">The GUID: <see cref="VirtualMachine.Id"/>.</param>
/// <param name="Resource">The name of its resource, such as <c>Virtual Machine web</c>.</param>
/// <param name="Node">The node that has it now: <see cref="ClusterNode.Name"/>.</param>
/// <param name="State">
/// The state of its resource: 2 is online, 3 is offline, 4 is failed; -1 when it does not tell.
/// </param>
public sealed record ClusterMachine(Guid Id, string Resource, string Node, int State);

/// <summary>
/// A failover cluster, as one of its nodes tells. Over DCOM the namespace needs packet privacy, which the clients use.
/// </summary>
/// <param name="Name">Its name.</param>
/// <param name="Domain">The DNS domain; empty before Windows Server 2012.</param>
/// <param name="Nodes">All its nodes.</param>
/// <param name="Machines">The virtual machines of all the nodes.</param>
public sealed record FailoverCluster(
    string Name, string Domain, IReadOnlyList<ClusterNode> Nodes, IReadOnlyList<ClusterMachine> Machines)
{
    /// <summary>The namespace of failover clusters, which a server without the feature does not have.</summary>
    public const string Namespace = @"root\MSCluster";

    /// <summary>
    /// The cluster that a server is a node of; null when it is of none, or does not have the feature.
    /// </summary>
    /// <param name="client">A client, whatever its namespace.</param>
    /// <param name="cancellationToken">Ends the calls.</param>
    public static async Task<FailoverCluster?> GetAsync(WmiQueryClient client, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        try
        {
            return await GetAsync(client.InNamespace(Namespace), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (WmiError.StatusOf(e) == CimStatus.InvalidNamespace)
        {
            return null;
        }
    }

    /// <summary>The cluster that a server is a node of; null when it is of none.</summary>
    /// <param name="client">A client on the namespace <see cref="Namespace"/>.</param>
    /// <param name="cancellationToken">Ends the calls.</param>
    public static async Task<FailoverCluster?> GetAsync(IWmiRowClient client, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        var clusters = await RowsAsync("SELECT * FROM MSCluster_Cluster").ConfigureAwait(false);
        if (clusters is not [var cluster, ..])
        {
            return null;
        }

        var nodes = await RowsAsync("SELECT * FROM MSCluster_Node").ConfigureAwait(false);
        var machines = await RowsAsync("SELECT * FROM MSCluster_Resource WHERE Type='Virtual Machine'").ConfigureAwait(false);
        return new(
            NameOf(cluster),
            cluster.GetString("Fqdn")?.Split('.', 2) is [_, var domain] ? domain : "",
            [.. nodes.Select(n => new ClusterNode(NameOf(n), StateOf(n)))],
            [.. machines.Select(Machine).OfType<ClusterMachine>()]);

        async Task<List<WmiRow>> RowsAsync(string query)
        {
            var rows = new List<WmiRow>();
            await foreach (var row in client.QueryRowsAsync(query, cancellationToken).ConfigureAwait(false))
            {
                rows.Add(row);
            }

            return rows;
        }
    }

    /// <summary>Null for a resource that does not tell its machine.</summary>
    private static ClusterMachine? Machine(WmiRow row) =>
        row["PrivateProperties"] is WmiRow properties && Guid.TryParseExact(properties.GetString("VmID"), "D", out var id)
            ? new(id, NameOf(row), row.GetString("OwnerNode") ?? "", StateOf(row))
            : null;

    private static string NameOf(WmiRow row) => row.GetString("Name") ?? "";

    private static int StateOf(WmiRow row) => (int?)row.GetValue<long>("State") ?? -1;
}
