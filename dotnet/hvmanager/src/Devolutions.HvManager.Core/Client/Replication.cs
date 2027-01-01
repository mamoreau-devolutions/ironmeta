using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

/// <summary>What to change in the authorization entries of a host.</summary>
internal sealed record AuthorizationChanges(
    IReadOnlyList<string> Removed, IReadOnlyList<ReplicationAuthEntry> Modified, IReadOnlyList<ReplicationAuthEntry> Added);

// Hyper-V Replica: relationships, failovers, statistics and the Replica server configuration of a host. The Rust
// client/replication.rs.
// TODO(wave2): rest of client/replication.rs (only the Replica broker and the Replica server configuration are here).
public sealed partial class HyperVClient
{
    /// <summary>The namespace of failover clusters, on their nodes only.</summary>
    private const string ClusterNs = @"root\MSCluster";

    /// <summary>The type of the cluster resource of a Hyper-V Replica Broker.</summary>
    private const string BrokerResourceType = "Virtual Machine Replication Broker";

    /// <summary>
    /// The Hyper-V Replica Broker of the failover cluster of this host: the name of its role, which is also the name that
    /// other servers replicate to. Null for a host that is not in a cluster, or whose cluster has none.
    /// </summary>
    public async Task<string?> ReplicaBrokerAsync(CancellationToken cancellationToken = default)
    {
        List<WmiRow> rows;
        try
        {
            rows = await QueryInAsync(
                ClusterNs, $"SELECT Name, OwnerGroup FROM MSCluster_Resource WHERE Type = '{BrokerResourceType}'", cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.Debug("No failover cluster", e);
            return null;
        }

        if (rows.FirstOrDefault() is not { } broker)
        {
            return null;
        }

        var role = broker.Text("OwnerGroup").Trim();
        if (role.Length == 0)
        {
            return broker.Text("Name");
        }

        // The network name of the role is what the other servers reach.
        var names = await TryQueryAsync(
            ClusterNs,
            $"SELECT PrivateProperties FROM MSCluster_Resource WHERE Type = 'Network Name' AND OwnerGroup = '{role.Replace("'", "\\'", StringComparison.Ordinal)}'",
            cancellationToken).ConfigureAwait(false);
        var dnsName = names
            .Select(row => row.GetObject("PrivateProperties"))
            .OfType<WmiRow>()
            .Select(properties => properties.Text("DnsName").Trim())
            .FirstOrDefault(name => name.Length > 0);
        return dnsName ?? role;
    }

    /// <summary>How this host accepts replicas, and the servers authorized one by one.</summary>
    internal async Task<(HostReplicationSettings Settings, List<ReplicationAuthEntry> Entries)> ReplicaServerSettingsAsync(
        CancellationToken cancellationToken)
    {
        var settings = new HostReplicationSettings();
        var rows = await QueryAsync("SELECT * FROM Msvm_ReplicationServiceSettingData", cancellationToken).ConfigureAwait(false);
        if (rows.FirstOrDefault() is { } row)
        {
            var allowed = row.Number<ushort>("AllowedAuthenticationType");
            settings = settings with
            {
                SettingPath = RowPath(row),
                RecoveryServerEnabled = RowBool(row, "RecoveryServerEnabled"),
                KerberosHttpEnabled = (allowed & 1) != 0,
                HttpPort = row.Number<ushort>("HttpPort"),
                CertHttpsEnabled = (allowed & 2) != 0,
                HttpsPort = row.Number<ushort>("HttpsPort"),
                CertThumbprint = row.Text("CertificateThumbPrint"),
            };
        }

        var entries = (await QueryAsync("SELECT * FROM Msvm_ReplicationAuthorizationSettingData", cancellationToken)
                .ConfigureAwait(false))
            .Select(r => new ReplicationAuthEntry
            {
                Path = r.Path ?? "",
                AllowedPrimaryServer = r.Text("AllowedPrimaryHostSystem"),
                StorageLocation = r.Text("ReplicaStorageLocation"),
                TrustGroup = r.Text("TrustGroup"),
            })
            .ToList();
        var index = entries.FindIndex(e => e.AllowedPrimaryServer == ReplicationConstants.AnyPrimaryServer);
        if (index >= 0)
        {
            settings = settings with
            {
                AllowAnyAuthenticatedServer = true,
                DefaultStorageLocation = entries[index].StorageLocation,
            };
            entries.RemoveAt(index);
        }

        return (settings, entries);
    }

    /// <summary>Save how this host accepts replicas. <paramref name="entries"/> replace those authorized one by one.</summary>
    internal async Task SaveReplicaServerSettingsAsync(
        HostReplicationSettings settings, IReadOnlyList<ReplicationAuthEntry> entries, CancellationToken cancellationToken)
    {
        if (settings.Problem(entries) is { } problem)
        {
            throw HvException.InvalidInput(problem);
        }

        var (current, currentEntries) = await ReplicaServerSettingsAsync(cancellationToken).ConfigureAwait(false);
        if (settings.RecoveryServerEnabled)
        {
            await SaveAuthorizationAsync(settings, entries, current, currentEntries, cancellationToken).ConfigureAwait(false);
        }

        if (settings == current)
        {
            return;
        }

        var row = await _wmi.GetAsync(settings.SettingPath, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(
            row,
            [
                ("RecoveryServerEnabled", settings.RecoveryServerEnabled),
                ("AllowedAuthenticationType", settings.AuthenticationCode),
                ("HttpPort", settings.HttpPort),
                ("HttpsPort", settings.HttpsPort),
                ("CertificateThumbPrint", settings.CertThumbprint.Trim()),
            ],
            cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "ModifyServiceSettings", [("SettingData", xml)], cancellationToken).ConfigureAwait(false);
    }

    private async Task SaveAuthorizationAsync(
        HostReplicationSettings settings,
        IReadOnlyList<ReplicationAuthEntry> entries,
        HostReplicationSettings current,
        IReadOnlyList<ReplicationAuthEntry> currentEntries,
        CancellationToken cancellationToken)
    {
        var existing = currentEntries.ToList();
        if (current.AllowAnyAuthenticatedServer)
        {
            existing.Add(new ReplicationAuthEntry
            {
                AllowedPrimaryServer = ReplicationConstants.AnyPrimaryServer,
                StorageLocation = current.DefaultStorageLocation,
            });
        }

        // Hyper-V has either one entry for every server or entries for some.
        IReadOnlyList<ReplicationAuthEntry> wanted = settings.AllowAnyAuthenticatedServer
            ?
            [
                new ReplicationAuthEntry
                {
                    AllowedPrimaryServer = ReplicationConstants.AnyPrimaryServer,
                    StorageLocation = settings.DefaultStorageLocation,
                },
            ]
            : entries;
        var changes = AuthorizationChangesOf(existing, wanted);
        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        foreach (var server in changes.Removed)
        {
            await RunJobAsync(service, "RemoveAuthorizationEntry", [("AllowedPrimaryHostSystem", server)], cancellationToken)
                .ConfigureAwait(false);
        }

        foreach (var (method, changed) in new[] { ("ModifyAuthorizationEntry", changes.Modified), ("AddAuthorizationEntry", changes.Added) })
        {
            foreach (var entry in changed)
            {
                var xml = await AuthorizationXmlAsync(entry, cancellationToken).ConfigureAwait(false);
                await RunJobAsync(service, method, [("AuthorizationEntry", xml)], cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private Task<string> AuthorizationXmlAsync(ReplicationAuthEntry entry, CancellationToken cancellationToken)
    {
        var trustGroup = entry.TrustGroup.Trim() is { Length: > 0 } group ? group : ReplicationConstants.DefaultTrustGroup;
        return _wmi.ToCimXmlAsync(
            "Msvm_ReplicationAuthorizationSettingData",
            [
                ("AllowedPrimaryHostSystem", entry.AllowedPrimaryServer.Trim()),
                ("ReplicaStorageLocation", entry.StorageLocation.Trim()),
                ("TrustGroup", trustGroup),
            ],
            cancellationToken);
    }

    /// <summary>What to change so that the entries of a host become <paramref name="wanted"/>: the Rust <c>authorization_changes</c>.</summary>
    internal static AuthorizationChanges AuthorizationChangesOf(
        IReadOnlyList<ReplicationAuthEntry> existing, IReadOnlyList<ReplicationAuthEntry> wanted)
    {
        static bool SameServer(ReplicationAuthEntry a, ReplicationAuthEntry b) =>
            a.AllowedPrimaryServer.Trim().Equals(b.AllowedPrimaryServer.Trim(), StringComparison.OrdinalIgnoreCase);

        var removed = existing.Where(old => !wanted.Any(n => SameServer(old, n))).Select(old => old.AllowedPrimaryServer).ToList();
        var modified = new List<ReplicationAuthEntry>();
        var added = new List<ReplicationAuthEntry>();
        foreach (var entry in wanted)
        {
            if (existing.FirstOrDefault(old => SameServer(old, entry)) is not { } old)
            {
                added.Add(entry);
                continue;
            }

            var keepsGroup = string.IsNullOrWhiteSpace(entry.TrustGroup) || old.TrustGroup == entry.TrustGroup;
            if (old.StorageLocation != entry.StorageLocation || !keepsGroup)
            {
                modified.Add(entry);
            }
        }

        return new AuthorizationChanges(removed, modified, added);
    }
}
