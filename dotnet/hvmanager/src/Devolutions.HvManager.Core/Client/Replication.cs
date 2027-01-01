using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

/// <summary>What to change in the authorization entries of a host.</summary>
internal sealed record AuthorizationChanges(
    IReadOnlyList<string> Removed, IReadOnlyList<ReplicationAuthEntry> Modified, IReadOnlyList<ReplicationAuthEntry> Added);

// Hyper-V Replica: relationships, failovers, statistics and the Replica server configuration of a host. The Rust
// client/replication.rs.
public sealed partial class HyperVClient
{
    /// <summary>The namespace of failover clusters, on their nodes only.</summary>
    private const string ClusterNs = @"root\MSCluster";

    /// <summary>The type of the cluster resource of a Hyper-V Replica Broker.</summary>
    private const string BrokerResourceType = "Virtual Machine Replication Broker";

    /// <summary><c>Msvm_ConcreteJob.JobType</c> of a failover.</summary>
    private const ushort FailoverJob = 97;

    /// <summary>How long to wait for the other server of a relationship, when what it says is only a precaution.</summary>
    private static readonly TimeSpan PeerCheckTimeout = TimeSpan.FromSeconds(20);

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

    // ---------------------------------------------------------------------
    // Reading
    // ---------------------------------------------------------------------

    /// <summary>Replication summary of every virtual machine of the host, by identifier in upper case.</summary>
    internal async Task<Dictionary<string, VmReplicationInfo>> ReplicationSummariesAsync(CancellationToken cancellationToken)
    {
        var summaries = new Dictionary<string, VmReplicationInfo>(StringComparer.Ordinal);
        foreach (var row in await QueryAsync("SELECT Name, ReplicationMode FROM Msvm_ComputerSystem", cancellationToken)
            .ConfigureAwait(false))
        {
            summaries[row.Text("Name").ToUpperInvariant()] =
                new VmReplicationInfo { Mode = ReplicationModes.FromCode(row.Number<ushort>("ReplicationMode")) };
        }

        foreach (var row in await QueryAsync("SELECT * FROM Msvm_ReplicationRelationship", cancellationToken).ConfigureAwait(false))
        {
            if (InstanceVmId(row.Text("InstanceID")) is { } id && summaries.TryGetValue(id, out var info))
            {
                summaries[id] = WithRelationship(info, RelationshipFromRow(row));
            }
        }

        if (summaries.Values.Any(info => info.Mode == ReplicationMode.TestReplica))
        {
            foreach (var (replica, test) in await TestReplicasAsync(cancellationToken).ConfigureAwait(false))
            {
                if (summaries.TryGetValue(replica, out var info))
                {
                    summaries[replica] = info with { TestReplicaId = test };
                }
            }
        }

        return summaries;
    }

    /// <summary>Identifiers of the replicas that have a test replica, with that of the test replica.</summary>
    private async Task<List<(string Replica, string Test)>> TestReplicasAsync(CancellationToken cancellationToken)
    {
        var rows = await QueryAsync("SELECT * FROM Msvm_ReplicaSystemDependency", cancellationToken).ConfigureAwait(false);
        var modes = new Dictionary<string, ReplicationMode>(StringComparer.Ordinal);
        foreach (var row in await QueryAsync("SELECT Name, ReplicationMode FROM Msvm_ComputerSystem", cancellationToken)
            .ConfigureAwait(false))
        {
            modes[row.Text("Name").ToUpperInvariant()] = ReplicationModes.FromCode(row.Number<ushort>("ReplicationMode"));
        }

        bool IsTest(string id) => modes.TryGetValue(id, out var mode) && mode == ReplicationMode.TestReplica;

        var pairs = new List<(string, string)>();
        foreach (var row in rows)
        {
            if (row.GetReference("Antecedent") is not { } antecedent
                || SystemIdOfPath(antecedent) is not { } a
                || row.GetReference("Dependent") is not { } dependent
                || SystemIdOfPath(dependent) is not { } b)
            {
                continue;
            }

            // The mode tells which end is the test replica: the other one must never be taken for it.
            switch ((IsTest(a), IsTest(b)))
            {
                case (true, false):
                    pairs.Add((b, a));
                    break;
                case (false, true):
                    pairs.Add((a, b));
                    break;
            }
        }

        return pairs;
    }

    private async Task<string?> TestReplicaOfAsync(string id, CancellationToken cancellationToken) =>
        (await TestReplicasAsync(cancellationToken).ConfigureAwait(false))
            .Where(pair => pair.Replica == id)
            .Select(pair => pair.Test)
            .FirstOrDefault();

    /// <summary>Replication summary of a virtual machine.</summary>
    public async Task<VmReplicationInfo> VmReplicationInfoAsync(string vmId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vmId);
        var id = vmId.ToUpperInvariant();
        var rows = await QueryAsync($"SELECT Name, ReplicationMode FROM Msvm_ComputerSystem WHERE Name='{id}'", cancellationToken)
            .ConfigureAwait(false);
        if (rows.FirstOrDefault() is not { } vm)
        {
            return new VmReplicationInfo();
        }

        var info = new VmReplicationInfo { Mode = ReplicationModes.FromCode(vm.Number<ushort>("ReplicationMode")) };
        foreach (var row in await ReplicationRowsAsync("Msvm_ReplicationRelationship", id, cancellationToken).ConfigureAwait(false))
        {
            info = WithRelationship(info, RelationshipFromRow(row));
        }

        if (info.IsEnabled)
        {
            foreach (var row in await ReplicationRowsAsync("Msvm_ReplicationSettingData", id, cancellationToken).ConfigureAwait(false))
            {
                var settings = SettingsFromRow(row);
                info = settings.Link == ReplicationLink.Primary
                    ? info with { PrimaryServer = settings.PrimaryServer, ReplicaServer = settings.ReplicaServer }
                    : info with { ExtendedReplicaServer = settings.ReplicaServer };
            }
        }

        if (info.Mode.IsReplica())
        {
            info = info with { TestReplicaId = await TestReplicaOfAsync(id, cancellationToken).ConfigureAwait(false) };
        }

        return info;
    }

    /// <summary>What the replication dialogs need to know about a virtual machine.</summary>
    public async Task<VmReplicationDetails> ReplicationDetailsAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var id = VmIdOf(vm);
        var info = await VmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false);

        var settings = new ReplicationSettings();
        ReplicationSettings? extendedSettings = null;
        foreach (var row in await ReplicationRowsAsync("Msvm_ReplicationSettingData", id, cancellationToken).ConfigureAwait(false))
        {
            var linkSettings = SettingsFromRow(row);
            if (linkSettings.Link == ReplicationLink.Primary)
            {
                settings = linkSettings;
            }
            else
            {
                extendedSettings = linkSettings;
            }
        }

        var disks = new List<ReplicableDisk>();
        foreach (var row in await QueryAsync(
            $"SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%' "
                + "AND ResourceSubType='Microsoft:Hyper-V:Virtual Hard Disk'",
            cancellationToken).ConfigureAwait(false))
        {
            // Hyper-V refuses to replicate shared disks.
            if (RowBool(row, "PersistentReservationsSupported")
                || FullObjectPath(row) is not { } settingPath
                || ArrayStrings(row, "HostResource").FirstOrDefault() is not { } filePath)
            {
                continue;
            }

            disks.Add(new ReplicableDisk(settingPath, filePath));
        }

        var points = new List<RecoveryPoint>();
        foreach (var row in await QueryAsync(
            $"SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{id}'", cancellationToken).ConfigureAwait(false))
        {
            if (row.Path is { } path && RecoveryPointKinds.FromSystemType(row.Text("VirtualSystemType")) is { } kind)
            {
                points.Add(new RecoveryPoint(path, Format.FormatOptionalDateTime(row.Text("CreationTime")), kind));
            }
        }

        return new VmReplicationDetails
        {
            VmId = id,
            VmName = vm.Name,
            Info = info,
            Settings = settings,
            ExtendedSettings = extendedSettings,
            Disks = disks,
            RecoveryPoints = [.. points.OrderByDescending(point => point.CreationTime, StringComparer.Ordinal)],
        };
    }

    /// <summary>Statistics and health messages of a virtual machine's replication links.</summary>
    public async Task<ReplicationHealthReport> ReplicationHealthAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var details = await ReplicationDetailsAsync(vmId, cancellationToken).ConfigureAwait(false);
        var info = details.Info;
        var report = new ReplicationHealthReport
        {
            VmId = VmIdOf(vm),
            VmName = vm.Name,
            Mode = info.Mode,
            Primary = new ReplicationLinkHealth
            {
                Relationship = info.Relationship,
                PrimaryServer = info.PrimaryServer,
                ReplicaServer = info.ReplicaServer,
            },
        };
        if (!info.IsEnabled)
        {
            return report;
        }

        var (statistics, issues) = await LinkStatisticsAsync(vmId, ReplicationLink.Primary, cancellationToken).ConfigureAwait(false);
        report = report with { Primary = report.Primary with { Statistics = statistics, Issues = issues } };
        if (info.IsExtended && info.Extended is { } relationship)
        {
            var (extendedStatistics, extendedIssues) =
                await LinkStatisticsAsync(vmId, ReplicationLink.Extended, cancellationToken).ConfigureAwait(false);
            report = report with
            {
                Extended = new ReplicationLinkHealth
                {
                    Relationship = relationship,

                    // The replica server is the primary of the extended replica.
                    PrimaryServer = info.ReplicaServer,
                    ReplicaServer = info.ExtendedReplicaServer,
                    Statistics = extendedStatistics,
                    Issues = extendedIssues,
                },
            };
        }

        return report;
    }

    private async Task<(ReplicationStatistics Statistics, List<string> Issues)> LinkStatisticsAsync(
        string vmId, ReplicationLink link, CancellationToken cancellationToken)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var relationship = await RelationshipXmlAsync(vmId, link, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        var output = await RunJobAsync(
            service,
            "GetReplicationStatisticsEx",
            [("ComputerSystem", vm.Path), ("ReplicationRelationship", relationship)],
            cancellationToken).ConfigureAwait(false);
        var xml = ArrayStrings(output, "ReplicationStatistics").LastOrDefault(xml => xml.Length > 0);
        var statistics = xml is null ? new ReplicationStatistics() : ParseStatistics(xml);
        var issues = ArrayStrings(output, "ReplicationHealthIssues")
            .Select(issue => ExtractCimXmlProp(issue, "Message"))
            .OfType<string>()
            .Where(message => !string.IsNullOrWhiteSpace(message))
            .ToList();
        return (statistics, issues);
    }

    /// <summary>Forget the statistics of a link and start counting again.</summary>
    public async Task ResetReplicationStatisticsAsync(string vmId, ReplicationLink link, CancellationToken cancellationToken = default)
    {
        var relationship = await RelationshipXmlAsync(vmId, link, cancellationToken).ConfigureAwait(false);
        await ReplicationCallAsync(vmId, "ResetReplicationStatisticsEx", [("ReplicationRelationship", relationship)], cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Certificates of the host's personal store that can authenticate replication both ways.</summary>
    public async Task<List<HostCertificate>> ReplicationCertificatesAsync(CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        var output = await RunJobAsync(service, "GetSystemCertificates", [], cancellationToken).ConfigureAwait(false);
        return ArrayStrings(output, "EncodedCertificates").Select(ParseCertificate).OfType<HostCertificate>().ToList();
    }

    // ---------------------------------------------------------------------
    // Enabling, changing and removing
    // ---------------------------------------------------------------------

    /// <summary>Check that the replica server answers and accepts this server.</summary>
    public async Task TestReplicationConnectionAsync(ReplicationSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(
            service,
            "TestReplicationConnection",
            [
                ("RecoveryConnectionPoint", settings.ReplicaServer.Trim()),
                ("RecoveryServerPortNumber", settings.ReplicaPort),
                ("AuthenticationType", settings.Authentication.Code()),
                ("CertificateThumbPrint", settings.CertificateThumbprint.Trim()),
                ("BypassProxyServer", settings.BypassProxy),
            ],
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Run the replication wizard: enable replication, extend it to a third server, or reverse it after a failover.</summary>
    public async Task EnableReplicationAsync(EnableReplicationSpec spec, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (spec.Settings.Problem() is { } problem)
        {
            throw HvException.InvalidInput(problem);
        }

        var info = await VmReplicationInfoAsync(spec.VmId, cancellationToken).ConfigureAwait(false);
        var link = spec.Kind == ReplicationWizardKind.Extend ? ReplicationLink.Extended : ReplicationLink.Primary;
        var isReversingPlanned = info.Relationship.FailedOverKind == ReplicationKind.Planned;
        var alreadyCreated = LinkState(info, link) == ReplicationState.ReadyForInitialReplication;

        // The relationship may be left from an attempt whose initial replication failed.
        if (!alreadyCreated)
        {
            if (spec.Kind == ReplicationWizardKind.Reverse && info.IsExtended)
            {
                await RemoveReplicationAsync(spec.VmId, ReplicationLink.Extended, cancellationToken).ConfigureAwait(false);
            }

            var xml = await ReplicationSettingsXmlAsync(spec.VmId, link, spec.Settings, spec.Kind, cancellationToken)
                .ConfigureAwait(false);
            var method = spec.Kind == ReplicationWizardKind.Reverse ? "ReverseReplicationRelationship" : "CreateReplicationRelationship";
            await ReplicationCallAsync(spec.VmId, method, [("ReplicationSettingData", xml)], cancellationToken).ConfigureAwait(false);
        }

        // Nothing is missing on the other side of a planned failover.
        if (spec.Kind == ReplicationWizardKind.Reverse && isReversingPlanned)
        {
            return;
        }

        if (spec.Initial is { } initial)
        {
            await StartInitialReplicationAsync(spec.VmId, initial, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Change the settings of a replication link.</summary>
    public async Task ModifyReplicationSettingsAsync(
        string vmId, ReplicationSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (settings.Problem() is { } problem)
        {
            throw HvException.InvalidInput(problem);
        }

        var xml = await ReplicationSettingsXmlAsync(vmId, settings.Link, settings, ReplicationWizardKind.Enable, cancellationToken)
            .ConfigureAwait(false);
        await ReplicationCallAsync(vmId, "ModifyReplicationSettings", [("ReplicationSettingData", xml)], cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Send the first copy of the disks.</summary>
    public async Task StartInitialReplicationAsync(
        string vmId, InitialReplicationSpec spec, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        var arguments = new List<(string Name, object? Value)> { ("InitialReplicationType", spec.Method.Code) };
        if (spec.Method is InitialReplicationMethod.ExternalMediaMethod { ExportPath: var exportPath })
        {
            if (string.IsNullOrWhiteSpace(exportPath))
            {
                throw HvException.InvalidInput("Enter the folder to export the initial copy to.");
            }

            arguments.Add(("InitialReplicationExportLocation", exportPath.Trim()));
        }

        if (spec.StartTime is { } startTime)
        {
            arguments.Add(("StartTime", startTime));
        }

        await StartReplicationJobAsync(vmId, "StartReplication", arguments, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Import on the replica server the first copy that was exported to a folder.</summary>
    public async Task ImportInitialReplicaAsync(string vmId, string folder, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folder);
        if (string.IsNullOrWhiteSpace(folder))
        {
            throw HvException.InvalidInput("Enter the folder that holds the initial copy.");
        }

        await ReplicationCallAsync(vmId, "ImportInitialReplica", [("InitialReplicationImportLocation", folder.Trim())], cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Compare the disks of both servers and send the differences. <paramref name="startTime"/> is a DMTF date and time; null is now.
    /// </summary>
    public Task ResynchronizeAsync(string vmId, string? startTime, CancellationToken cancellationToken = default) =>
        StartReplicationJobAsync(
            vmId, "Resynchronize", startTime is null ? [] : [("StartTime", startTime)], cancellationToken);

    /// <summary>Remove one replication link of a virtual machine.</summary>
    public async Task RemoveReplicationAsync(string vmId, ReplicationLink link, CancellationToken cancellationToken = default)
    {
        var relationship = await RelationshipXmlAsync(vmId, link, cancellationToken).ConfigureAwait(false);
        await ReplicationCallAsync(vmId, "RemoveReplicationRelationshipEx", [("ReplicationRelationship", relationship)], cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Remove all the replication links of a virtual machine, the extended one first.</summary>
    public async Task RemoveAllReplicationAsync(string vmId, CancellationToken cancellationToken = default)
    {
        if ((await VmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false)).IsExtended)
        {
            await RemoveReplicationAsync(vmId, ReplicationLink.Extended, cancellationToken).ConfigureAwait(false);
        }

        await RemoveReplicationAsync(vmId, ReplicationLink.Primary, cancellationToken).ConfigureAwait(false);
    }

    // ---------------------------------------------------------------------
    // Operations
    // ---------------------------------------------------------------------

    /// <summary>Run an operation that needs nothing but a confirmation. Those of the wizards and dialogs have their own methods.</summary>
    public async Task ReplicationActionAsync(string vmId, ReplicationAction action, CancellationToken cancellationToken = default)
    {
        switch (action.Kind)
        {
            case ReplicationActionKind.StopInitialReplication:
                await RequestReplicationStateAsync(vmId, action.Link, ReplicationState.ReadyForInitialReplication, cancellationToken)
                    .ConfigureAwait(false);
                break;
            case ReplicationActionKind.Pause:
                await RequestReplicationStateAsync(vmId, action.Link, ReplicationState.Suspended, cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationActionKind.Resume:
                {
                    var info = await VmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false);
                    var target = LinkState(info, action.Link) == ReplicationState.DiskUpdateCritical
                        ? ReplicationState.DiskUpdateInProgress
                        : ReplicationState.Replicating;
                    await RequestReplicationStateAsync(vmId, action.Link, target, cancellationToken).ConfigureAwait(false);
                    break;
                }

            case ReplicationActionKind.StopResynchronization:
                await RequestReplicationStateAsync(vmId, action.Link, ReplicationState.ResynchronizationRequired, cancellationToken)
                    .ConfigureAwait(false);
                break;
            case ReplicationActionKind.StopDiskUpdate:
                {
                    var info = await VmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false);
                    var target = info.Relationship.LastReplicationTime.Length == 0
                        ? ReplicationState.ReadyForInitialReplication
                        : ReplicationState.Replicating;
                    await RequestReplicationStateAsync(vmId, ReplicationLink.Primary, target, cancellationToken).ConfigureAwait(false);
                    break;
                }

            case ReplicationActionKind.CancelPlannedFailover:
                await RequestReplicationStateAsync(vmId, ReplicationLink.Primary, ReplicationState.Replicating, cancellationToken)
                    .ConfigureAwait(false);
                break;
            case ReplicationActionKind.StopTestFailover:
                await StopTestFailoverAsync(vmId, cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationActionKind.CommitFailover:
                await ReplicationCallAsync(vmId, "CommitFailover", [], cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationActionKind.CancelFailover:
                await CancelFailoverAsync(vmId, cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationActionKind.ContinueWithExtendedReplica:
                await ContinueWithExtendedReplicaAsync(vmId, cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationActionKind.Remove:
                await RemoveAllReplicationAsync(vmId, cancellationToken).ConfigureAwait(false);
                break;
            default:
                throw HvException.InvalidInput($"\"{action.Label}\" needs more than a confirmation.");
        }
    }

    /// <summary>Ask for a new state of a replication link.</summary>
    private async Task RequestReplicationStateAsync(
        string vmId, ReplicationLink link, ReplicationState state, CancellationToken cancellationToken)
    {
        var code = state.RequestCode() ?? throw HvException.InvalidInput($"The state \"{state.Label()}\" cannot be requested.");
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var relationship = await RelationshipXmlAsync(vmId, link, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(
            vm.Path,
            "RequestReplicationStateChangeEx",
            [("ReplicationRelationship", relationship), ("RequestedState", code)],
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Create a test replica from the latest recovery point or <paramref name="recoveryPoint"/>, a WMI path.</summary>
    public Task TestFailoverAsync(string vmId, string? recoveryPoint, CancellationToken cancellationToken = default) =>
        ReplicationCallAsync(vmId, "TestReplicaSystem", SnapshotArgument(recoveryPoint), cancellationToken);

    /// <summary>Turn off and delete the test replica of a virtual machine. The replica itself is left alone.</summary>
    public async Task StopTestFailoverAsync(string vmId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vmId);
        var id = vmId.ToUpperInvariant();
        var testId = await TestReplicaOfAsync(id, cancellationToken).ConfigureAwait(false)
            ?? throw HvException.NotFound("Test replica", id);
        if (testId == id)
        {
            throw HvException.InvalidInput("The test replica is the replica itself: nothing was deleted.");
        }

        await TurnOffIfNeededAsync(testId, cancellationToken).ConfigureAwait(false);
        await VmDeleteAsync(testId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Bring the replica online without the primary, from the latest recovery point or <paramref name="recoveryPoint"/>, a WMI path.</summary>
    public async Task FailoverAsync(string vmId, string? recoveryPoint, CancellationToken cancellationToken = default)
    {
        var details = await ReplicationDetailsAsync(vmId, cancellationToken).ConfigureAwait(false);
        var primaryHost = details.Settings.PrimaryHost;

        // Two copies of a machine must not run together. The primary is often unreachable: that is what a failover is for.
        if (await IsRunningOnAsync(primaryHost, vmId, cancellationToken).ConfigureAwait(false))
        {
            throw HvException.InvalidInput(
                $"The virtual machine still runs on the primary server '{primaryHost}'. Turn it off first, or use a planned failover.");
        }

        if (details.Info.TestReplicaId is not null)
        {
            await StopTestFailoverAsync(vmId, cancellationToken).ConfigureAwait(false);
        }

        // The recovery points can be applied only once the replica is no longer paused or resynchronizing. Resuming a paused
        // resynchronization starts it again, which a second request then stops.
        for (var attempt = 0; attempt < 2; attempt++)
        {
            var state = (await VmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false)).Relationship.State;
            if (state is not (ReplicationState.Resynchronizing or ReplicationState.Suspended or ReplicationState.ResynchronizationSuspended))
            {
                break;
            }

            await RequestReplicationStateAsync(vmId, ReplicationLink.Primary, ReplicationState.Replicating, cancellationToken)
                .ConfigureAwait(false);
        }

        await ReplicationCallAsync(vmId, "InitiateFailover", SnapshotArgument(recoveryPoint), cancellationToken).ConfigureAwait(false);
        await VmPowerActionAsync(vmId, VirtualMachineAction.Start, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Return a failed-over replica to replicating, dropping what changed since the failover.</summary>
    private async Task CancelFailoverAsync(string vmId, CancellationToken cancellationToken)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        List<WmiRow> jobs;
        try
        {
            jobs = await AssociatorsAsync(vm.Path, "Msvm_AffectedJobElement", "Msvm_ConcreteJob", cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            jobs = [];
        }

        var running = jobs.FirstOrDefault(job =>
            job.Number<ushort>("JobType") == FailoverJob && job.Number<ushort>("JobState") is >= 2 and <= 6);
        if (running is not null)
        {
            await CancelJobAsync(RowPath(running), cancellationToken).ConfigureAwait(false);
            return;
        }

        await TurnOffIfNeededAsync(vmId, cancellationToken).ConfigureAwait(false);
        await ReplicationCallAsync(vmId, "RevertFailover", [], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Make a replica that failed over the primary of its extended replica.</summary>
    private async Task ContinueWithExtendedReplicaAsync(string vmId, CancellationToken cancellationToken)
    {
        var info = await VmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false);
        var extendedState = LinkState(info, ReplicationLink.Extended);
        if (info.Relationship.FailedOverKind == ReplicationKind.Planned)
        {
            if (extendedState is ReplicationState.Suspended or ReplicationState.Critical)
            {
                await RequestReplicationStateAsync(vmId, ReplicationLink.Extended, ReplicationState.Replicating, cancellationToken)
                    .ConfigureAwait(false);
            }

            var current = await VmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false);
            if (LinkState(current, ReplicationLink.Extended) == ReplicationState.Replicating)
            {
                await RequestReplicationStateAsync(
                    vmId, ReplicationLink.Extended, ReplicationState.SyncedReplicationComplete, cancellationToken).ConfigureAwait(false);
            }
        }

        if (info.Relationship.State == ReplicationState.FailedOver)
        {
            await ReplicationCallAsync(vmId, "CommitFailover", [], cancellationToken).ConfigureAwait(false);
        }

        var relationship = await RelationshipXmlAsync(vmId, ReplicationLink.Extended, cancellationToken).ConfigureAwait(false);
        await ReplicationCallAsync(vmId, "ChangeReplicationModeToPrimary", [("ReplicationRelationship", relationship)], cancellationToken)
            .ConfigureAwait(false);
        var after = await VmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false);
        if (after.Relationship.State == ReplicationState.ResynchronizationRequired)
        {
            await ResynchronizeAsync(vmId, null, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Fail over without losing data, from the primary server. <paramref name="onStep"/> is called as each step starts. The replica
    /// server does the second half: this connects to it with the credentials of this connection.
    /// </summary>
    public async Task PlannedFailoverAsync(
        PlannedFailoverSpec spec, Action<PlannedFailoverStep>? onStep = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        var vmId = spec.VmId;
        var details = await ReplicationDetailsAsync(vmId, cancellationToken).ConfigureAwait(false);
        if (details.Info.Mode != ReplicationMode.Primary)
        {
            throw HvException.InvalidInput("A planned failover starts on the primary server.");
        }

        onStep?.Invoke(PlannedFailoverStep.CheckVmIsOff);
        if (await VmStateAsync(vmId, cancellationToken).ConfigureAwait(false) != VmState.Off)
        {
            throw HvException.InvalidInput("Turn off the virtual machine before a planned failover.");
        }

        var replicaHost = NonEmpty(details.Settings.ReplicaHost, details.Settings.ReplicaServer);
        if (spec.ReverseReplication)
        {
            onStep?.Invoke(PlannedFailoverStep.CheckReplicaIsNotExtended);
            var peer = await ConnectAsync(_config.ForHost(replicaHost), cancellationToken).ConfigureAwait(false);
            await using (peer.ConfigureAwait(false))
            {
                if ((await peer.VmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false)).IsExtended)
                {
                    throw HvException.InvalidInput(
                        "The replica is extended to a third server: replication cannot be reversed automatically.");
                }
            }

            onStep?.Invoke(PlannedFailoverStep.CheckReverseConfiguration);
            await AuthorizeReverseReplicationAsync(vmId, details.Settings, cancellationToken).ConfigureAwait(false);
        }

        onStep?.Invoke(PlannedFailoverStep.SendPendingChanges);
        if (details.Info.Relationship.State != ReplicationState.SyncedReplicationComplete)
        {
            await RequestReplicationStateAsync(
                vmId, ReplicationLink.Primary, ReplicationState.SyncedReplicationComplete, cancellationToken).ConfigureAwait(false);
        }

        onStep?.Invoke(PlannedFailoverStep.FailOver);
        var replica = await ConnectAsync(_config.ForHost(replicaHost), cancellationToken).ConfigureAwait(false);
        await using (replica.ConfigureAwait(false))
        {
            if ((await replica.VmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false)).TestReplicaId is not null)
            {
                await replica.StopTestFailoverAsync(vmId, cancellationToken).ConfigureAwait(false);
            }

            await replica.ReplicationCallAsync(vmId, "InitiateFailover", [], cancellationToken).ConfigureAwait(false);

            if (spec.ReverseReplication)
            {
                onStep?.Invoke(PlannedFailoverStep.ReverseReplication);
                await replica.ReverseToFormerPrimaryAsync(vmId, cancellationToken).ConfigureAwait(false);
            }

            if (spec.StartVm)
            {
                onStep?.Invoke(PlannedFailoverStep.StartVm);
                await replica.VmPowerActionAsync(vmId, VirtualMachineAction.Start, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Check that this host can become the replica of <paramref name="vmId"/>, and record where its files go.</summary>
    private async Task AuthorizeReverseReplicationAsync(string vmId, ReplicationSettings settings, CancellationToken cancellationToken)
    {
        var (host, entries) = await ReplicaServerSettingsAsync(cancellationToken).ConfigureAwait(false);
        if (!host.RecoveryServerEnabled)
        {
            throw HvException.InvalidInput(
                "This server is not enabled as a Replica server. Enable it in Hyper-V Settings to reverse replication.");
        }

        if (!host.Accepts(settings.Authentication))
        {
            throw HvException.InvalidInput($"This server does not accept {settings.Authentication.Label()} as a Replica server.");
        }

        var replicaServer = settings.ReplicaServer;
        var candidates = entries;
        if (host.AllowAnyAuthenticatedServer)
        {
            candidates.Add(new ReplicationAuthEntry
            {
                AllowedPrimaryServer = ReplicationConstants.AnyPrimaryServer,
                StorageLocation = host.DefaultStorageLocation,
                TrustGroup = ReplicationConstants.DefaultTrustGroup,
            });
        }

        var entry = candidates.FirstOrDefault(entry => entry.Allows(replicaServer) || entry.Allows(settings.ReplicaHost))
            ?? throw HvException.InvalidInput($"This server does not authorize '{replicaServer}' to replicate to it.");
        var xml = await AuthorizationXmlAsync(entry, cancellationToken).ConfigureAwait(false);
        await ReplicationCallAsync(vmId, "SetAuthorizationEntry", [("AuthorizationEntry", xml)], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Replicate a machine that failed over here back to the server that it came from.</summary>
    private async Task ReverseToFormerPrimaryAsync(string vmId, CancellationToken cancellationToken)
    {
        var settings = (await ReplicationDetailsAsync(vmId, cancellationToken).ConfigureAwait(false)).Settings;
        settings = settings with { ReplicaServer = settings.PrimaryServer };
        if (settings.Authentication == ReplicationAuthentication.Certificate)
        {
            var (host, _) = await ReplicaServerSettingsAsync(cancellationToken).ConfigureAwait(false);
            settings = settings with { CertificateThumbprint = host.CertThumbprint };
        }

        var xml = await ReplicationSettingsXmlAsync(
            vmId, ReplicationLink.Primary, settings, ReplicationWizardKind.Reverse, cancellationToken).ConfigureAwait(false);
        await ReplicationCallAsync(vmId, "ReverseReplicationRelationship", [("ReplicationSettingData", xml)], cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Whether the virtual machine runs on <paramref name="host"/>; false when that cannot be found out.</summary>
    private async Task<bool> IsRunningOnAsync(string host, string vmId, CancellationToken cancellationToken)
    {
        if (host.Length == 0)
        {
            return false;
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(PeerCheckTimeout);
        try
        {
            var peer = await ConnectAsync(_config.ForHost(host), timeout.Token).ConfigureAwait(false);
            await using (peer.ConfigureAwait(false))
            {
                return await peer.VmStateAsync(vmId, timeout.Token).ConfigureAwait(false) != VmState.Off;
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.Debug("Cannot read the state of the primary virtual machine", e);
            return false;
        }
    }

    private async Task<VmState> VmStateAsync(string vmId, CancellationToken cancellationToken) =>
        StateOf(await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false));

    private async Task TurnOffIfNeededAsync(string vmId, CancellationToken cancellationToken)
    {
        if (await VmStateAsync(vmId, cancellationToken).ConfigureAwait(false) != VmState.Off)
        {
            await VmPowerActionAsync(vmId, VirtualMachineAction.TurnOff, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Call a method of the replication service about a virtual machine.</summary>
    private async Task ReplicationCallAsync(
        string vmId, string method, IReadOnlyList<(string Name, object? Value)> arguments, CancellationToken cancellationToken)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, method, [("ComputerSystem", vm.Path), .. arguments], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>As <see cref="ReplicationCallAsync"/>, for what copies whole disks: it goes on after this returns.</summary>
    private async Task StartReplicationJobAsync(
        string vmId, string method, IReadOnlyList<(string Name, object? Value)> arguments, CancellationToken cancellationToken)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        await StartJobAsync(service, method, [("ComputerSystem", vm.Path), .. arguments], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The instances of a replication class that belong to a virtual machine: one per link.</summary>
    private Task<List<WmiRow>> ReplicationRowsAsync(string className, string vmId, CancellationToken cancellationToken) =>
        QueryAsync($"SELECT * FROM {className} WHERE InstanceID LIKE 'Microsoft:{vmId}%'", cancellationToken);

    private async Task<WmiRow> ReplicationRowAsync(
        string className, string vmId, ReplicationLink link, CancellationToken cancellationToken)
    {
        var id = vmId.ToUpperInvariant();
        var rows = await ReplicationRowsAsync(className, id, cancellationToken).ConfigureAwait(false);
        return rows.FirstOrDefault(row => row.Text("InstanceID").EndsWith(link.InstanceSuffix(), StringComparison.Ordinal))
            ?? throw HvException.NotFound(className, id);
    }

    private async Task<string> RelationshipXmlAsync(string vmId, ReplicationLink link, CancellationToken cancellationToken)
    {
        var row = await ReplicationRowAsync("Msvm_ReplicationRelationship", vmId, link, cancellationToken).ConfigureAwait(false);
        return await _wmi.ToCimXmlAsync(row, [], cancellationToken).ConfigureAwait(false);
    }

    private async Task<string> ReplicationSettingsXmlAsync(
        string vmId,
        ReplicationLink link,
        ReplicationSettings settings,
        ReplicationWizardKind kind,
        CancellationToken cancellationToken)
    {
        WmiRow current;
        try
        {
            current = await ReplicationRowAsync("Msvm_ReplicationSettingData", vmId, link, cancellationToken).ConfigureAwait(false);
        }
        catch (HvException e) when (e.Kind == HvErrorKind.NotFound && link == ReplicationLink.Extended)
        {
            // The settings of the extended link appear with the link: those of the other one are the closest there is.
            current = await ReplicationRowAsync("Msvm_ReplicationSettingData", vmId, ReplicationLink.Primary, cancellationToken)
                .ConfigureAwait(false);
        }

        static string Interval(ushort minutes) => Format.FormatDmtfIntervalSeconds(minutes * 60u);

        var changes = new List<(string Name, object? Value)>
        {
            ("RecoveryConnectionPoint", settings.ReplicaServer.Trim()),
            ("RecoveryServerPortNumber", settings.ReplicaPort),
            ("AuthenticationType", settings.Authentication.Code()),
            (
                "CertificateThumbPrint",
                settings.Authentication == ReplicationAuthentication.Certificate ? settings.CertificateThumbprint.Trim() : ""
            ),
            ("BypassProxyServer", settings.BypassProxy),
            ("CompressionEnabled", settings.Compression),
            ("ReplicationInterval", settings.IntervalSecs),
            ("RecoveryHistory", settings.RecoveryHistory),
            ("ApplicationConsistentSnapshotInterval", settings.AppConsistentIntervalHours),
            ("IncludedDisks", settings.IncludedDisks.ToArray()),
            ("AutoResynchronizeEnabled", settings.AutoResynchronize),
            ("AutoResynchronizeIntervalStart", Interval(settings.AutoResynchronizeStartMins)),
            ("AutoResynchronizeIntervalEnd", Interval(settings.AutoResynchronizeEndMins)),
            ("ReplicateHostKvpItems", settings.ReplicateHostKvp),
        };
        if (kind == ReplicationWizardKind.Enable && link == ReplicationLink.Primary)
        {
            changes.Add(("EnableWriteOrderPreservationAcrossDisks", settings.IncludedDisks.Count > 1));
        }

        return await _wmi.ToCimXmlAsync(current, changes, cancellationToken).ConfigureAwait(false);
    }

    // ---------------------------------------------------------------------
    // Replica server configuration
    // ---------------------------------------------------------------------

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

    private static List<(string Name, object? Value)> SnapshotArgument(string? recoveryPoint) =>
        recoveryPoint is null ? [] : [("SnapshotSettingData", recoveryPoint)];

    private static ReplicationState LinkState(VmReplicationInfo info, ReplicationLink link) =>
        link == ReplicationLink.Primary ? info.Relationship.State : info.Extended?.State ?? ReplicationState.Disabled;

    private static VmReplicationInfo WithRelationship(VmReplicationInfo info, ReplicationRelationship relationship) =>
        relationship.Link == ReplicationLink.Primary ? info with { Relationship = relationship } : info with { Extended = relationship };

    /// <summary>The identifier of a virtual machine as WMI writes it (its <c>Name</c>).</summary>
    private static string VmIdOf(VirtualMachine vm) => NonEmpty(vm.Row.Text("Name"), vm.Id.ToString().ToUpperInvariant());

    internal static ReplicationLink LinkOfInstance(string instanceId) =>
        instanceId.EndsWith(ReplicationLink.Extended.InstanceSuffix(), StringComparison.Ordinal)
            ? ReplicationLink.Extended
            : ReplicationLink.Primary;

    /// <summary>The virtual machine of an <c>InstanceID</c> such as <c>Microsoft:&lt;GUID&gt;\HVR\0</c>.</summary>
    internal static string? InstanceVmId(string instanceId)
    {
        const string Prefix = "Microsoft:";
        if (!instanceId.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return null;
        }

        return instanceId[Prefix.Length..].Split('\\')[0].ToUpperInvariant();
    }

    /// <summary>The <c>Name</c> key of a path to an <c>Msvm_ComputerSystem</c>.</summary>
    internal static string? SystemIdOfPath(string path)
    {
        const string Key = "Name=\"";
        var start = path.LastIndexOf(Key, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        start += Key.Length;
        var end = path.IndexOf('"', start);
        return end < 0 ? null : path[start..end].ToUpperInvariant();
    }

    private static ReplicationRelationship RelationshipFromRow(WmiRow row) => new()
    {
        Link = LinkOfInstance(row.Text("InstanceID")),
        State = ReplicationStates.FromCode(row.Number<ushort>("ReplicationState")),
        Health = ReplicationHealths.FromCode(row.Number<uint>("ReplicationHealth")),
        LastReplicationTime = Format.FormatOptionalDateTime(row.Text("LastReplicationTime")),
        LastApplyTime = Format.FormatOptionalDateTime(row.Text("LastApplyTime")),
        LastAppConsistentTime = Format.FormatOptionalDateTime(row.Text("LastApplicationConsistentReplicationTime")),
        LastKind = ReplicationKinds.FromCode(row.Number<ushort>("LastReplicationType")),
        FailedOverKind = ReplicationKinds.FromCode(row.Number<ushort>("FailedOverReplicationType")),
    };

    private static ReplicationSettings SettingsFromRow(WmiRow row)
    {
        ushort Minutes(string name) => Format.ParseWmiIntervalSeconds(row.Text(name)) / 60 is var minutes && minutes <= ushort.MaxValue
            ? (ushort)minutes
            : (ushort)0;

        var authentication = ReplicationAuthentications.FromCode(row.Number<ushort>("AuthenticationType"));
        var port = row.Number<ushort>("RecoveryServerPortNumber");
        var interval = row.Number<ushort>("ReplicationInterval");
        return new ReplicationSettings
        {
            Link = LinkOfInstance(row.Text("InstanceID")),
            PrimaryServer = row.Text("PrimaryConnectionPoint"),
            PrimaryHost = row.Text("PrimaryHostSystem"),
            ReplicaServer = row.Text("RecoveryConnectionPoint"),
            ReplicaHost = row.Text("RecoveryHostSystem"),
            ReplicaPort = port == 0 ? authentication.DefaultPort() : port,
            Authentication = authentication,
            CertificateThumbprint = row.Text("CertificateThumbPrint"),
            BypassProxy = RowBool(row, "BypassProxyServer"),
            Compression = RowBool(row, "CompressionEnabled"),
            IntervalSecs = interval == 0 ? (ushort)300 : interval,
            RecoveryHistory = row.Number<ushort>("RecoveryHistory"),
            AppConsistentIntervalHours = row.Number<ushort>("ApplicationConsistentSnapshotInterval"),
            IncludedDisks = ArrayStrings(row, "IncludedDisks"),
            AutoResynchronize = RowBool(row, "AutoResynchronizeEnabled"),
            AutoResynchronizeStartMins = Minutes("AutoResynchronizeIntervalStart"),
            AutoResynchronizeEndMins = Minutes("AutoResynchronizeIntervalEnd"),
            ReplicateHostKvp = RowBool(row, "ReplicateHostKvpItems"),
        };
    }

    internal static ReplicationStatistics ParseStatistics(string xml)
    {
        uint Count(string name) => ExtractCimXmlU64(xml, name) is { } value && value <= uint.MaxValue ? (uint)value : 0;

        // The size and the latency are totals for the period.
        ulong Average(string name)
        {
            var successful = ExtractCimXmlU64(xml, "ReplicationSuccessCount") ?? 0;
            var total = ExtractCimXmlU64(xml, name) ?? 0;
            return successful == 0 ? 0 : total / successful;
        }

        string Time(string name) => Format.FormatOptionalDateTime(ExtractCimXmlProp(xml, name) ?? "");

        var averageLatency = Average("ReplicationLatency");
        return new ReplicationStatistics
        {
            StartTime = Time("StartStatisticTime"),
            EndTime = Time("EndStatisticTime"),
            Successful = Count("ReplicationSuccessCount"),
            Missed = Count("ReplicationMissCount"),
            Failed = Count("ReplicationFailureCount"),
            NetworkFailures = Count("NetworkFailureCount"),
            AppConsistentFailures = Count("ApplicationConsistentSnapshotFailureCount"),
            AverageSizeBytes = Average("ReplicationSize"),
            MaxSizeBytes = ExtractCimXmlU64(xml, "MaxReplicationSize") ?? 0,
            PendingSizeBytes = ExtractCimXmlU64(xml, "PendingReplicationSize") ?? 0,
            AverageLatencySecs = averageLatency <= uint.MaxValue ? (uint)averageLatency : uint.MaxValue,
            MaxLatencySecs = Count("MaxReplicationLatency"),
            LastTestFailoverTime = Time("LastTestFailoverTime"),
        };
    }

    /// <summary>A certificate as <c>GetSystemCertificates</c> gives it (DER in base64), if it can authenticate a client and a server.</summary>
    internal static HostCertificate? ParseCertificate(string encoded)
    {
        const string AnyExtendedKeyUsage = "2.5.29.37.0";
        const string ServerAuth = "1.3.6.1.5.5.7.3.1";
        const string ClientAuth = "1.3.6.1.5.5.7.3.2";

        if (DecodeBase64(encoded) is not { } der)
        {
            return null;
        }

        X509Certificate2 cert;
        try
        {
            cert = X509CertificateLoader.LoadCertificate(der);
        }
        catch (CryptographicException e)
        {
            Log.Warn("Cannot read a certificate of the host", e);
            return null;
        }

        using (cert)
        {
            var usages = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault()?.EnhancedKeyUsages;
            if (usages is not null)
            {
                var oids = usages.Cast<Oid>().Select(oid => oid.Value).ToList();
                bool Allows(string oid) => oids.Contains(oid);
                if (!Allows(AnyExtendedKeyUsage) && !(Allows(ClientAuth) && Allows(ServerAuth)))
                {
                    return null;
                }
            }

            return new HostCertificate
            {
                Thumbprint = cert.Thumbprint,
                Subject = cert.SubjectName.Name,
                Issuer = cert.IssuerName.Name,
                NotAfter = cert.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            };
        }
    }

    private static byte[]? DecodeBase64(string text)
    {
        var compact = string.Concat(text.Where(c => !char.IsWhiteSpace(c)));
        try
        {
            return Convert.FromBase64String(compact);
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
