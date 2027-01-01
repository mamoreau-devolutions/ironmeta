using System.Globalization;
using System.Net;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

// The list of virtual machines, what changes their state, and their checkpoints: the Rust client/machines.rs.
public sealed partial class HyperVClient
{
    private const string SnapshotService = "Msvm_VirtualSystemSnapshotService";
    private const string SnapshotType = "Microsoft:Hyper-V:Snapshot:";

    /// <summary>The settings that the host gives to new virtual machines.</summary>
    private const string DefaultSettings = @"Microsoft:Definition\VirtualSystem\Default";

    /// <summary><c>SnapshotType</c> of the checkpoint that is taken at a start.</summary>
    private const ushort AutomaticSnapshot = 34818;

    /// <summary>How long a guest may take to shut down, with the updates that it installs, before nobody waits for it anymore.</summary>
    private static readonly TimeSpan ShutdownLimit = TimeSpan.FromMinutes(30);

    /// <summary>Retrieve summary rows for all virtual machines on this host.</summary>
    public async Task<IReadOnlyList<VmSummary>> ListVmsAsync(CancellationToken cancellationToken = default)
    {
        var hyperv = new HyperVManager(_wmi);
        var summaries = await hyperv.GetSummariesAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyDictionary<Guid, IReadOnlyList<IPAddress>> addresses;
        try
        {
            addresses = await hyperv.GetAddressesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            addresses = new Dictionary<Guid, IReadOnlyList<IPAddress>>();
        }

        var (defaultVersion, facts) = await VmFactsAsync(cancellationToken).ConfigureAwait(false);
        var production = await ProductionCheckpointGuestsAsync(cancellationToken).ConfigureAwait(false);

        // The list is worth showing without these.
        Dictionary<string, VmReplicationInfo> replications;
        try
        {
            replications = await ReplicationSummariesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.Warn("Cannot read the replication states", e);
            replications = [];
        }

        Dictionary<string, SessionFacts> sessions;
        try
        {
            sessions = await SessionFactsAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.Warn("Cannot read which virtual machines take enhanced sessions", e);
            sessions = [];
        }

        Dictionary<string, VmTask> tasks;
        try
        {
            tasks = await VmTasksAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.Warn("Cannot read the operations that run", e);
            tasks = [];
        }

        var list = new List<VmSummary>(summaries.Count);
        foreach (var summary in summaries)
        {
            var id = summary.Id.ToString("D").ToUpperInvariant();
            var of = facts.GetValueOrDefault(id) ?? new VmFacts();
            var session = sessions.GetValueOrDefault(id);
            var state = VmStates.FromCim(unchecked((ushort)summary.State));
            var status = summary.Status.Select(code => unchecked((ushort)code)).ToList();
            var vm = new VmSummary
            {
                Id = id,
                Name = summary.Name,
                State = state,
                ProcessorCount = (ushort)Math.Clamp(summary.Processors, 0, ushort.MaxValue),
                CpuUsage = (ushort)Math.Clamp(summary.ProcessorLoad, 0, ushort.MaxValue),
                AssignedMemoryMb = (ulong)Math.Max(summary.Memory, 0),
                Uptime = summary.Uptime,
                GuestOs = summary.System,
                IpAddresses = addresses.GetValueOrDefault(summary.Id) ?? [],
                CreationTime = Format.FormatDmtfDateTime(summary.Row.Text("CreationTime")),
                Heartbeat = HeartbeatLabel(summary.Row.Number<ushort>("Heartbeat")),
                Generation = of.Generation,
                IsUpgradable = IsOlder(of.Version, defaultVersion),
                ConfigurationVersion = of.Version,
                Notes = of.Notes,
                CheckpointCount = of.Checkpoints.Count,
                CurrentCheckpoint = of.Checkpoints.FirstOrDefault(c => c.Id == of.Parent),
                CheckpointPolicy = of.CheckpointPolicy,
                HasAutomaticCheckpoints = of.HasAutomaticCheckpoints,
                CanMakeProductionCheckpoint = state.IsOff() || (state.IsRunning() && production.Contains(id)),
                HasSavedState = state.IsSaved() || of.HasSavedCheckpoint,
                Replication = replications.GetValueOrDefault(id) ?? new VmReplicationInfo(),
                EnhancedSession = session.Enhanced,
                IsShielded = session.IsShielded,
                Task = tasks.GetValueOrDefault(id),
                OperationalStatus = status,
            };
            if (!vm.IsHealthy())
            {
                vm = vm with { Status = StatusText(status, summary.StatusDescriptions) };
            }

            list.Add(vm);
        }

        return [.. list.OrderBy(vm => vm.Name.ToLowerInvariant(), StringComparer.Ordinal)];
    }

    /// <summary>The version that the host gives to new configurations, and the facts by identifier of virtual machine.</summary>
    private async Task<(string DefaultVersion, Dictionary<string, VmFacts> Facts)> VmFactsAsync(
        CancellationToken cancellationToken)
    {
        const string Class = "Msvm_VirtualSystemSettingData";
        const string Properties = "InstanceID, ElementName, VirtualSystemType, VirtualSystemIdentifier, VirtualSystemSubType, "
            + "Version, Notes, Parent, IsSaved, IsAutomaticSnapshot, AutomaticSnapshotsEnabled, UserSnapshotType";

        List<WmiRow> rows;
        try
        {
            rows = await QueryAsync($"SELECT {Properties} FROM {Class}", cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // Older hosts do not have all of them, which is an error.
            rows = await QueryAsync($"SELECT * FROM {Class}", cancellationToken).ConfigureAwait(false);
        }

        var defaultVersion = "";
        var facts = new Dictionary<string, VmFacts>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            if (row.Text("InstanceID").Equals(DefaultSettings, StringComparison.OrdinalIgnoreCase))
            {
                defaultVersion = row.Text("Version");
                continue;
            }

            var id = row.Text("VirtualSystemIdentifier").ToUpperInvariant();
            if (id.Length == 0)
            {
                continue;
            }

            if (!facts.TryGetValue(id, out var ofVm))
            {
                ofVm = new VmFacts();
                facts[id] = ofVm;
            }

            var kind = row.Text("VirtualSystemType");
            if (kind == RealizedSystem)
            {
                ofVm.Generation = ParseGeneration(row.Text("VirtualSystemSubType"));
                ofVm.Version = row.Text("Version");
                ofVm.Notes = Notes(row);
                ofVm.Parent = InstanceId(row.Text("Parent"));
                ofVm.CheckpointPolicy = CheckpointPolicies.FromCim(row.Number<ushort>("UserSnapshotType"));
                ofVm.HasAutomaticCheckpoints = RowBool(row, "AutomaticSnapshotsEnabled");
            }
            else if (kind.StartsWith(SnapshotType, StringComparison.Ordinal)
                && !CheckpointNode.IsReplicaKind(kind[SnapshotType.Length..]))
            {
                ofVm.HasSavedCheckpoint |= RowBool(row, "IsSaved");
                ofVm.Checkpoints.Add(new CurrentCheckpoint
                {
                    Id = row.Text("InstanceID"),
                    Name = row.Text("ElementName"),
                    IsAutomatic = RowBool(row, "IsAutomaticSnapshot"),
                });
            }
        }

        return (defaultVersion, facts);
    }

    /// <summary>The virtual machines that run whose guest can prepare its disks for a production checkpoint.</summary>
    private async Task<HashSet<string>> ProductionCheckpointGuestsAsync(CancellationToken cancellationToken)
    {
        List<WmiRow> rows;
        try
        {
            rows = await QueryAsync("SELECT SystemName, OperationalStatus FROM Msvm_VssComponent", cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.Warn("Cannot read which guests can make production checkpoints", e);
            rows = [];
        }

        return rows.Where(row => FirstCode(row, "OperationalStatus") is 2 or 3)
            .Select(row => row.Text("SystemName").ToUpperInvariant())
            .ToHashSet(StringComparer.Ordinal);
    }

    /// <summary>The first number of an array property; null without one.</summary>
    private static ulong? FirstCode(WmiRow row, string name) =>
        row.TryGetValue(name, out var value) && value is Array { Length: > 0 } items
            ? items.GetValue(0) switch
            {
                byte n => n,
                ushort n => n,
                uint n => n,
                ulong n => n,
                short n when n >= 0 => (ulong)n,
                int n when n >= 0 => (ulong)n,
                long n when n >= 0 => (ulong)n,
                string text when ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n) => n,
                _ => null,
            }
            : null;

    // ---------------------------------------------------------------------
    // State
    // ---------------------------------------------------------------------

    /// <summary>Save, pause, resume or reset a virtual machine.</summary>
    public async Task VmPowerActionAsync(string vmId, VirtualMachineAction action, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        await new HyperVManager(_wmi).RequestAsync(vm, action, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Start a virtual machine. One that takes automatic checkpoints gets one first, in place of the last. With
    /// <paramref name="reverts"/>, one that continues from an automatic checkpoint goes back to it instead.
    /// </summary>
    public async Task VmStartAsync(string vmId, bool reverts, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        if (StateOf(vm).IsOff())
        {
            var settings = await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false);
            var policy = CheckpointPolicies.FromCim(settings.Number<ushort>("UserSnapshotType"));
            if (RowBool(settings, "AutomaticSnapshotsEnabled") && policy != CheckpointPolicy.Disabled)
            {
                await PrepareAutomaticCheckpointAsync(vm, reverts, cancellationToken).ConfigureAwait(false);
            }
        }

        await VmPowerActionAsync(vmId, VirtualMachineAction.Start, cancellationToken).ConfigureAwait(false);
    }

    private async Task PrepareAutomaticCheckpointAsync(VirtualMachine vm, bool reverts, CancellationToken cancellationToken)
    {
        var hyperv = new HyperVManager(_wmi);
        var current = await CurrentCheckpointAsync(vm, cancellationToken).ConfigureAwait(false);
        if (current is not null)
        {
            // The user's own checkpoint does the same.
            if (!current.IsAutomatic)
            {
                return;
            }

            if (reverts)
            {
                await hyperv.ApplyCheckpointAsync(current, null, cancellationToken).ConfigureAwait(false);
                return;
            }

            await hyperv.DeleteCheckpointAsync(current, false, null, cancellationToken).ConfigureAwait(false);
        }

        var service = await SingletonServiceAsync(SnapshotService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(
            service,
            "CreateSnapshot",
            [("AffectedSystem", vm.Path), ("SnapshotSettings", ""), ("SnapshotType", AutomaticSnapshot)],
            cancellationToken).ConfigureAwait(false);
    }

    private async Task<VirtualMachineCheckpoint?> CurrentCheckpointAsync(VirtualMachine vm, CancellationToken cancellationToken)
    {
        var checkpoints = await new HyperVManager(_wmi).GetCheckpointsAsync(vm, cancellationToken).ConfigureAwait(false);
        return checkpoints.FirstOrDefault(checkpoint => checkpoint.IsCurrent);
    }

    /// <summary>The checkpoint that its last start took, which is of no use once it is off.</summary>
    private async Task<VirtualMachineCheckpoint?> AutomaticCheckpointAsync(VirtualMachine vm, CancellationToken cancellationToken)
    {
        var current = await CurrentCheckpointAsync(vm, cancellationToken).ConfigureAwait(false);
        return current is { IsAutomatic: true } ? current : null;
    }

    /// <summary>Cut the power of a virtual machine, and delete the checkpoint that its start took.</summary>
    public async Task VmTurnOffAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var automatic = await AutomaticCheckpointAsync(vm, cancellationToken).ConfigureAwait(false);
        await VmPowerActionAsync(vmId, VirtualMachineAction.TurnOff, cancellationToken).ConfigureAwait(false);
        if (automatic is not null)
        {
            await new HyperVManager(_wmi).DeleteCheckpointAsync(automatic, false, null, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Ask the guest to shut down, wait until it has, and delete the checkpoint that its start took.</summary>
    /// <remarks>
    /// <see cref="HvErrors.IsGuestLocked"/> when it only does it with <paramref name="force"/>, which ends the programs of who is
    /// signed in.
    /// </remarks>
    public async Task VmShutDownAsync(string vmId, bool force, string reason, CancellationToken cancellationToken = default)
    {
        var interval = TimeSpan.FromSeconds(2);

        var hyperv = new HyperVManager(_wmi);
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var automatic = await AutomaticCheckpointAsync(vm, cancellationToken).ConfigureAwait(false);
        await hyperv.ShutDownAsync(vm, force, reason, cancellationToken).ConfigureAwait(false);
        using (var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            limit.CancelAfter(ShutdownLimit);
            try
            {
                while (!StateOf(await RequireVmAsync(vmId, limit.Token).ConfigureAwait(false)).IsOff())
                {
                    await Task.Delay(interval, limit.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // A program or a user can stop a shutdown.
                return;
            }
        }

        if (automatic is not null)
        {
            await hyperv.DeleteCheckpointAsync(automatic, false, null, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Ask the guest to restart. Errors as <see cref="VmShutDownAsync"/>.</summary>
    public async Task VmRestartGuestAsync(string vmId, bool force, string reason, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        await new HyperVManager(_wmi).RestartAsync(vm, force, reason, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Discard a VM's saved state (transitions Saved -> Off).</summary>
    public Task VmDeleteSavedStateAsync(string vmId, CancellationToken cancellationToken = default) =>
        VmPowerActionAsync(vmId, VirtualMachineAction.TurnOff, cancellationToken);

    /// <summary>Permanently delete a virtual machine definition (virtual hard disk files remain on disk).</summary>
    public async Task VmDeleteAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "DestroySystem", [("AffectedSystem", vm.Path)], cancellationToken).ConfigureAwait(false);
    }

    public async Task VmRenameAsync(string vmId, string newName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(newName);
        var name = newName.Trim();
        if (name.Length == 0)
        {
            throw HvException.InvalidInput("Enter a name for the virtual machine.");
        }

        var settings = await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(settings, [("ElementName", name)], cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "ModifySystemSettings", [("SystemSettings", xml)], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Upgrade the configuration to the newest version of the host. Its saved states, which have the format of the old one, are
    /// lost.
    /// </summary>
    public async Task VmUpgradeVersionAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        if (StateOf(vm).IsSaved())
        {
            await VmDeleteSavedStateAsync(vmId, cancellationToken).ConfigureAwait(false);
        }

        var checkpoints = await new HyperVManager(_wmi).GetCheckpointsAsync(vm, cancellationToken).ConfigureAwait(false);
        var saved = checkpoints.Where(checkpoint => RowBool(checkpoint.Row, "IsSaved")).ToList();
        if (saved.Count > 0)
        {
            var snapshots = await SingletonServiceAsync(SnapshotService, cancellationToken).ConfigureAwait(false);
            foreach (var checkpoint in saved)
            {
                await RunJobAsync(snapshots, "ClearSnapshotState", [("SnapshotSettingData", checkpoint.Path)], cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "UpgradeSystemVersion", [("ComputerSystem", vm.Path)], cancellationToken).ConfigureAwait(false);
    }

    // ---------------------------------------------------------------------
    // Checkpoints
    // ---------------------------------------------------------------------

    /// <summary>List checkpoints for a VM in hierarchical tree order.</summary>
    public async Task<IReadOnlyList<CheckpointNode>> ListCheckpointsAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var hyperv = new HyperVManager(_wmi);
        var vm = Guid.TryParse(vmId, out var guid) ? await hyperv.FindMachineAsync(guid, cancellationToken).ConfigureAwait(false) : null;
        if (vm is null)
        {
            return [];
        }

        var checkpoints = await hyperv.GetCheckpointsAsync(vm, cancellationToken).ConfigureAwait(false);
        var nodes = VirtualMachineCheckpoint.Tree([.. checkpoints])
            .Select(item => CheckpointNodeOf(item.Depth, item.Checkpoint))
            .ToList();

        // Each is before its children.
        for (var i = 0; i + 1 < nodes.Count; i++)
        {
            nodes[i] = nodes[i] with { HasChildren = nodes[i + 1].Depth > nodes[i].Depth };
        }

        return nodes;
    }

    /// <summary>Take a checkpoint. Without <paramref name="name"/>, Hyper-V names it.</summary>
    public async Task<(CheckpointNode Checkpoint, CheckpointTaken Taken)> CreateCheckpointAsync(
        string vmId, string? name, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var settings = await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false);
        var policy = CheckpointPolicies.FromCim(settings.Number<ushort>("UserSnapshotType"));
        var taken = CheckpointTaken.Normal;
        if (StateOf(vm).IsRunning())
        {
            var isReady = (await ProductionCheckpointGuestsAsync(cancellationToken).ConfigureAwait(false))
                .Contains(vmId.ToUpperInvariant());
            taken = policy switch
            {
                CheckpointPolicy.ProductionOrStandard when !isReady => CheckpointTaken.StandardInstead,
                CheckpointPolicy.ProductionOrStandard or CheckpointPolicy.ProductionOnly => CheckpointTaken.Production,
                _ => CheckpointTaken.Normal,
            };
        }

        var checkpoint = await new HyperVManager(_wmi).CreateCheckpointAsync(vm, name, null, cancellationToken)
            .ConfigureAwait(false);
        return (CheckpointNodeOf(0, checkpoint) with { IsCurrent = true }, taken);
    }

    /// <summary>
    /// Put a virtual machine back in the state of a checkpoint. One that runs is saved first, and runs again after if the
    /// checkpoint holds the memory of a system that ran. With <paramref name="takesCheckpoint"/>, its present state gets a
    /// checkpoint.
    /// </summary>
    public async Task ApplyCheckpointAsync(
        string vmId, string checkpointId, bool takesCheckpoint, CancellationToken cancellationToken = default)
    {
        var checkpoint = await FindCheckpointAsync(vmId, checkpointId, cancellationToken).ConfigureAwait(false);
        if (takesCheckpoint)
        {
            await CreateCheckpointAsync(vmId, null, cancellationToken).ConfigureAwait(false);
        }

        var was = StateOf(await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false));
        if (!was.IsOff() && !was.IsSaved())
        {
            await VmPowerActionAsync(vmId, VirtualMachineAction.Save, cancellationToken).ConfigureAwait(false);
        }

        await new HyperVManager(_wmi).ApplyCheckpointAsync(checkpoint, null, cancellationToken).ConfigureAwait(false);
        await StartAgainAsync(vmId, was, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Put a virtual machine back in the state of the checkpoint that it continues from. One taken at a start is deleted after
    /// that: the next start takes another.
    /// </summary>
    public async Task RevertToCurrentCheckpointAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var hyperv = new HyperVManager(_wmi);
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var current = await CurrentCheckpointAsync(vm, cancellationToken).ConfigureAwait(false)
            ?? throw HvException.NotFound("Current checkpoint", vmId);
        var was = StateOf(vm);
        if (!was.IsOff())
        {
            await VmPowerActionAsync(vmId, VirtualMachineAction.TurnOff, cancellationToken).ConfigureAwait(false);
        }

        await hyperv.ApplyCheckpointAsync(current, null, cancellationToken).ConfigureAwait(false);
        var isStarted = await StartAgainAsync(vmId, was, cancellationToken).ConfigureAwait(false);
        if (current.IsAutomatic && !isStarted)
        {
            await hyperv.DeleteCheckpointAsync(current, false, null, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Resume a virtual machine that ran before a checkpoint was applied, if it has a saved state to resume.</summary>
    private async Task<bool> StartAgainAsync(string vmId, VmState was, CancellationToken cancellationToken)
    {
        var isSaved = StateOf(await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false)).IsSaved();
        var starts = was.IsRunning() && isSaved;
        if (starts)
        {
            await VmPowerActionAsync(vmId, VirtualMachineAction.Start, cancellationToken).ConfigureAwait(false);
        }

        return starts;
    }

    /// <summary>Delete a checkpoint, optionally deleting its entire child subtree.</summary>
    public async Task DeleteCheckpointAsync(
        string vmId, string checkpointId, bool deleteSubtree, CancellationToken cancellationToken = default)
    {
        var checkpoint = await FindCheckpointAsync(vmId, checkpointId, cancellationToken).ConfigureAwait(false);
        await new HyperVManager(_wmi).DeleteCheckpointAsync(checkpoint, deleteSubtree, null, cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task RenameCheckpointAsync(
        string vmId, string checkpointId, string newName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(newName);
        var name = newName.Trim();
        if (name.Length == 0)
        {
            throw HvException.InvalidInput("Enter a name for the checkpoint.");
        }

        var checkpoint = await FindCheckpointAsync(vmId, checkpointId, cancellationToken).ConfigureAwait(false);
        await new HyperVManager(_wmi).RenameCheckpointAsync(checkpoint, name, null, cancellationToken).ConfigureAwait(false);
    }

    private static CheckpointNode CheckpointNodeOf(int depth, VirtualMachineCheckpoint checkpoint)
    {
        var kind = checkpoint.Row.Text("VirtualSystemType");
        return new CheckpointNode
        {
            Id = checkpoint.Id,
            Path = checkpoint.Path,
            Name = checkpoint.Name,
            ParentId = checkpoint.ParentId,
            Depth = depth,
            IsCurrent = checkpoint.IsCurrent,
            IsAutomatic = checkpoint.IsAutomatic,
            Kind = kind.StartsWith(SnapshotType, StringComparison.Ordinal) ? kind[SnapshotType.Length..] : kind,
            Version = checkpoint.Row.Text("Version"),
            CreationTime = Format.FormatDmtfDateTime(checkpoint.Row.Text("CreationTime")),
            Notes = Notes(checkpoint.Row),
        };
    }

    /// <summary>What is wrong with a virtual machine. The second status says more than the first.</summary>
    internal static string StatusText(IReadOnlyList<ushort> codes, IReadOnlyList<string> descriptions) =>
        descriptions.Take(2).Reverse().FirstOrDefault(text => !string.IsNullOrWhiteSpace(text))
        ?? OperationalStatusLabel(codes.Count > 0 ? codes[0] : (ushort)0);

    /// <summary>Whether a version such as <c>9.0</c> comes before another.</summary>
    internal static bool IsOlder(string version, string other)
    {
        static (uint Major, uint Minor)? Read(string text)
        {
            var trimmed = text.Trim();
            var dot = trimmed.IndexOf('.', StringComparison.Ordinal);
            var (major, minor) = dot < 0 ? (trimmed, "0") : (trimmed[..dot], trimmed[(dot + 1)..]);
            return uint.TryParse(major, NumberStyles.None, CultureInfo.InvariantCulture, out var a)
                && uint.TryParse(minor, NumberStyles.None, CultureInfo.InvariantCulture, out var b)
                ? (a, b)
                : null;
        }

        return (Read(version), Read(other)) is ({ } mine, { } theirs) && mine.CompareTo(theirs) < 0;
    }

    /// <summary>What the list needs of the settings of a virtual machine and of its checkpoints.</summary>
    private sealed class VmFacts
    {
        public byte Generation { get; set; }

        public string Version { get; set; } = "";

        public string Notes { get; set; } = "";

        /// <summary><c>InstanceID</c> of the checkpoint that it continues from.</summary>
        public string Parent { get; set; } = "";

        public CheckpointPolicy CheckpointPolicy { get; set; } = CheckpointPolicies.Default;

        public bool HasAutomaticCheckpoints { get; set; }

        public List<CurrentCheckpoint> Checkpoints { get; } = [];

        public bool HasSavedCheckpoint { get; set; }
    }
}
