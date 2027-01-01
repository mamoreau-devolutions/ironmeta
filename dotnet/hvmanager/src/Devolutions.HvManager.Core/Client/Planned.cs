using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

// Planned virtual machines: those of an import or a move that the host does not run yet. The Rust client/planned.rs.
public sealed partial class HyperVClient
{
    private const string PlannedSystem = "Microsoft:Hyper-V:System:Planned";
    private const string MissingCheckpoint = "Microsoft:Hyper-V:Snapshot:Missing";
    private const string PlannedSnapshotService = "Msvm_VirtualSystemSnapshotService";
    private const string CollectionService = "Msvm_CollectionManagementService";

    /// <summary><c>RequestedState</c> of a virtual machine that is turned off.</summary>
    private const ushort TurnOff = 3;

    private const uint MaxWeight = 10_000;
    private const ulong FullProcessor = 100_000;

    /// <summary>The settings of a planned virtual machine, then those of its checkpoints.</summary>
    internal async Task<List<WmiRow>> PlannedSettingsAsync(string vmId, CancellationToken cancellationToken)
    {
        var rows = await QueryAsync(
            $"SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{vmId}' AND VirtualSystemType<>'{RealizedSystem}'",
            cancellationToken).ConfigureAwait(false);
        rows = [.. rows.OrderBy(row => row.Text("VirtualSystemType") != PlannedSystem)];
        return rows.Count > 0 && rows[0].Text("VirtualSystemType") == PlannedSystem
            ? rows
            : throw HvException.NotFound("Planned virtual machine", vmId);
    }

    private async Task<string?> PlannedSystemAsync(string vmId, CancellationToken cancellationToken)
    {
        var rows = await QueryAsync($"SELECT * FROM Msvm_PlannedComputerSystem WHERE Name='{vmId}'", cancellationToken)
            .ConfigureAwait(false);
        return rows.Count > 0 ? RowPath(rows[0]) : null;
    }

    private async Task<string> RequirePlannedAsync(string vmId, CancellationToken cancellationToken) =>
        await PlannedSystemAsync(vmId, cancellationToken).ConfigureAwait(false)
            ?? throw HvException.NotFound("Planned virtual machine", vmId);

    public async Task<PlannedVm> PlannedVmAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var settings = await PlannedSettingsAsync(vmId, cancellationToken).ConfigureAwait(false);
        var name = "";
        var folders = new VmFolders();
        var missing = new List<string>();
        var hasDisks = false;
        foreach (var row in settings)
        {
            switch (row.Text("VirtualSystemType"))
            {
                case PlannedSystem:
                    name = row.Text("ElementName");
                    folders = FoldersOf(row);
                    break;
                case MissingCheckpoint:
                    missing.Add(row.Text("ElementName"));
                    break;
            }

            hasDisks |= await HasDisksAsync(row.Text("InstanceID"), cancellationToken).ConfigureAwait(false);
        }

        return new PlannedVm
        {
            Id = vmId.ToUpperInvariant(),
            Name = name,
            Folders = folders,
            MissingCheckpoints = missing,
            HasDisks = hasDisks,
        };
    }

    private async Task<bool> HasDisksAsync(string instance, CancellationToken cancellationToken)
    {
        var query =
            $"SELECT InstanceID FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE '{instance}%' AND ResourceSubType='Microsoft:Hyper-V:Virtual Hard Disk'";
        return (await QueryAsync(query, cancellationToken).ConfigureAwait(false)).Count != 0;
    }

    /// <summary>Drop a planned virtual machine. Its files are left alone; there may be no such virtual machine.</summary>
    public async Task DiscardPlannedVmAsync(string vmId, CancellationToken cancellationToken = default)
    {
        if (await PlannedSystemAsync(vmId, cancellationToken).ConfigureAwait(false) is { } system)
        {
            var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
            await RunJobAsync(service, "DestroySystem", [("AffectedSystem", system)], cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task SetPlannedFoldersAsync(string vmId, VmFolders folders, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folders);
        if (folders.Problem() is { } problem)
        {
            throw HvException.InvalidInput(problem);
        }

        var settings = await PlannedSettingsAsync(vmId, cancellationToken).ConfigureAwait(false);
        if (settings.Count == 0 || FoldersOf(settings[0]) == folders)
        {
            return;
        }

        var path = RowPath(settings[0]);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await ModifySystemAsync(service, path, FolderChanges(folders), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Look for the missing checkpoints in a folder.</summary>
    public async Task ImportCheckpointsAsync(string vmId, string folder, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folder);
        var system = await RequirePlannedAsync(vmId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(
            service,
            "ImportSnapshotDefinitions",
            [("PlannedSystem", system), ("SnapshotFolder", folder.Trim())],
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Go on without the checkpoints that were not found.</summary>
    public async Task RemoveMissingCheckpointsAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(PlannedSnapshotService, cancellationToken).ConfigureAwait(false);

        // One that was removed can take others along.
        while (await MissingCheckpointAsync(vmId, cancellationToken).ConfigureAwait(false) is { } path)
        {
            await RunJobAsync(service, "DestroySnapshot", [("AffectedSnapshot", path)], cancellationToken).ConfigureAwait(false);
            if (await MissingCheckpointAsync(vmId, cancellationToken).ConfigureAwait(false) == path)
            {
                throw HvException.OperationFailed("DestroySnapshot", 0, "The checkpoint is still there.");
            }
        }
    }

    private async Task<string?> MissingCheckpointAsync(string vmId, CancellationToken cancellationToken)
    {
        var settings = await PlannedSettingsAsync(vmId, cancellationToken).ConfigureAwait(false);
        return settings.FirstOrDefault(row => row.Text("VirtualSystemType") == MissingCheckpoint) is { } row ? RowPath(row) : null;
    }

    /// <summary>What stops the host from running a planned virtual machine, with a proposed answer for each problem.</summary>
    public async Task<(IReadOnlyList<PlannedProblem> Problems, VmSettingsHost Host)> CheckPlannedVmAsync(
        string vmId, CancellationToken cancellationToken = default)
    {
        var host = await VmSettingsHostAsync(cancellationToken).ConfigureAwait(false);
        var system = await RequirePlannedAsync(vmId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var job = await FollowJobAsync(
            service, "ValidatePlannedSystem", [("PlannedSystem", system)], "Checking", Follower.None, cancellationToken)
            .ConfigureAwait(false);
        if (job.Error is { } error && job.Messages.Count == 0)
        {
            throw error;
        }

        var problems = await PlannedProblemsAsync(vmId, job.Messages, host, cancellationToken).ConfigureAwait(false);
        return (problems, host);
    }

    /// <summary>One problem for each device that the messages of a check are about.</summary>
    internal async Task<List<PlannedProblem>> PlannedProblemsAsync(
        string vmId, IReadOnlyList<JobMessage> messages, VmSettingsHost host, CancellationToken cancellationToken)
    {
        var settings = await PlannedSettingsAsync(vmId, cancellationToken).ConfigureAwait(false);
        var groups = new List<(ProblemKind Kind, string Source, List<JobMessage> Messages)>();
        foreach (var message in messages)
        {
            var kind = ProblemKinds.FromMessage(message.Id);
            var index = groups.FindIndex(group => group.Kind == kind && group.Source == message.Source);
            if (index >= 0)
            {
                groups[index].Messages.Add(message);
            }
            else
            {
                groups.Add((kind, message.Source, [message]));
            }
        }

        var problems = new List<PlannedProblem>();
        foreach (var (kind, source, group) in groups)
        {
            // The device can be gone, or never have been one.
            var device = source.Length == 0 ? null : await TryGetAsync(source, cancellationToken).ConfigureAwait(false);
            var owner = OwnerOf(settings, device, source);
            problems.Add(new PlannedProblem
            {
                Source = source,
                Owner = owner?.Text("ElementName") ?? "",
                Messages = [.. group.Select(message => message.Text)],
                Fix = ProposeFix(kind, device, owner, group, host),
            });
        }

        return problems;
    }

    /// <summary>Carry out the answers to the problems.</summary>
    public async Task FixPlannedVmAsync(
        string vmId, IReadOnlyList<PlannedProblem> problems, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(problems);
        foreach (var problem in problems)
        {
            await FixProblemAsync(vmId, problem, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task FixProblemAsync(string vmId, PlannedProblem problem, CancellationToken cancellationToken)
    {
        var source = problem.Source;
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        switch (problem.Fix)
        {
            case Fix.DiscardSavedState { IsAccepted: var isAccepted }:
                if (!isAccepted)
                {
                    throw HvException.InvalidInput("The saved state is not discarded.");
                }

                await DiscardStateOfAsync(vmId, source, cancellationToken).ConfigureAwait(false);
                break;
            case Fix.Checkpoints { Removes: true }:
                await RemoveMissingCheckpointsAsync(vmId, cancellationToken).ConfigureAwait(false);
                break;
            case Fix.Checkpoints checkpoints:
                await ImportCheckpointsAsync(vmId, checkpoints.Folder, cancellationToken).ConfigureAwait(false);
                break;
            case Fix.Disk { Removes: true } or Fix.FibreChannel { Removes: true }:
                {
                    await DiscardStateOfAsync(vmId, source, cancellationToken).ConfigureAwait(false);
                    var row = await _wmi.GetAsync(source, cancellationToken).ConfigureAwait(false);
                    var drive = ParentPath(row);
                    await RemoveResourceSettingsAsync(service, [RowPath(row)], cancellationToken).ConfigureAwait(false);

                    // The drive or adapter that held it is of no use without it.
                    if (drive is not null)
                    {
                        await RemoveResourceSettingsAsync(service, [drive], cancellationToken).ConfigureAwait(false);
                    }

                    break;
                }

            case Fix.Disk disk:
                await ModifyDeviceAsync(
                    service, source, [("HostResource", StringArray(disk.File)), ("PoolID", disk.Pool)], cancellationToken)
                    .ConfigureAwait(false);
                break;
            case Fix.FibreChannel fibreChannel:
                await DiscardStateOfAsync(vmId, source, cancellationToken).ConfigureAwait(false);
                await ModifyDeviceAsync(service, source, [("PoolID", fibreChannel.Pool)], cancellationToken).ConfigureAwait(false);
                break;
            case Fix.Processors processors:
                {
                    await DiscardStateOfAsync(vmId, source, cancellationToken).ConfigureAwait(false);
                    var row = await _wmi.GetAsync(source, cancellationToken).ConfigureAwait(false);
                    var limit = row.Number<ulong>("Limit");
                    limit = Math.Min(limit == 0 ? FullProcessor : limit, FullProcessor);
                    await ModifyDeviceAsync(
                        service,
                        source,
                        [
                            ("VirtualQuantity", (ulong)processors.Count),
                            ("PoolID", processors.Pool),
                            ("Limit", limit),
                            ("Reservation", Math.Min(row.Number<ulong>("Reservation"), limit)),
                            ("Weight", Math.Clamp(row.Number<uint>("Weight"), 1, MaxWeight)),
                        ],
                        cancellationToken).ConfigureAwait(false);
                    break;
                }

            case Fix.Memory memory:
                await DiscardStateOfAsync(vmId, source, cancellationToken).ConfigureAwait(false);
                await FixMemoryAsync(service, vmId, source, memory.Settings, memory.Pool, cancellationToken).ConfigureAwait(false);
                break;
            case Fix.Network network:
                {
                    var @switch = network.Switch.Length == 0
                        ? ""
                        : await SwitchPathAsync(network.Switch, cancellationToken).ConfigureAwait(false);
                    var isConnected = @switch.Length != 0 || network.Pool.Length != 0;
                    await ModifyDeviceAsync(
                        service,
                        source,
                        [
                            ("HostResource", StringArray(@switch)),
                            ("PoolID", network.Pool),
                            ("EnabledState", isConnected ? Enabled : Disabled),
                        ],
                        cancellationToken).ConfigureAwait(false);
                    break;
                }

            case Fix.Folders folders:
                await SetPlannedFoldersAsync(vmId, folders.Value, cancellationToken).ConfigureAwait(false);
                break;
            case Fix.Groups groups:
                {
                    var system = await RequirePlannedAsync(vmId, cancellationToken).ConfigureAwait(false);
                    var collections = await SingletonServiceAsync(CollectionService, cancellationToken).ConfigureAwait(false);
                    foreach (var id in groups.Ids)
                    {
                        await RunJobAsync(
                            collections, "RemoveMemberById", [("CollectionId", id), ("Member", system)], cancellationToken)
                            .ConfigureAwait(false);
                    }

                    break;
                }

            default:
                throw HvException.InvalidInput(string.Join(' ', problem.Messages));
        }
    }

    private async Task FixMemoryAsync(
        string service, string vmId, string source, MemorySettings settings, string pool, CancellationToken cancellationToken)
    {
        if (settings.IsDynamic)
        {
            // Dynamic memory and a virtual NUMA topology exclude each other.
            var systems = await PlannedSettingsAsync(vmId, cancellationToken).ConfigureAwait(false);
            var device = await _wmi.GetAsync(source, cancellationToken).ConfigureAwait(false);
            if (OwnerOf(systems, device, source) is { } system && RowBool(system, "VirtualNumaEnabled"))
            {
                await ModifySystemAsync(service, RowPath(system), [("VirtualNumaEnabled", false)], cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        // Without dynamic memory there is only one quantity.
        var (minimum, maximum) = settings.IsDynamic
            ? (settings.MinimumMb, settings.MaximumMb)
            : (settings.StartupMb, settings.StartupMb);
        await ModifyDeviceAsync(
            service,
            source,
            [
                ("DynamicMemoryEnabled", settings.IsDynamic),
                ("VirtualQuantity", settings.StartupMb),
                ("Reservation", minimum),
                ("Limit", maximum),
                ("TargetMemoryBuffer", settings.BufferPercent),
                ("Weight", Math.Min(settings.Weight, MaxWeight)),
                ("PoolID", pool),
            ],
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Discard the saved state, if there is one, of the virtual machine or checkpoint that <paramref name="source"/> is a part of.</summary>
    private async Task DiscardStateOfAsync(string vmId, string source, CancellationToken cancellationToken)
    {
        var settings = await PlannedSettingsAsync(vmId, cancellationToken).ConfigureAwait(false);
        var device = await TryGetAsync(source, cancellationToken).ConfigureAwait(false);
        if (OwnerOf(settings, device, source) is not { } owner || !RowBool(owner, "IsSaved"))
        {
            return;
        }

        if (owner.Text("VirtualSystemType") == PlannedSystem)
        {
            var system = await RequirePlannedAsync(vmId, cancellationToken).ConfigureAwait(false);
            await RunJobAsync(system, "RequestStateChange", [("RequestedState", TurnOff)], cancellationToken).ConfigureAwait(false);
        }
        else
        {
            var service = await SingletonServiceAsync(PlannedSnapshotService, cancellationToken).ConfigureAwait(false);
            await RunJobAsync(service, "ClearSnapshotState", [("SnapshotSettingData", RowPath(owner))], cancellationToken)
                .ConfigureAwait(false);
        }
    }

    /// <summary>Make a planned virtual machine a real one.</summary>
    internal async Task RealizePlannedVmAsync(string vmId, Follower follower, CancellationToken cancellationToken)
    {
        var system = await RequirePlannedAsync(vmId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var job = await FollowJobAsync(
            service, "RealizePlannedSystem", [("PlannedSystem", system)], "Importing the virtual machine", follower, cancellationToken)
            .ConfigureAwait(false);
        job.IntoResult();
    }

    /// <summary>Delete the files of a saved state that was discarded, which older hosts leave in the folder of the virtual machine.</summary>
    public async Task DeleteSavedStateFilesAsync(string vmId, string folder, CancellationToken cancellationToken = default)
    {
        folder = HostPaths.HostJoin(HostPaths.HostJoin(folder, ImportConstants.DefinitionsFolder), vmId);
        foreach (var extension in (string[])["bin", "vsv"])
        {
            var file = HostPaths.HostJoin(folder, $"{vmId}.{extension}");
            try
            {
                if (await FileExistsAsync(file, cancellationToken).ConfigureAwait(false))
                {
                    await DeleteHostFileAsync(file, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                Log.Warn($"Cannot delete a file of the saved state: {file}", e);
            }
        }
    }

    /// <summary>An instance, or null when it cannot be read.</summary>
    private async Task<WmiRow?> TryGetAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            return await _wmi.GetAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return null;
        }
    }

    /// <summary>The settings that a device belongs to; those of the virtual machine when nothing tells.</summary>
    private static WmiRow? OwnerOf(IReadOnlyList<WmiRow> settings, WmiRow? device, string source)
    {
        var instance = device?.Text("InstanceID") ?? source;
        return settings.FirstOrDefault(row =>
        {
            var id = row.Text("InstanceID");
            return id.Length != 0 && instance.Contains(id, StringComparison.OrdinalIgnoreCase);
        }) ?? settings.FirstOrDefault();
    }

    private static VmFolders FoldersOf(WmiRow system) => new()
    {
        Configuration = system.Text("ConfigurationDataRoot"),
        Checkpoints = system.Text("SnapshotDataRoot"),
        SmartPaging = system.Text("SwapFileDataRoot"),
    };

    internal static List<(string Name, object? Value)> FolderChanges(VmFolders folders) =>
    [
        ("ConfigurationDataRoot", folders.Configuration.Trim()),
        ("SnapshotDataRoot", folders.Checkpoints.Trim()),
        ("SwapFileDataRoot", folders.SmartPaging.Trim()),
    ];

    private static string? ParentPath(WmiRow row) => ParentInstanceId(row).Length != 0 ? row.Text("Parent") : null;

    private static Fix ProposeFix(
        ProblemKind kind, WmiRow? device, WmiRow? owner, IReadOnlyList<JobMessage> messages, VmSettingsHost host)
    {
        // Where the message about a group has the identifier of the group.
        const int groupArgument = 3;

        switch (kind)
        {
            case ProblemKind.SavedState:
                return new Fix.DiscardSavedState(false);
            case ProblemKind.Checkpoints:
                return new Fix.Checkpoints("", false);
            case ProblemKind.Disk when device is not null:
                return new Fix.Disk(FirstStringInArray(device, "HostResource") ?? "", "", false);
            case ProblemKind.Processors when device is not null:
                return new Fix.Processors(
                    Math.Clamp(device.Number<uint>("VirtualQuantity"), 1, Math.Max(host.LogicalProcessors, 1)), "");
            case ProblemKind.Memory when device is not null:
                {
                    var (least, most) = host.MemoryRangeMb;

                    // Hyper-V wants an even number of megabytes.
                    ulong Fit(ulong megabytes) => Math.Clamp(megabytes & ~1UL, Math.Min(least, most), Math.Max(most, least));
                    var startupMb = Fit(device.Number<ulong>("VirtualQuantity"));
                    var settings = new MemorySettings
                    {
                        Path = "",
                        IsDynamic = RowBool(device, "DynamicMemoryEnabled"),
                        StartupMb = startupMb,
                        MinimumMb = Math.Min(Fit(device.Number<ulong>("Reservation")), startupMb),
                        MaximumMb = Math.Max(Fit(device.Number<ulong>("Limit")), startupMb),
                        BufferPercent = Math.Min(device.Number<uint>("TargetMemoryBuffer"), host.MaxBufferPercent),
                        Weight = device.Number<uint>("Weight"),
                    };
                    return new Fix.Memory(settings, "");
                }

            case ProblemKind.Network when device is not null:
                return new Fix.Network("", "");
            case ProblemKind.FibreChannel when device is not null:
                return new Fix.FibreChannel("", false);
            case ProblemKind.Folders:
                return new Fix.Folders(owner is null ? new VmFolders() : FoldersOf(owner));
            case ProblemKind.Groups:
                return new Fix.Groups(
                    [.. messages.Where(message => message.Arguments.Count > groupArgument).Select(message => message.Arguments[groupArgument])],
                    false);
            default:
                return new Fix.None();
        }
    }
}
