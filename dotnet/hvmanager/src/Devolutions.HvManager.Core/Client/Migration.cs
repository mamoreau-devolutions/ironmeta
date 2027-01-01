using System.Net;
using System.Net.Sockets;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

// Moving virtual machines to another host, or their files to other folders, with Msvm_VirtualSystemMigrationService: the
// Rust client/migration.rs.
//
// A move to another host has two parts: the other host prepares a planned virtual machine, whose problems are solved there
// (see Planned.cs), then the virtual machine moves into it.
public sealed partial class HyperVClient
{
    /// <summary><c>MigrationType</c> of <c>Msvm_VirtualSystemMigrationSettingData</c>.</summary>
    private static class MigrationKind
    {
        public const ushort Vm = 32768;
        public const ushort Storage = 32769;
        public const ushort PlannedVm = 32770;
        public const ushort VmAndStorage = 32771;
    }

    /// <summary><c>TransportType</c>.</summary>
    private const ushort TcpTransport = 5;

    private const ushort SmbTransport = 32768;

    /// <summary><c>Win32_OperatingSystem.ProductType</c> of Windows for clients.</summary>
    private const uint ClientProduct = 1;

    /// <summary>The message for a folder of the configuration that the host cannot make.</summary>
    private const uint ConfigurationFolderFailed = 13000;

    /// <summary>What can move of a virtual machine.</summary>
    public async Task<MoveSource> MoveSourceAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var operatingSystems = await QueryInAsync(Cimv2Ns, "SELECT * FROM Win32_OperatingSystem", cancellationToken)
            .ConfigureAwait(false);
        var isClient = operatingSystems.Count > 0 && operatingSystems[0].Number<uint>("ProductType") == ClientProduct;
        var summaries = await new HyperVManager(_wmi).GetSummariesAsync(cancellationToken).ConfigureAwait(false);
        var summary = Guid.TryParse(vmId, out var guid) ? summaries.FirstOrDefault(summary => summary.Id == guid) : null;
        var options = await MigrationSettingsAsync(cancellationToken).ConfigureAwait(false);
        var diskPools = await DiskPoolsAsync(cancellationToken).ConfigureAwait(false);

        var systems = await QueryAsync(
            $"SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{vmId}'", cancellationToken)
            .ConfigureAwait(false);
        systems = [.. systems.OrderBy(row => row.Text("VirtualSystemType") != RealizedSystem)];
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);

        // A disk is under the first machine or checkpoint that has it.
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var items = new List<MoveItem>();
        var disks = new DiskSearch();
        WmiRow? folders = null;
        ulong machineBytes = 0;
        ulong checkpointBytes = 0;
        foreach (var system in systems)
        {
            var isCurrent = system.Text("VirtualSystemType") == RealizedSystem;
            var output = await _wmi.InvokeAsync(service, "GetSizeOfSystemFiles", [("Vssd", RowPath(system))], cancellationToken)
                .ConfigureAwait(false);
            var size = output.Number<ulong>("Size");
            if (isCurrent)
            {
                machineBytes = SaturatingAdd(machineBytes, size);
                folders = system;
            }
            else
            {
                checkpointBytes = SaturatingAdd(checkpointBytes, size);
            }

            await AddDisksAsync(system, isCurrent, items, disks, seen, cancellationToken).ConfigureAwait(false);
        }

        string Folder(string name) => folders?.Text(name) ?? "";
        items.Add(new MoveItem { Kind = MoveItemKind.Configuration, Path = Folder("ConfigurationDataRoot"), SizeBytes = machineBytes });
        items.Add(new MoveItem { Kind = MoveItemKind.Checkpoints, Path = Folder("SnapshotDataRoot"), SizeBytes = checkpointBytes });
        items.Add(new MoveItem { Kind = MoveItemKind.SmartPaging, Path = Folder("SwapFileDataRoot") });

        return new MoveSource
        {
            VmId = vmId.ToUpperInvariant(),
            VmName = vm.Name,
            State = StateOf(vm),
            Items = items,
            HasSharedDisks = disks.HasShared,
            HasProfileDisks = disks.HasProfile,
            IsPaging = summary is not null && RowBool(summary.Row, "SwapFilesInUse"),
            CanMigrate = !isClient,
            IsMigrationEnabled = options.IsEnabled,
            DiskPools = diskPools,
        };
    }

    private async Task AddDisksAsync(
        WmiRow system,
        bool isCurrent,
        List<MoveItem> items,
        DiskSearch search,
        HashSet<string> seen,
        CancellationToken cancellationToken)
    {
        var id = system.Text("InstanceID");
        var disks = await QueryAsync(
            $"SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE '{id}%' AND ResourceSubType='Microsoft:Hyper-V:Virtual Hard Disk'",
            cancellationToken).ConfigureAwait(false);
        var profileDisks = isCurrent && disks.Count != 0
            ? await ProfileDisksAsync(id, cancellationToken).ConfigureAwait(false)
            : [];
        foreach (var disk in disks)
        {
            if (FirstStringInArray(disk, "HostResource") is not { Length: > 0 } path)
            {
                continue;
            }

            if (RowBool(disk, "PersistentReservationsSupported"))
            {
                search.HasShared = true;
                continue;
            }

            if (profileDisks.Contains(ParentInstanceId(disk).ToUpperInvariant()))
            {
                search.HasProfile = true;
                continue;
            }

            // The files between a checkpoint and the disk that it was taken from follow that disk. The ancestors of the disk
            // itself are someone else's files, which only move when asked for.
            var chain = new List<MoveItem>();
            ulong sizeBytes = 0;
            string? owner = null;
            while (seen.Add(path.ToLowerInvariant()))
            {
                VirtualHardDiskInfo info;
                try
                {
                    info = await InspectVhdAsync(path, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    // The disk is missing: what is known of it is its path.
                    owner ??= path;
                    break;
                }

                if (owner is not null)
                {
                    chain.Add(new MoveItem
                    {
                        Kind = MoveItemKind.ParentDisk,
                        Name = HostPaths.HostFileName(path),
                        Path = path,
                        SizeBytes = info.FileSizeBytes,
                    });
                }
                else
                {
                    sizeBytes = SaturatingAdd(sizeBytes, info.FileSizeBytes);
                    if (!IsAutomatic(path))
                    {
                        owner = path;
                    }
                }

                if (info.ParentPath.Length == 0)
                {
                    break;
                }

                path = info.ParentPath;
            }

            if (owner is null)
            {
                continue;
            }

            chain.Reverse();
            items.AddRange(chain);
            items.Add(new MoveItem
            {
                Kind = isCurrent ? MoveItemKind.Disk : MoveItemKind.CheckpointDisk,
                Device = RowPath(disk),
                Name = HostPaths.HostFileName(owner),
                Path = FirstStringInArray(disk, "HostResource") ?? "",
                SizeBytes = sizeBytes,
                Pool = disk.Text("PoolID"),
            });
        }
    }

    /// <summary>
    /// The drives with a user profile of Remote Desktop Services, which marks them in the data that the host gives to the
    /// integration services.
    /// </summary>
    private async Task<HashSet<string>> ProfileDisksAsync(string id, CancellationToken cancellationToken)
    {
        var rows = await QueryAsync(
            $"SELECT * FROM Msvm_KvpExchangeComponentSettingData WHERE InstanceID LIKE '{id}%'", cancellationToken)
            .ConfigureAwait(false);
        List<string> marks =
        [
            .. rows.SelectMany(row => ArrayStrings(row, "HostOnlyItems"))
                .Select(xml => ExtractCimXmlProp(xml, "Name"))
                .OfType<string>(),
        ];
        var marked = new HashSet<string>(StringComparer.Ordinal);
        if (marks.Count == 0)
        {
            return marked;
        }

        var devices = await QueryAsync(
            $"SELECT * FROM Msvm_ResourceAllocationSettingData WHERE InstanceID LIKE '{id}%'", cancellationToken)
            .ConfigureAwait(false);
        IEnumerable<WmiRow> OfKind(string kind) => devices.Where(row => row.Text("ResourceSubType") == kind);
        foreach (var drive in OfKind("Microsoft:Hyper-V:Synthetic Disk Drive"))
        {
            var controller = ParentInstanceId(drive);
            bool IsParent(WmiRow row) => row.Text("InstanceID").Equals(controller, StringComparison.OrdinalIgnoreCase);
            var location = drive.Text("AddressOnParent");
            var index = OfKind("Microsoft:Hyper-V:Synthetic SCSI Controller").ToList().FindIndex(IsParent);
            string mark;
            if (index >= 0)
            {
                mark = $"DisableVhdMoveSCSI_{index}_Location_{location}";
            }
            else if (OfKind("Microsoft:Hyper-V:Emulated IDE Controller").FirstOrDefault(IsParent) is { } ide)
            {
                mark = $"DisableVhdMoveIDE_{ide.Text("Address")}_Location_{location}";
            }
            else
            {
                continue;
            }

            if (marks.Any(known => known.Equals(mark, StringComparison.OrdinalIgnoreCase)))
            {
                marked.Add(drive.Text("InstanceID").ToUpperInvariant());
            }
        }

        return marked;
    }

    private async Task<List<string>> DiskPoolsAsync(CancellationToken cancellationToken)
    {
        var rows = await QueryAsync(
            "SELECT * FROM Msvm_ResourcePool WHERE ResourceSubType='Microsoft:Hyper-V:Virtual Hard Disk'", cancellationToken)
            .ConfigureAwait(false);
        return [.. rows.Where(row => !RowBool(row, "Primordial")).Select(row => row.Text("PoolID"))];
    }

    private async Task<MigrationOptions> MigrationSettingsAsync(CancellationToken cancellationToken)
    {
        var rows = await QueryAsync("SELECT * FROM Msvm_VirtualSystemMigrationServiceSettingData", cancellationToken)
            .ConfigureAwait(false);
        return rows.Count == 0
            ? default
            : new MigrationOptions(
                RowBool(rows[0], "EnableVirtualSystemMigration"),
                RowBool(rows[0], "EnableSmbTransport"),
                RowBool(rows[0], "EnableCompression"));
    }

    /// <summary>Connect to another host with the account of this one.</summary>
    public Task<HyperVClient> ConnectOtherAsync(string host, CancellationToken cancellationToken = default) =>
        ConnectAsync(_config.ForHost(host), cancellationToken);

    /// <summary>Check that another host accepts virtual machines.</summary>
    public async Task<MoveDestination> MoveDestinationAsync(string host, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(host);
        host = host.Trim();
        if (host.Length == 0 || IsIpAddress(host))
        {
            throw HvException.InvalidInput("Enter the name of the other server. Hyper-V does not accept an address here.");
        }

        var ours = await MigrationSettingsAsync(cancellationToken).ConfigureAwait(false);
        var other = await ConnectOtherAsync(host, cancellationToken).ConfigureAwait(false);
        try
        {
            return await other.ReadDestinationAsync(host, ours, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await CloseOtherAsync(other).ConfigureAwait(false);
        }
    }

    private async Task<MoveDestination> ReadDestinationAsync(string host, MigrationOptions ours, CancellationToken cancellationToken)
    {
        var theirs = await MigrationSettingsAsync(cancellationToken).ConfigureAwait(false);
        if (!theirs.IsEnabled)
        {
            throw HvException.InvalidInput($"{host} does not accept live migrations. Turn them on in its Hyper-V settings.");
        }

        var services = await QueryAsync($"SELECT * FROM {MigrationService}", cancellationToken).ConfigureAwait(false);
        var addresses = services.Count > 0 ? ArrayStrings(services[0], "MigrationServiceListenerIPAddressList") : [];
        if (addresses.Count == 0)
        {
            throw HvException.InvalidInput($"{host} has no network for live migrations. Choose one in its Hyper-V settings.");
        }

        var computers = await QueryInAsync(Cimv2Ns, "SELECT * FROM Win32_ComputerSystem", cancellationToken).ConfigureAwait(false);
        string? name = null;
        if (computers.Count > 0)
        {
            var row = computers[0];
            name = NonEmpty(row.Text("DNSHostName"), row.Text("Name"));
            if (RowBool(row, "PartOfDomain"))
            {
                name = $"{name}.{row.Text("Domain")}";
            }
        }

        return new MoveDestination
        {
            Host = host,
            Name = name ?? host,
            Addresses = addresses,
            UsesSmb = ours.UsesSmb && theirs.UsesSmb,
            UsesCompression = ours.UsesCompression && theirs.UsesCompression,
            DiskPools = await DiskPoolsAsync(cancellationToken).ConfigureAwait(false),
            Drives = await ListDrivesAsync(cancellationToken).ConfigureAwait(false),
        };
    }

    /// <summary>
    /// Move a virtual machine or its files. A move to another host that stops on problems keeps what it prepared there: call
    /// this again with the <paramref name="answers"/> to them, or <see cref="DiscardMoveAsync"/>.
    /// </summary>
    public async Task<MoveOutcome> MoveVmAsync(
        MoveSpec spec, IReadOnlyList<PlannedProblem> answers, Follower follower, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        ArgumentNullException.ThrowIfNull(answers);
        ArgumentNullException.ThrowIfNull(follower);
        if (spec.Problem() is { } problem)
        {
            throw HvException.InvalidInput(problem);
        }

        var migration = await PrepareMoveAsync(spec, cancellationToken).ConfigureAwait(false);
        if (spec.Destination is not { } destination)
        {
            var arguments = await MoveArgumentsAsync(migration, MigrationKind.Storage, null, true, cancellationToken)
                .ConfigureAwait(false);
            var job = await FollowJobAsync(
                migration.Service, "MigrateVirtualSystemToHost", arguments, "Moving", follower, cancellationToken)
                .ConfigureAwait(false);
            job.IntoResult();
            return MoveOutcome.Moved;
        }

        var other = await ConnectOtherAsync(destination.Host, cancellationToken).ConfigureAwait(false);
        try
        {
            return await MoveToHostAsync(spec, migration, answers, other, follower, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await CloseOtherAsync(other).ConfigureAwait(false);
        }
    }

    private async Task<MoveOutcome> MoveToHostAsync(
        MoveSpec spec,
        Migration migration,
        IReadOnlyList<PlannedProblem> answers,
        HyperVClient other,
        Follower follower,
        CancellationToken cancellationToken)
    {
        var vmId = spec.Source.VmId;
        var isPrepared = answers.Count != 0;
        if (isPrepared)
        {
            follower.Report("Solving the problems…");
            await other.FixPlannedVmAsync(vmId, answers, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await other.DiscardPlannedVmAsync(vmId, cancellationToken).ConfigureAwait(false);
            var arguments = await MoveArgumentsAsync(migration, MigrationKind.PlannedVm, null, true, cancellationToken)
                .ConfigureAwait(false);
            arguments.RemoveAll(argument => argument.Name == "NewResourceSettingData");
            var job = await FollowJobAsync(
                migration.Service, "MigrateVirtualSystemToHost", arguments, "Preparing the other server", follower, cancellationToken)
                .ConfigureAwait(false);
            if (job.Error is { } error)
            {
                if (job.Messages.Any(message => message.Id == ConfigurationFolderFailed))
                {
                    string Item(MoveItemKind kind) => spec.Source.Items.FirstOrDefault(item => item.Kind == kind)?.Path ?? "";
                    var folders = spec.Folders ?? new VmFolders
                    {
                        Configuration = Item(MoveItemKind.Configuration),
                        Checkpoints = Item(MoveItemKind.Checkpoints),
                        SmartPaging = Item(MoveItemKind.SmartPaging),
                    };
                    return new MoveOutcome.Folders(folders, error.Message);
                }

                throw error;
            }
        }

        var kind = spec.Files is MoveFiles.StayFiles ? MigrationKind.Vm : MigrationKind.VmAndStorage;
        var checkArguments = await MoveArgumentsAsync(migration, kind, vmId, true, cancellationToken).ConfigureAwait(false);
        var moved = await FollowJobAsync(
            migration.Service, "CheckVirtualSystemIsMigratable", checkArguments, "Checking the other server", follower, cancellationToken)
            .ConfigureAwait(false);
        if (moved.Error is null)
        {
            // The answers are in the planned virtual machine: the settings of the source must not replace them.
            var arguments = await MoveArgumentsAsync(migration, kind, vmId, !isPrepared, cancellationToken).ConfigureAwait(false);
            moved = await FollowJobAsync(
                migration.Service, "MigrateVirtualSystemToHost", arguments, "Moving", follower, cancellationToken)
                .ConfigureAwait(false);
        }

        if (moved.Error is not { } failure)
        {
            return MoveOutcome.Moved;
        }

        if (moved.Messages.Count == 0 || failure.Kind == HvErrorKind.Cancelled)
        {
            await other.DiscardPlannedVmAsync(vmId, cancellationToken).ConfigureAwait(false);
            throw failure;
        }

        var host = await other.VmSettingsHostAsync(cancellationToken).ConfigureAwait(false);
        var problems = await other.PlannedProblemsAsync(vmId, moved.Messages, host, cancellationToken).ConfigureAwait(false);
        return new MoveOutcome.Problems(problems, host);
    }

    /// <summary>Drop what a move that stopped on problems prepared on the other host.</summary>
    public async Task DiscardMoveAsync(MoveDestination destination, string vmId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        var other = await ConnectOtherAsync(destination.Host, cancellationToken).ConfigureAwait(false);
        try
        {
            await other.DiscardPlannedVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await CloseOtherAsync(other).ConfigureAwait(false);
        }
    }

    private static async Task CloseOtherAsync(HyperVClient other)
    {
        try
        {
            await other.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception e)
        {
            Log.Warn("Cannot close the connection to the other host", e);
        }
    }

    private async Task<Migration> PrepareMoveAsync(MoveSpec spec, CancellationToken cancellationToken)
    {
        var vm = await RequireVmAsync(spec.Source.VmId, cancellationToken).ConfigureAwait(false);
        var moves = spec.Moves();
        var migration = new Migration(
            await SingletonServiceAsync(MigrationService, cancellationToken).ConfigureAwait(false),
            vm.Path,
            await MovedSystemAsync(spec, moves, cancellationToken).ConfigureAwait(false));
        var parents = new List<string>();
        foreach (var moved in moves)
        {
            if (!moved.Item.Kind.IsDisk())
            {
                continue;
            }

            var path = HostPaths.HostJoin(moved.Folder, HostPaths.HostFileName(moved.Item.Path));
            if (moved.Item.Kind == MoveItemKind.ParentDisk)
            {
                var xml = await _wmi.ToCimXmlAsync(
                    "Msvm_MoveUnmanagedVhd", [("VhdSourcePath", moved.Item.Path), ("VhdDestinationPath", path)], cancellationToken)
                    .ConfigureAwait(false);
                parents.Add(xml);
            }
            else
            {
                migration.NewDisks.Add(await MovedDiskAsync(moved.Item, path, moved.Pool, cancellationToken).ConfigureAwait(false));
            }
        }

        if (parents.Count != 0)
        {
            migration.Settings.Add(("UnmanagedVhds", parents.ToArray()));
        }

        if (spec.Destination is { } destination)
        {
            if (spec.Files is MoveFiles.HostFolderFiles)
            {
                // A disk without path gets one from the other host.
                foreach (var item in spec.Source.Items)
                {
                    if (item.Kind is MoveItemKind.Disk or MoveItemKind.CheckpointDisk)
                    {
                        migration.NewDisks.Add(await MovedDiskAsync(item, "", item.Pool, cancellationToken).ConfigureAwait(false));
                    }
                }
            }

            migration.Host = destination.Name;
            migration.Settings.Add(("TransportType", destination.UsesSmb ? SmbTransport : TcpTransport));
            migration.Settings.Add(("DestinationIPAddressList", destination.Addresses.ToArray()));
            migration.Settings.Add(("EnableCompression", destination.UsesCompression));
        }

        return migration;
    }

    private async Task<string> MovedDiskAsync(MoveItem item, string path, string pool, CancellationToken cancellationToken)
    {
        var row = await _wmi.GetAsync(item.Device, cancellationToken).ConfigureAwait(false);
        return await _wmi.ToCimXmlAsync(row, [("HostResource", new[] { path }), ("PoolID", pool)], cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>The settings of the virtual machine with its new folders; null when it keeps them all.</summary>
    private async Task<string?> MovedSystemAsync(MoveSpec spec, IReadOnlyList<ItemMove> moves, CancellationToken cancellationToken)
    {
        if (spec.Files is MoveFiles.StayFiles && spec.Folders is null)
        {
            return null;
        }

        var row = await RealizedVssdAsync(spec.Source.VmId, cancellationToken).ConfigureAwait(false);
        List<(string Name, object? Value)> changes = spec.Folders is { } folders
            ? FolderChanges(folders)
            :
            [
                .. moves
                    .Select(moved => (Name: moved.Item.Kind switch
                    {
                        MoveItemKind.Configuration => "ConfigurationDataRoot",
                        MoveItemKind.Checkpoints => "SnapshotDataRoot",
                        MoveItemKind.SmartPaging => "SwapFileDataRoot",
                        _ => null,
                    }, moved.Folder))
                    .Where(change => change.Name is not null)
                    .Select(change => (change.Name!, (object?)change.Folder.Trim())),
            ];
        return await _wmi.ToCimXmlAsync(row, changes, cancellationToken).ConfigureAwait(false);
    }

    private async Task<List<(string Name, object? Value)>> MoveArgumentsAsync(
        Migration migration, ushort kind, string? plannedVm, bool withSystem, CancellationToken cancellationToken)
    {
        var settings = new List<(string Name, object? Value)>(migration.Settings) { ("MigrationType", kind) };
        if (plannedVm is not null)
        {
            settings.Add(("DestinationPlannedVirtualSystemId", plannedVm));
        }

        var xml = await _wmi.ToCimXmlAsync("Msvm_VirtualSystemMigrationSettingData", settings, cancellationToken)
            .ConfigureAwait(false);
        var arguments = new List<(string Name, object? Value)>
        {
            ("ComputerSystem", migration.System),
            ("MigrationSettingData", xml),
        };
        if (migration.Host.Length != 0)
        {
            arguments.Add(("DestinationHost", migration.Host));
        }

        if (withSystem && migration.NewSystem is { } system)
        {
            arguments.Add(("NewSystemSettingData", system));
        }

        if (migration.NewDisks.Count != 0)
        {
            arguments.Add(("NewResourceSettingData", migration.NewDisks.ToArray()));
        }

        return arguments;
    }

    /// <summary>Whether Hyper-V made this file for a checkpoint.</summary>
    private static bool IsAutomatic(string path)
    {
        var dot = path.LastIndexOf('.');
        var extension = dot >= 0 ? path[(dot + 1)..] : "";
        return extension.Equals("avhdx", StringComparison.OrdinalIgnoreCase)
            || extension.Equals("avhd", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Whether a text is an IP address, as Rust parses one: four decimal numbers, or an IPv6 address.</summary>
    internal static bool IsIpAddress(string text)
    {
        if (!IPAddress.TryParse(text, out var address))
        {
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return !text.Contains('%', StringComparison.Ordinal) && !text.StartsWith('[');
        }

        var parts = text.Split('.');
        return parts.Length == 4 && parts.All(part => part.Length is > 0 and <= 3 && part.All(char.IsAsciiDigit));
    }

    private static ulong SaturatingAdd(ulong a, ulong b) => a > ulong.MaxValue - b ? ulong.MaxValue : a + b;

    /// <summary>What the methods of the migration service take.</summary>
    private sealed class Migration(string service, string system, string? newSystem)
    {
        public string Service { get; } = service;

        public string System { get; } = system;

        public string Host { get; set; } = "";

        public List<(string Name, object? Value)> Settings { get; } = [];

        public string? NewSystem { get; } = newSystem;

        public List<string> NewDisks { get; } = [];
    }

    private readonly record struct MigrationOptions(bool IsEnabled, bool UsesSmb, bool UsesCompression);

    /// <summary>What the disks of a virtual machine showed besides the items.</summary>
    private sealed class DiskSearch
    {
        public bool HasShared { get; set; }

        public bool HasProfile { get; set; }
    }
}
