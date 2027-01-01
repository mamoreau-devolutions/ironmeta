// The Hyper-V client: the Rust `client.rs` and its submodules, each a part of the partial class HyperVClient.
//
// CONVENTIONS for the files of Client/ (the Rust `client/<module>.rs` becomes `Client/<Module>.cs`):
//
// - Each file is `public sealed partial class HyperVClient { ... }` in namespace Devolutions.HvManager.Core. Constants of
//   client.rs (HypervNs, VmManagementService, JobStarted, ...) are below; those of a submodule stay private in its file.
// - Helpers (Client/Helpers.cs) are members of HyperVClient, called without qualification:
//     * free functions of client.rs: `internal static` (RowPath, RowBool, NonEmpty, Notes, NotesValue, ArrayStrings,
//       FirstStringInArray, FirstReferenceInArray, RelativeObjectPath, FullObjectPath, StateOf, ParseGeneration, CheckReturn,
//       MethodFailed, CodeOf, IsGuid, ExtractGuid, MigrationNetworkProperties, ExtractCimXmlProp/Array/U64, the *Label
//       functions, DmtfUtcDaysAgo). Tests reach them through InternalsVisibleTo.
//     * methods of client.rs that submodules call: `internal` instance methods, each taking a CancellationToken
//       (QueryAsync, QueryInAsync, AssociatorsAsync, ReferencesAsync, RequireVmAsync, FindCheckpointAsync,
//       RealizedVssdAsync, SingletonServiceAsync, HostComputerSystemPathAsync, RunJobAsync, StartJobAsync,
//       WaitForJobAsync, Add/Modify/RemoveResourceSettingsAsync, DefaultResourceTemplateAsync,
//       LoadStorageControllersAsync, LoadIntegrationServicesAsync), plus FollowJobAsync in Client/Jobs.cs.
//     * the Rust `Row` methods are extensions of WmiRow (RowExtensions): `row.Text(name)` (never null; dates in DMTF form),
//       `row.Number<T>(name)` (0 when absent or out of range), `row.ReturnValue()`. ironwmi gives `row.GetReference(name)`
//       (Rust `reference`), `row.GetObject(name)` (Rust `object`), `row.Path`.
// - WMI: `_wmi` is the ironwmi WmiQueryClient. Arguments are `(string Name, object? Value)[]`; ironwmi converts plain values
//   to the parameter's CIM type: any integer, a string for a reference path or an embedded instance (CIM-XML), an array or
//   list for an array. The Rust `CimValue::Uint16(4)` is `(ushort)4`, `CimValue::Array(strings)` a `string[]`.
//     * Rust `wmi.query(wql)` -> `await QueryAsync(wql, ct)`; `query_in(ns, wql)` -> `QueryInAsync(ns, wql, ct)`.
//     * Rust `REFERENCES OF {..} WHERE ResultClass=X` -> `ReferencesAsync(path, "X", ct)`; `ASSOCIATORS OF` ->
//       `AssociatorsAsync(path, assocClass, resultClass, ct)` (full paths are fine: no RelativeObjectPath needed).
//     * Rust `wmi.get(path)` -> `_wmi.GetAsync(path, ct)`; `wmi.invoke(path, m, args)` -> `_wmi.InvokeAsync(path, m, args, ct)`,
//       which does NOT throw on a non-zero ReturnValue: use CheckReturn, RunJobAsync, StartJobAsync or FollowJobAsync.
//     * Embedded instances: Rust `wmi.cim_xml(class, props)` -> `_wmi.ToCimXmlAsync(class, props, ct)`; Rust
//       `wmi.row_cim_xml(row, changes)` -> `_wmi.ToCimXmlAsync(row, changes, ct)`.
//     * Rust `MachineAction` / `hyperv()` -> `new HyperVManager(_wmi)`.
// - Errors: throw the HvException factories (HvException.NotFound, InvalidInput, OperationFailed, Cancelled, ...). Errors of
//   ironwmi, I/O and JSON pass through as they are (the Rust `From` conversions); HvErrors.IsGuestLocked/IsCancelled look
//   into them. A Rust `if let Ok(..) = ...` or `.unwrap_or_default()` is a `try { } catch (Exception e) when (e is not
//   OperationCanceledException) { }`.
// - Long operations take a Follower (Follow.cs): `follower.Report(text)` for progress, `follower.IsCancelled` polled to stop,
//   and FollowJobAsync(target, method, args, label, follower, ct) follows a job, cancelling it when the follower is.
// - Logging: Log.Warn / Log.Debug (Log.cs), the Rust `warn!` / `debug!`. Never log secrets.
// - Every async method ends in Async, takes a CancellationToken last, and awaits with ConfigureAwait(false).

using System.Globalization;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

/// <summary>An active connection to a Hyper-V host's WMI endpoint (<c>root\virtualization\v2</c> and <c>root\cimv2</c>).</summary>
public sealed partial class HyperVClient : IAsyncDisposable
{
    /// <summary>What <c>GetDefinitionFileSummaryInformation</c> answers for a file that is not a definition.</summary>
    internal const uint DefinitionSkipped = 32774;

    internal const string HypervNs = HyperVManager.Namespace;
    internal const string Cimv2Ns = @"root\cimv2";
    internal const string VmManagementService = "Msvm_VirtualSystemManagementService";
    internal const string SwitchManagementService = "Msvm_VirtualEthernetSwitchManagementService";
    internal const string ImageManagementService = "Msvm_ImageManagementService";
    internal const string MigrationService = "Msvm_VirtualSystemMigrationService";
    internal const string ReplicationService = "Msvm_ReplicationService";
    internal const string ResourcePoolService = "Msvm_ResourcePoolConfigurationService";
    internal const string SecurityService = "Msvm_SecurityService";
    internal const ushort Enabled = 2;
    internal const ushort Disabled = 3;
    internal const string RealizedSystem = "Microsoft:Hyper-V:System:Realized";

    /// <summary>The <c>ReturnValue</c> of a method that started a job.</summary>
    internal const uint JobStarted = 4096;

    /// <summary>Tag of the networks for live migration that an administrator chose.</summary>
    internal const string MigrationNetworkTag = "Microsoft:UserManaged";

    /// <summary>Tag of the two networks, one for each version of IP, that stand for "any network".</summary>
    internal const string AnyMigrationNetworkTag = "Microsoft:UserManagedAllNetworks";

    private readonly ServerConnectionConfig _config;
    private readonly WmiQueryClient _wmi;

    private HyperVClient(ServerConnectionConfig config, WmiQueryClient wmi) => (_config, _wmi) = (config, wmi);

    /// <summary>The connection configuration used by this client.</summary>
    public ServerConnectionConfig Config => _config;

    /// <summary>The active WMI transport.</summary>
    public WmiTransport Transport => _wmi.Transport;

    /// <summary>Human-readable transport label.</summary>
    public string TransportLabel => _wmi.Transport == WmiTransport.WinRm ? "WinRM" : "DCOM";

    /// <summary>Connect to a Hyper-V host.</summary>
    public static async Task<HyperVClient> ConnectAsync(
        ServerConnectionConfig config, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(config);
        var (winRm, dcom) = config.ToWmiOptions();
        WmiQueryClient wmi;
        switch (config.Transport)
        {
            case TransportKind.Auto:
                wmi = await WmiQueryClient.ConnectAsync(winRm, dcom, null, cancellationToken).ConfigureAwait(false);
                break;
            case TransportKind.Dcom:
                // Forced DCOM: the WinRM probe fails fast.
                var probe = winRm with
                {
                    ServerName = "127.0.0.1",
                    Host = null,
                    Port = 1,
                    UseTls = false,
                    ConnectTimeout = TimeSpan.FromMilliseconds(250),
                };
                wmi = await WmiQueryClient.ConnectAsync(probe, dcom, _ => true, cancellationToken).ConfigureAwait(false);
                break;
            default:
                wmi = await WmiQueryClient.ConnectAsync(winRm, dcom, _ => false, cancellationToken).ConfigureAwait(false);
                break;
        }

        Log.Debug($"Connected to Hyper-V host {config.Host} over {wmi.Transport}");
        return new HyperVClient(config, wmi);
    }

    /// <summary>Close the WMI session.</summary>
    public ValueTask DisposeAsync() => _wmi.DisposeAsync();

    /// <inheritdoc/>
    public override string ToString() => $"HyperVClient {{ Host = {_config.Host}, Transport = {Transport} }}";

    // ---------------------------------------------------------------------
    // Host information and service management
    // ---------------------------------------------------------------------

    /// <summary>The host OS, CPU, RAM and <c>vmms</c> service status.</summary>
    public async Task<HostInfo> HostInfoAsync(CancellationToken cancellationToken = default)
    {
        var hostName = _config.Label;
        var osCaption = "";
        var osVersion = "";
        uint logicalProcessors = 0;
        ulong totalMemoryMb = 0;
        var vmmsRunning = true;

        if (await TryFirstAsync(
            Cimv2Ns, "SELECT Name, NumberOfLogicalProcessors, TotalPhysicalMemory FROM Win32_ComputerSystem", cancellationToken)
            .ConfigureAwait(false) is { } cs)
        {
            var name = cs.Text("Name");
            if (name.Length > 0)
            {
                hostName = name;
            }

            logicalProcessors = cs.Number<uint>("NumberOfLogicalProcessors");
            totalMemoryMb = cs.Number<ulong>("TotalPhysicalMemory") / (1024 * 1024);
        }

        if (await TryFirstAsync(Cimv2Ns, "SELECT Caption, Version FROM Win32_OperatingSystem", cancellationToken)
            .ConfigureAwait(false) is { } os)
        {
            osCaption = os.Text("Caption");
            osVersion = os.Text("Version");
        }

        if (await TryFirstAsync(Cimv2Ns, "SELECT State FROM Win32_Service WHERE Name = 'vmms'", cancellationToken)
            .ConfigureAwait(false) is { } svc)
        {
            vmmsRunning = svc.Text("State").Equals("Running", StringComparison.OrdinalIgnoreCase);
        }

        return new HostInfo
        {
            HostName = hostName,
            OsCaption = osCaption,
            OsVersion = osVersion,
            LogicalProcessors = logicalProcessors,
            TotalMemoryMb = totalMemoryMb,
            VmmsRunning = vmmsRunning,
            TransportLabel = TransportLabel,
        };
    }

    /// <summary>The clock of the host.</summary>
    public async Task<HostTime> HostTimeAsync(CancellationToken cancellationToken = default)
    {
        var rows = await QueryInAsync(Cimv2Ns, "SELECT * FROM Win32_LocalTime", cancellationToken).ConfigureAwait(false);
        var now = rows.FirstOrDefault() ?? throw HvException.NotFound("Clock", _config.Host);
        var time = new HostTime(
            now.Number<ushort>("Year"),
            now.Number<byte>("Month"),
            now.Number<byte>("Day"),
            now.Number<byte>("Hour"),
            now.Number<byte>("Minute"),
            0);
        rows = await QueryInAsync(Cimv2Ns, "SELECT CurrentTimeZone FROM Win32_OperatingSystem", cancellationToken)
            .ConfigureAwait(false);
        if (rows.FirstOrDefault() is { } system)
        {
            time = time with { UtcOffsetMins = system.Number<short>("CurrentTimeZone") };
        }

        return time;
    }

    /// <summary>Start or stop the Hyper-V Virtual Machine Management Service (<c>vmms</c>).</summary>
    public async Task SetVmmsServiceRunningAsync(bool start, CancellationToken cancellationToken = default)
    {
        var method = start ? "StartService" : "StopService";
        var output = await _wmi.InvokeAsync($"{Cimv2Ns}:Win32_Service.Name=\"vmms\"", method, [], cancellationToken)
            .ConfigureAwait(false);
        var code = output.ReturnValue() ?? 0;
        if (code is not (0 or 10))
        {
            throw HvException.OperationFailed(
                method, CodeOf(code), string.Create(CultureInfo.InvariantCulture, $"Win32_Service.{method} returned code {code}"));
        }
    }

    /// <summary>The Hyper-V host settings (<c>Msvm_VirtualSystemManagementServiceSettingData</c>, migration, replication).</summary>
    public async Task<HostSettings> HostSettingsAsync(CancellationToken cancellationToken = default)
    {
        var rows = await QueryAsync("SELECT * FROM Msvm_VirtualSystemManagementServiceSettingData", cancellationToken)
            .ConfigureAwait(false);
        var row = rows.FirstOrDefault()
            ?? throw HvException.NotFound("HostSettings", "Msvm_VirtualSystemManagementServiceSettingData");

        var instanceId = row.Text("InstanceID");
        var settings = new HostSettings
        {
            ServiceSettingPath = RowPath(row),
            HostName = instanceId.StartsWith("Microsoft:", StringComparison.Ordinal) ? instanceId["Microsoft:".Length..] : _config.Label,
            DefaultVhdPath = row.Text("DefaultVirtualHardDiskPath"),
            DefaultVmPath = row.Text("DefaultExternalDataRoot"),
            NumaSpanningEnabled = RowBool(row, "NumaSpanningEnabled"),
            EnhancedSessionModeEnabled = RowBool(row, "EnhancedSessionModeEnabled"),
            MaxLiveMigrations = 2,
            MaxStorageMigrations = 2,
            LiveMigrationAuthType = 1,
        };

        if (await TryFirstAsync(HypervNs, "SELECT * FROM Msvm_VirtualSystemMigrationServiceSettingData", cancellationToken)
            .ConfigureAwait(false) is { } mig)
        {
            settings = settings with
            {
                MigrationSettingPath = mig.Path,
                LiveMigrationEnabled = RowBool(mig, "EnableVirtualSystemMigration"),
                MaxLiveMigrations = mig.Number<uint>("MaximumActiveVirtualSystemMigration"),
                MaxStorageMigrations = mig.Number<uint>("MaximumActiveStorageMigration"),
                LiveMigrationCompression = RowBool(mig, "EnableCompression"),
                LiveMigrationSmb = RowBool(mig, "EnableSmbTransport"),
                LiveMigrationAuthType = mig.Number<uint>("AuthenticationType"),
            };
        }

        var usesAny = false;
        var networks = new List<HostMigrationNetwork>();
        foreach (var network in await MigrationNetworkRowsAsync(cancellationToken).ConfigureAwait(false))
        {
            var tags = ArrayStrings(network, "Tags");
            if (tags.Contains(AnyMigrationNetworkTag))
            {
                usesAny = true;
            }

            if (tags.Contains(MigrationNetworkTag))
            {
                networks.Add(new HostMigrationNetwork
                {
                    Path = RowPath(network),
                    SubnetNumber = network.Text("SubnetNumber"),
                    PrefixLength = network.Number<byte>("PrefixLength"),
                    Metric = network.Number<uint>("Metric"),
                });
            }
        }

        IReadOnlyList<PhysicalGpuInfo> gpus;
        try
        {
            gpus = await ListPhysicalGpusAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            gpus = [];
        }

        settings = settings with
        {
            UsesAnyMigrationNetwork = usesAny,
            MigrationNetworks = [.. networks.OrderBy(n => n.Metric)],
            PhysicalGpus = gpus,
            ReplicaBroker = await ReplicaBrokerAsync(cancellationToken).ConfigureAwait(false),
        };

        try
        {
            var (replication, entries) = await ReplicaServerSettingsAsync(cancellationToken).ConfigureAwait(false);
            settings = settings with { Replication = replication, ReplicationAuthEntries = entries };
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.Warn("Cannot read the Replica server settings", e);
        }

        return settings;
    }

    /// <summary>The physical GPUs of the host: the partitionable ones, or else the Win32 video controllers.</summary>
    public async Task<IReadOnlyList<PhysicalGpuInfo>> ListPhysicalGpusAsync(CancellationToken cancellationToken = default)
    {
        var gpus = new List<PhysicalGpuInfo>();
        foreach (var r in await TryQueryAsync(HypervNs, "SELECT * FROM Msvm_PartitionableGpu", cancellationToken)
            .ConfigureAwait(false))
        {
            gpus.Add(new PhysicalGpuInfo
            {
                Name = NonEmpty(r.Text("ElementName"), r.Text("Name")),
                DevicePath = r.Text("Name"),
                Partitionable = true,
                AvailableVramMb = r.Number<ulong>("AvailableVRAM") / (1024 * 1024),
                MaxPartitions = r.Number<uint>("PartitionCount"),
            });
        }

        if (gpus.Count == 0)
        {
            foreach (var r in await TryQueryAsync(
                Cimv2Ns, "SELECT Name, PNPDeviceID, AdapterRAM FROM Win32_VideoController", cancellationToken).ConfigureAwait(false))
            {
                gpus.Add(new PhysicalGpuInfo
                {
                    Name = r.Text("Name"),
                    DevicePath = r.Text("PNPDeviceID"),
                    Partitionable = false,
                    AvailableVramMb = r.Number<ulong>("AdapterRAM") / (1024 * 1024),
                    MaxPartitions = 0,
                });
            }
        }

        return gpus;
    }

    /// <summary>Save the host settings through <c>ModifyServiceSettings</c>.</summary>
    public async Task SaveHostSettingsAsync(HostSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var current = await _wmi.GetAsync(settings.ServiceSettingPath, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(
            current,
            [
                ("DefaultVirtualHardDiskPath", settings.DefaultVhdPath),
                ("DefaultExternalDataRoot", settings.DefaultVmPath),
                ("NumaSpanningEnabled", settings.NumaSpanningEnabled),
                ("EnhancedSessionModeEnabled", settings.EnhancedSessionModeEnabled),
            ],
            cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "ModifyServiceSettings", [("SettingData", xml)], cancellationToken).ConfigureAwait(false);

        if (settings.MigrationSettingPath is { } migPath)
        {
            var migRow = await _wmi.GetAsync(migPath, cancellationToken).ConfigureAwait(false);
            var migXml = await _wmi.ToCimXmlAsync(
                migRow,
                [
                    ("EnableVirtualSystemMigration", settings.LiveMigrationEnabled),
                    ("MaximumActiveVirtualSystemMigration", settings.MaxLiveMigrations),
                    ("MaximumActiveStorageMigration", settings.MaxStorageMigrations),
                    ("EnableCompression", settings.LiveMigrationCompression),
                    ("EnableSmbTransport", settings.LiveMigrationSmb),
                    ("AuthenticationType", settings.LiveMigrationAuthType),
                ],
                cancellationToken).ConfigureAwait(false);
            var migService = await SingletonServiceAsync(MigrationService, cancellationToken).ConfigureAwait(false);
            await RunJobAsync(migService, "ModifyServiceSettings", [("ServiceSettingData", migXml)], cancellationToken)
                .ConfigureAwait(false);
            await SaveMigrationNetworksAsync(migService, settings, cancellationToken).ConfigureAwait(false);
        }

        if (settings.Replication.SettingPath.Length > 0)
        {
            await SaveReplicaServerSettingsAsync(settings.Replication, settings.ReplicationAuthEntries, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    internal Task<List<WmiRow>> MigrationNetworkRowsAsync(CancellationToken cancellationToken) =>
        QueryAsync("SELECT * FROM Msvm_VirtualSystemMigrationNetworkSettingData", cancellationToken);

    /// <summary>Make the networks for incoming live migrations those of <paramref name="settings"/>, changing only what differs.</summary>
    private async Task SaveMigrationNetworksAsync(string service, HostSettings settings, CancellationToken cancellationToken)
    {
        var removed = new List<string>();
        var added = new List<string>();
        var hasAny = false;
        foreach (var row in await MigrationNetworkRowsAsync(cancellationToken).ConfigureAwait(false))
        {
            var path = RowPath(row);
            var tags = ArrayStrings(row, "Tags");
            if (tags.Contains(AnyMigrationNetworkTag))
            {
                hasAny = true;
                if (!settings.UsesAnyMigrationNetwork)
                {
                    removed.Add(path);
                }

                continue;
            }

            if (!tags.Contains(MigrationNetworkTag))
            {
                continue;
            }

            if (settings.MigrationNetworks.FirstOrDefault(n => n.Path == path) is not { } network)
            {
                removed.Add(path);
                continue;
            }

            var current = (row.Text("SubnetNumber"), row.Number<byte>("PrefixLength"), row.Number<uint>("Metric"));
            if (current != (network.SubnetNumber, network.PrefixLength, network.Metric))
            {
                var xml = await _wmi.ToCimXmlAsync(row, MigrationNetworkProperties(network), cancellationToken)
                    .ConfigureAwait(false);
                await RunJobAsync(service, "ModifyNetworkSettings", [("NetworkSettings", new[] { xml })], cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        var newNetworks = settings.MigrationNetworks
            .Where(n => n.Path.Length == 0)
            .Select(n => (Network: n, Tag: MigrationNetworkTag))
            .ToList();
        if (settings.UsesAnyMigrationNetwork && !hasAny)
        {
            newNetworks.AddRange(
                new[] { "0.0.0.0", "::" }.Select(subnet => (new HostMigrationNetwork { SubnetNumber = subnet }, AnyMigrationNetworkTag)));
        }

        foreach (var (network, tag) in newNetworks)
        {
            var properties = MigrationNetworkProperties(network);
            properties.Add(("Tags", new[] { tag }));
            added.Add(await _wmi.ToCimXmlAsync("Msvm_VirtualSystemMigrationNetworkSettingData", properties, cancellationToken)
                .ConfigureAwait(false));
        }

        // Add first: a host without any network refuses incoming migrations.
        foreach (var (method, items) in new[] { ("AddNetworkSettings", added), ("RemoveNetworkSettings", removed) })
        {
            if (items.Count > 0)
            {
                await RunJobAsync(service, method, [("NetworkSettings", items.ToArray())], cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>The active and recent Hyper-V background jobs (<c>Msvm_ConcreteJob</c>), running ones first, then the newest.</summary>
    public async Task<IReadOnlyList<HyperVJobInfo>> ListJobsAsync(CancellationToken cancellationToken = default)
    {
        var rows = await QueryAsync("SELECT * FROM Msvm_ConcreteJob", cancellationToken).ConfigureAwait(false);
        var jobs = rows.Select(r =>
        {
            var jobState = r.Number<ushort>("JobState");
            return new HyperVJobInfo
            {
                InstanceId = r.Text("InstanceID"),
                Path = r.Path ?? "",
                Name = NonEmpty(r.Text("Caption"), r.Text("ElementName")),
                Description = r.Text("Description"),
                JobState = jobState,
                StateLabel = JobStateLabel(jobState),
                Status = r.Text("JobStatus"),
                PercentComplete = r.Number<ushort>("PercentComplete"),
                StartTime = Format.FormatDmtfDateTime(r.Text("StartTime")),
                ErrorCode = r.Number<uint>("ErrorCode"),
                ErrorDescription = NonEmpty(r.Text("ErrorDescription"), r.Text("ErrorSummaryDescription")),
                Cancellable = RowBool(r, "Cancellable"),
            };
        });
        return
        [
            .. jobs.OrderByDescending(j => j.IsRunning).ThenByDescending(j => j.StartTime, StringComparer.Ordinal),
        ];
    }

    /// <summary>Request the cancellation of a running Hyper-V job (<c>Msvm_ConcreteJob.RequestStateChange(4)</c>).</summary>
    public async Task CancelJobAsync(string jobPath, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(jobPath))
        {
            throw HvException.InvalidInput("Job path is missing.");
        }

        var output = await _wmi.InvokeAsync(jobPath, "RequestStateChange", [("RequestedState", (ushort)4)], cancellationToken)
            .ConfigureAwait(false);
        CheckReturn(output, "RequestStateChange");
    }

    /// <summary>All the DVD drives of a virtual machine (the Media menu of the console).</summary>
    public async Task<IReadOnlyList<VmDriveAttachment>> ListVmDvdDrivesAsync(
        string vmId, CancellationToken cancellationToken = default)
    {
        var controllers = await LoadStorageControllersAsync(vmId.ToUpperInvariant(), cancellationToken).ConfigureAwait(false);
        return [.. controllers.SelectMany(c => c.Drives).Where(d => d.Kind == DriveKind.DvdDrive)];
    }

    /// <summary>The paths of the virtual hard disks of a virtual machine (to confirm its deletion).</summary>
    public async Task<IReadOnlyList<string>> ListVmHardDiskPathsAsync(
        string vmId, CancellationToken cancellationToken = default)
    {
        var controllers = await LoadStorageControllersAsync(vmId.ToUpperInvariant(), cancellationToken).ConfigureAwait(false);
        return
        [
            .. controllers
                .SelectMany(c => c.Drives)
                .Where(d => d.Kind == DriveKind.HardDrive && !string.IsNullOrWhiteSpace(d.HostResourcePath))
                .Select(d => d.HostResourcePath),
        ];
    }

    /// <summary>Insert an ISO file in a DVD drive of a virtual machine, or eject the one there with null.</summary>
    public async Task SetDvdMediaAsync(
        string vmId, string drivePath, string? isoPath, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var vssdPath = RowPath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));

        // The media in this drive, if any.
        var id = vmId.ToUpperInvariant();
        var mediaRows = await QueryAsync(
            $"SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'", cancellationToken)
            .ConfigureAwait(false);
        var driveId = InstanceId(drivePath);
        var existing = mediaRows.FirstOrDefault(m => ParentInstanceId(m).Equals(driveId, StringComparison.OrdinalIgnoreCase));
        var newIso = string.IsNullOrWhiteSpace(isoPath) ? null : isoPath;

        switch (existing, newIso)
        {
            case ({ } media, { } iso):
                {
                    var xml = await _wmi.ToCimXmlAsync(media, [("HostResource", new[] { iso })], cancellationToken)
                        .ConfigureAwait(false);
                    await ModifyResourceSettingsAsync(service, [xml], cancellationToken).ConfigureAwait(false);
                    break;
                }

            case ({ } media, null):
                await RemoveResourceSettingsAsync(service, [RowPath(media)], cancellationToken).ConfigureAwait(false);
                break;
            case (null, { } iso):
                {
                    var template = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Virtual CD/DVD Disk", cancellationToken)
                        .ConfigureAwait(false);
                    var xml = await _wmi.ToCimXmlAsync(
                        template, [("Parent", drivePath), ("HostResource", new[] { iso })], cancellationToken).ConfigureAwait(false);
                    await AddResourceSettingsAsync(service, vssdPath, [xml], cancellationToken).ConfigureAwait(false);
                    break;
                }
        }
    }

    /// <summary>Insert a virtual floppy disk (<c>.vfd</c>) in a generation 1 virtual machine, or eject it with null.</summary>
    public async Task SetFloppyMediaAsync(string vmId, string? vfdPath, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var vssdPath = RowPath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        var id = vmId.ToUpperInvariant();

        var driveRows = await TryQueryAsync(
            HypervNs,
            $"SELECT * FROM Msvm_ResourceAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%' AND ResourceSubType='Microsoft:Hyper-V:Synthetic Diskette Drive'",
            cancellationToken).ConfigureAwait(false);
        var drive = driveRows.FirstOrDefault() ?? throw HvException.NotFound("Floppy drive", id);
        var drivePath = RowPath(drive);
        var driveId = drive.Text("InstanceID");

        var mediaRows = await TryQueryAsync(
            HypervNs,
            $"SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%' AND ResourceSubType='Microsoft:Hyper-V:Virtual Floppy Disk'",
            cancellationToken).ConfigureAwait(false);
        var existing = mediaRows.FirstOrDefault(m => ParentInstanceId(m).Equals(driveId, StringComparison.OrdinalIgnoreCase));
        var newVfd = string.IsNullOrWhiteSpace(vfdPath) ? null : vfdPath.Trim();

        switch (existing, newVfd)
        {
            case ({ } media, { } vfd):
                {
                    var xml = await _wmi.ToCimXmlAsync(media, [("HostResource", new[] { vfd })], cancellationToken)
                        .ConfigureAwait(false);
                    await ModifyResourceSettingsAsync(service, [xml], cancellationToken).ConfigureAwait(false);
                    break;
                }

            case ({ } media, null):
                await RemoveResourceSettingsAsync(service, [RowPath(media)], cancellationToken).ConfigureAwait(false);
                break;
            case (null, { } vfd):
                {
                    var template = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Virtual Floppy Disk", cancellationToken)
                        .ConfigureAwait(false);
                    var xml = await _wmi.ToCimXmlAsync(
                        template, [("Parent", drivePath), ("HostResource", new[] { vfd })], cancellationToken).ConfigureAwait(false);
                    await AddResourceSettingsAsync(service, vssdPath, [xml], cancellationToken).ConfigureAwait(false);
                    break;
                }
        }
    }

    /// <summary>The rows of a query, none when it fails: the Rust <c>query(..).await.unwrap_or_default()</c>.</summary>
    internal async Task<List<WmiRow>> TryQueryAsync(string ns, string wql, CancellationToken cancellationToken)
    {
        try
        {
            return await QueryInAsync(ns, wql, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return [];
        }
    }

    /// <summary>The first row of a query, null when it fails or has none: the Rust <c>if let Ok(rows) = .. && let Some(row)</c>.</summary>
    internal async Task<WmiRow?> TryFirstAsync(string ns, string wql, CancellationToken cancellationToken) =>
        (await TryQueryAsync(ns, wql, cancellationToken).ConfigureAwait(false)).FirstOrDefault();
}
