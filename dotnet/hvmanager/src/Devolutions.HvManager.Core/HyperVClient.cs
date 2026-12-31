using System.Globalization;
using System.Net;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

/// <summary>
/// High-level Hyper-V WMI v2 management client built on <see cref="Devolutions.IronWmi"/>
/// (<c>root\virtualization\v2</c> and <c>root\cimv2</c>) with WinRM + DCOM transport parity.
/// </summary>
public sealed partial class HyperVClient : IAsyncDisposable
{
    private const string HyperVNs = HyperVManager.Namespace;
    private const string CimV2Ns = @"root\cimv2";
    private const string VmManagementService = "Msvm_VirtualSystemManagementService";
    private const string SwitchManagementService = "Msvm_VirtualEthernetSwitchManagementService";
    private const string ImageManagementService = "Msvm_ImageManagementService";
    private const string MigrationService = "Msvm_VirtualSystemMigrationService";
    private const string ReplicationService = "Msvm_ReplicationService";
    private const string ResourcePoolService = "Msvm_ResourcePoolConfigurationService";
    private const string SecurityService = "Msvm_SecurityService";
    private const string RealizedSystem = "Microsoft:Hyper-V:System:Realized";

    private readonly WmiQueryClient _wmi;
    private readonly IWmiRowClient _hvRows;
    private readonly HyperVManager _hyperV;
    private readonly WmiJobs _jobs;

    private HyperVClient(ServerConnectionConfig config, WmiQueryClient wmi)
    {
        Config = config;
        _wmi = wmi;
        _hvRows = wmi.InNamespace(HyperVNs);
        _hyperV = new HyperVManager(_hvRows);
        _jobs = new WmiJobs(_hvRows);
    }

    public ServerConnectionConfig Config { get; }

    public WmiTransport Transport => _wmi.Transport;

    public string TransportLabel => _wmi.Transport == WmiTransport.WinRm ? "WinRM" : "DCOM";

    public static async Task<HyperVClient> ConnectAsync(
        ServerConnectionConfig config, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(config);
        var (winRm, dcom) = config.BuildWmiOptions();

        WmiQueryClient wmi = config.Transport switch
        {
            TransportKind.Auto => await WmiQueryClient.ConnectAsync(
                winRm, dcom, cancellationToken: cancellationToken).ConfigureAwait(false),
            TransportKind.WinRmHttp or TransportKind.WinRmHttps or TransportKind.WinRmCredSsp =>
                await WmiQueryClient.ConnectAsync(
                    winRm, dcom, isUnavailable: static _ => false, cancellationToken: cancellationToken)
                    .ConfigureAwait(false),
            TransportKind.Dcom => await WmiQueryClient.ConnectAsync(
                winRm with { ServerName = "127.0.0.1", Port = 1, ConnectTimeout = TimeSpan.FromMilliseconds(250) },
                dcom,
                isUnavailable: static _ => true,
                cancellationToken: cancellationToken).ConfigureAwait(false),
            _ => await WmiQueryClient.ConnectAsync(
                winRm, dcom, cancellationToken: cancellationToken).ConfigureAwait(false),
        };

        return new HyperVClient(config, wmi);
    }

    public ValueTask DisposeAsync() => _wmi.DisposeAsync();

    // -------------------------------------------------------------------------
    // Host Information & Service Control
    // -------------------------------------------------------------------------

    public async Task<HostInfo> GetHostInfoAsync(CancellationToken cancellationToken = default)
    {
        var hostName = Config.Label;
        var osCaption = "";
        var osVersion = "";
        uint logicalProcessors = 0;
        ulong totalMemoryMb = 0;
        var vmmsRunning = true;

        try
        {
            var cs = await QueryFirstInAsync(
                CimV2Ns,
                "SELECT Name, NumberOfLogicalProcessors, TotalPhysicalMemory FROM Win32_ComputerSystem",
                cancellationToken).ConfigureAwait(false);
            if (cs is not null)
            {
                var name = Text(cs, "Name");
                if (name.Length > 0)
                {
                    hostName = name;
                }

                logicalProcessors = Uint32(cs, "NumberOfLogicalProcessors");
                totalMemoryMb = Uint64(cs, "TotalPhysicalMemory") / (1024 * 1024);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
        }

        try
        {
            var os = await QueryFirstInAsync(
                CimV2Ns, "SELECT Caption, Version FROM Win32_OperatingSystem", cancellationToken).ConfigureAwait(false);
            if (os is not null)
            {
                osCaption = Text(os, "Caption");
                osVersion = Text(os, "Version");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
        }

        try
        {
            var svc = await QueryFirstInAsync(
                CimV2Ns, "SELECT State FROM Win32_Service WHERE Name = 'vmms'", cancellationToken).ConfigureAwait(false);
            if (svc is not null)
            {
                vmmsRunning = Text(svc, "State").Equals("Running", StringComparison.OrdinalIgnoreCase);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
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

    public async Task SetVmmsServiceRunningAsync(bool start, CancellationToken cancellationToken = default)
    {
        var method = start ? "StartService" : "StopService";
        var path = $@"{CimV2Ns}:Win32_Service.Name=""vmms""";
        var output = await _wmi.InvokeAsync(path, method, null, cancellationToken).ConfigureAwait(false);
        var code = output.GetValue<long>("ReturnValue") ?? 0;
        if (code != 0 && code != 10)
        {
            throw new InvalidOperationException($"Win32_Service.{method} returned error code {code}.");
        }
    }

    // -------------------------------------------------------------------------
    // Virtual Machine Listing, Details & Thumbnails
    // -------------------------------------------------------------------------

    public async Task<IReadOnlyList<VmSummary>> ListVmsAsync(CancellationToken cancellationToken = default)
    {
        var summaries = await _hyperV.GetSummariesAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyDictionary<Guid, IReadOnlyList<IPAddress>> addresses;
        try
        {
            addresses = await _hyperV.GetAddressesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            addresses = new Dictionary<Guid, IReadOnlyList<IPAddress>>();
        }

        var vssdById = new Dictionary<string, WmiRow>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var rows = await QueryAsync(
                $"SELECT VirtualSystemIdentifier, Version, VirtualSystemSubType, Notes FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemType='{RealizedSystem}'",
                cancellationToken).ConfigureAwait(false);
            foreach (var row in rows)
            {
                var id = Text(row, "VirtualSystemIdentifier");
                if (id.Length > 0)
                {
                    vssdById[id] = row;
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
        }

        var replById = new Dictionary<string, (string State, string Health)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var rows = await QueryAsync(
                "SELECT Name, ReplicationState, ReplicationHealth FROM Msvm_ComputerSystem",
                cancellationToken).ConfigureAwait(false);
            foreach (var row in rows)
            {
                var id = Text(row, "Name");
                if (IsGuid(id))
                {
                    replById[id] = (
                        ReplicationStateLabel(Uint16(row, "ReplicationState")),
                        ReplicationHealthLabel(Uint16(row, "ReplicationHealth")));
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
        }

        var list = new List<VmSummary>(summaries.Count);
        foreach (var s in summaries)
        {
            var idStr = s.Id.ToString("D").ToUpperInvariant();
            _ = vssdById.TryGetValue(idStr, out var vssd);
            var generation = vssd is not null ? ParseGeneration(Text(vssd, "VirtualSystemSubType")) : (byte)1;
            var configVersion = vssd is not null ? Text(vssd, "Version") : "";
            var notes = vssd is not null ? Text(vssd, "Notes") : "";

            var status = s.StatusDescriptions.Count > 0
                ? s.StatusDescriptions[0]
                : OperationalStatusLabel(s.Status.Count > 0 ? (ushort)s.Status[0] : (ushort)0);
            var heartbeat = HeartbeatLabel(Uint16(s.Row, "Heartbeat"));
            var creationTime = Formatting.FormatDmtfDateTime(Text(s.Row, "CreationTime"));
            var memDemand = Uint64(s.Row, "MemoryUsage");
            var ips = addresses.TryGetValue(s.Id, out var foundIps) ? foundIps : [];
            var (replState, replHealth) = replById.TryGetValue(idStr, out var repl)
                ? repl
                : ("Disabled", "Not Applicable");

            list.Add(new VmSummary
            {
                Id = idStr,
                Name = s.Name,
                State = VmStateExtensions.FromCim(s.State),
                ProcessorCount = (ushort)Math.Clamp(s.Processors, 0, ushort.MaxValue),
                CpuUsage = (ushort)Math.Clamp(s.ProcessorLoad, 0, ushort.MaxValue),
                AssignedMemoryMb = (ulong)Math.Max(0, s.Memory),
                MemoryDemandMb = memDemand,
                AvailableMemoryPct = s.AvailableMemory,
                Uptime = s.Uptime,
                Status = status,
                ConfigurationVersion = configVersion,
                Generation = generation,
                GuestOs = s.System,
                IpAddresses = ips,
                CreationTime = creationTime,
                Notes = notes,
                Heartbeat = heartbeat,
                ReplicationState = replState,
                ReplicationHealth = replHealth,
            });
        }

        list.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
        return list;
    }

    public async Task<VmThumbnail?> GetVmThumbnailAsync(string vmId, CancellationToken cancellationToken = default)
    {
        if (!Guid.TryParse(vmId, out var guid))
        {
            return null;
        }

        var vm = await _hyperV.FindMachineAsync(guid, cancellationToken).ConfigureAwait(false);
        if (vm is null || vm.State != VirtualMachine.Running)
        {
            return null;
        }

        var (w, h) = _wmi.Transport == WmiTransport.Dcom
            ? (240, 180)
            : VirtualMachineThumbnail.SizeForEnvelope(450_000);
        try
        {
            var thumb = await _hyperV.GetThumbnailAsync(vm, (ushort)w, (ushort)h, cancellationToken).ConfigureAwait(false);
            return thumb is null ? null : new VmThumbnail((ushort)thumb.Width, (ushort)thumb.Height, thumb.ToRgba());
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    public async Task<VmMemoryDetails> GetVmMemoryDetailsAsync(
        string vmId, ulong assignedMb, CancellationToken cancellationToken = default)
    {
        var id = vmId.ToUpperInvariant();
        var row = await QueryFirstAsync(
            $"SELECT * FROM Msvm_MemorySettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        if (row is null)
        {
            return new VmMemoryDetails();
        }

        var dynamic = Bool(row, "DynamicMemoryEnabled");
        var status = assignedMb == 0 ? "Off" : dynamic ? "OK (Dynamic)" : "OK (Static)";
        return new VmMemoryDetails
        {
            DynamicMemoryEnabled = dynamic,
            StartupMb = Uint64(row, "VirtualQuantity"),
            MinimumMb = Uint64(row, "Reservation"),
            MaximumMb = Uint64(row, "Limit"),
            BufferPercent = Uint32(row, "TargetMemoryBuffer"),
            Weight = Uint32(row, "Weight"),
            AssignedMb = assignedMb,
            DemandMb = assignedMb,
            Status = status,
        };
    }

    public async Task<IReadOnlyList<VmNetworkAdapterInfo>> GetVmNetworkAdaptersAsync(
        string vmId, CancellationToken cancellationToken = default)
    {
        var id = vmId.ToUpperInvariant();
        var switches = await ListSwitchesSafeAsync(cancellationToken).ConfigureAwait(false);
        var switchById = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var sw in switches)
        {
            switchById[sw.Id] = sw.Name;
        }

        var connections = await QuerySafeAsync(
            $"SELECT * FROM Msvm_EthernetPortAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        var vlans = await QuerySafeAsync(
            $"SELECT * FROM Msvm_EthernetSwitchPortVlanSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        var securityRows = await QuerySafeAsync(
            $"SELECT * FROM Msvm_EthernetSwitchPortSecuritySettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        var offloadRows = await QuerySafeAsync(
            $"SELECT * FROM Msvm_EthernetSwitchPortOffloadSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        var bwRows = await QuerySafeAsync(
            $"SELECT * FROM Msvm_EthernetSwitchPortBandwidthSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        var guestNics = await QuerySafeAsync(
            $@"SELECT InstanceID, IPAddresses FROM Msvm_GuestNetworkAdapterConfiguration WHERE InstanceID LIKE 'Microsoft:GuestNetwork\\{id}%'",
            cancellationToken).ConfigureAwait(false);

        var adapters = new List<VmNetworkAdapterInfo>();
        (string ClassName, bool IsLegacy)[] portClasses =
        [
            ("Msvm_SyntheticEthernetPortSettingData", false),
            ("Msvm_EmulatedEthernetPortSettingData", true),
        ];

        foreach (var (className, isLegacy) in portClasses)
        {
            var rows = await QuerySafeAsync(
                $"SELECT * FROM {className} WHERE InstanceID LIKE 'Microsoft:{id}%'",
                cancellationToken).ConfigureAwait(false);
            foreach (var row in rows)
            {
                var instanceId = Text(row, "InstanceID");
                var settingPath = row.Path ?? "";
                var name = NonEmpty(
                    Text(row, "ElementName"),
                    isLegacy ? "Legacy Network Adapter" : "Network Adapter");
                var mac = Formatting.FormatMacAddress(Text(row, "Address"));
                var staticMac = Bool(row, "StaticMacAddress");

                var lastSlash = instanceId.LastIndexOf('\\');
                var adapterGuid = lastSlash >= 0 ? instanceId[(lastSlash + 1)..] : instanceId;

                var conn = connections.FirstOrDefault(c =>
                    Text(c, "Parent").Replace(@"\\", @"\", StringComparison.Ordinal)
                        .Contains(instanceId, StringComparison.OrdinalIgnoreCase));

                string? switchId = null;
                var switchName = "Not connected";
                string? connectionPath = null;
                var status = "Not connected";

                if (conn is not null)
                {
                    connectionPath = conn.Path;
                    var hostRes = FirstStringInArray(conn, "HostResource");
                    if (hostRes is not null && ExtractGuid(hostRes) is { } guidStr)
                    {
                        var upper = guidStr.ToUpperInvariant();
                        switchName = switchById.TryGetValue(upper, out var swName) ? swName : upper;
                        switchId = upper;
                        status = "OK";
                    }
                }

                ushort? vlanId = null;
                var vlanRow = vlans.FirstOrDefault(v =>
                    Text(v, "InstanceID").Contains(adapterGuid, StringComparison.OrdinalIgnoreCase));
                if (vlanRow is not null && Uint16(vlanRow, "OperationMode") == 1)
                {
                    vlanId = Uint16(vlanRow, "AccessVlanId");
                }

                var sec = securityRows.FirstOrDefault(s =>
                    Text(s, "InstanceID").Contains(adapterGuid, StringComparison.OrdinalIgnoreCase));
                var off = offloadRows.FirstOrDefault(o =>
                    Text(o, "InstanceID").Contains(adapterGuid, StringComparison.OrdinalIgnoreCase));
                var bw = bwRows.FirstOrDefault(b =>
                    Text(b, "InstanceID").Contains(adapterGuid, StringComparison.OrdinalIgnoreCase));

                var ips = new List<IPAddress>();
                foreach (var gnic in guestNics)
                {
                    if (Text(gnic, "InstanceID").Contains(adapterGuid, StringComparison.OrdinalIgnoreCase))
                    {
                        foreach (var rawIp in gnic.GetArray<string>("IPAddresses"))
                        {
                            if (IPAddress.TryParse(rawIp, out var ip))
                            {
                                ips.Add(ip);
                            }
                        }
                    }
                }

                adapters.Add(new VmNetworkAdapterInfo
                {
                    InstanceId = instanceId,
                    SettingPath = settingPath,
                    ConnectionPath = connectionPath,
                    Name = name,
                    IsLegacy = isLegacy,
                    SwitchName = switchName,
                    SwitchId = switchId,
                    MacAddress = mac,
                    StaticMacAddress = staticMac,
                    VlanId = vlanId,
                    Status = status,
                    IpAddresses = ips,
                    MacSpoofingAllowed = sec is not null && Bool(sec, "AllowMacSpoofing"),
                    DhcpGuard = sec is not null && Bool(sec, "EnableDhcpGuard"),
                    RouterGuard = sec is not null && Bool(sec, "EnableRouterGuard"),
                    ProtectedNetwork = Bool(row, "ClusterMonitored"),
                    PortMirroringMode = sec is not null ? Uint16(sec, "MonitorMode") : (ushort)0,
                    NicTeamingAllowed = sec is not null && Bool(sec, "AllowTeaming"),
                    VmqEnabled = off is null || Uint32(off, "VMQOffloadWeight") > 0,
                    IpsecOffloadEnabled = off is null || Uint32(off, "IPSecOffloadLimit") > 0,
                    SriovEnabled = off is not null && Uint32(off, "IOVOffloadWeight") > 0,
                    MinBandwidthMbps = bw is not null ? Uint64(bw, "Reservation") / 1_000_000 : 0,
                    MaxBandwidthMbps = bw is not null ? Uint64(bw, "Limit") / 1_000_000 : 0,
                });
            }
        }

        return adapters;
    }

    public async Task<VmReplicationInfo> GetVmReplicationInfoAsync(
        string vmId, CancellationToken cancellationToken = default)
    {
        var id = vmId.ToUpperInvariant();
        var vm = await QueryFirstAsync(
            $"SELECT ReplicationMode, ReplicationState, ReplicationHealth FROM Msvm_ComputerSystem WHERE Name='{id}'",
            cancellationToken).ConfigureAwait(false);
        if (vm is null)
        {
            return new VmReplicationInfo();
        }

        var modeCode = Uint16(vm, "ReplicationMode");
        var enabled = modeCode is not (0 or 1);
        var primary = "";
        var replica = "";
        var lastTime = "";

        if (enabled)
        {
            var rel = await QueryFirstSafeAsync(
                $"SELECT * FROM Msvm_ReplicationRelationship WHERE InstanceID LIKE 'Microsoft:{id}%'",
                cancellationToken).ConfigureAwait(false);
            if (rel is not null)
            {
                lastTime = Formatting.FormatDmtfDateTime(Text(rel, "LastReplicationTime"));
            }

            var rsd = await QueryFirstSafeAsync(
                $"SELECT * FROM Msvm_ReplicationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
                cancellationToken).ConfigureAwait(false);
            if (rsd is not null)
            {
                primary = Text(rsd, "PrimaryConnectionPoint");
                replica = Text(rsd, "RecoveryConnectionPoint");
            }
        }

        return new VmReplicationInfo
        {
            Enabled = enabled,
            Mode = ReplicationModeLabel(modeCode),
            State = ReplicationStateLabel(Uint16(vm, "ReplicationState")),
            Health = ReplicationHealthLabel(Uint16(vm, "ReplicationHealth")),
            PrimaryServer = primary,
            ReplicaServer = replica,
            LastReplicationTime = lastTime,
        };
    }

    public async Task<VmDetailsSnapshot> GetVmDetailsAsync(
        string vmId, ulong assignedMemoryMb, CancellationToken cancellationToken = default)
    {
        var checkpoints = await ListCheckpointsAsync(vmId, cancellationToken).ConfigureAwait(false);
        var memory = await GetVmMemoryDetailsAsync(vmId, assignedMemoryMb, cancellationToken).ConfigureAwait(false);
        var adapters = await GetVmNetworkAdaptersAsync(vmId, cancellationToken).ConfigureAwait(false);
        var replication = await GetVmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false);
        var thumbnail = await GetVmThumbnailAsync(vmId, cancellationToken).ConfigureAwait(false);
        return new VmDetailsSnapshot(checkpoints, memory, adapters, replication, thumbnail);
    }

    // -------------------------------------------------------------------------
    // VM Power & Lifecycle Actions
    // -------------------------------------------------------------------------

    public async Task VmPowerActionAsync(
        string vmId, VirtualMachineAction action, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        await _hyperV.RequestAsync(vm, action, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task VmShutDownAsync(
        string vmId, bool force, string reason, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        await _hyperV.ShutDownAsync(vm, force, reason, cancellationToken).ConfigureAwait(false);
    }

    public async Task VmRestartGuestAsync(
        string vmId, bool force, string reason, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        await _hyperV.RestartAsync(vm, force, reason, cancellationToken).ConfigureAwait(false);
    }

    public Task VmDeleteSavedStateAsync(string vmId, CancellationToken cancellationToken = default) =>
        VmPowerActionAsync(vmId, VirtualMachineAction.TurnOff, cancellationToken);

    public async Task VmDeleteAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "DestroySystem", [("AffectedSystem", vm.Path)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task VmRenameAsync(string vmId, string newName, CancellationToken cancellationToken = default)
    {
        var trimmed = newName.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("Virtual machine name cannot be empty.", nameof(newName));
        }

        var vssd = await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(vssd, [("ElementName", trimmed)], cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "ModifySystemSettings", [("SystemSettings", xml)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task VmUpgradeVersionAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "UpgradeSystemVersion", [("ComputerSystem", vm.Path)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    // -------------------------------------------------------------------------
    // Checkpoints
    // -------------------------------------------------------------------------

    public async Task<IReadOnlyList<CheckpointNode>> ListCheckpointsAsync(
        string vmId, CancellationToken cancellationToken = default)
    {
        if (!Guid.TryParse(vmId, out var guid))
        {
            return [];
        }

        var vm = await _hyperV.FindMachineAsync(guid, cancellationToken).ConfigureAwait(false);
        if (vm is null)
        {
            return [];
        }

        var cps = await _hyperV.GetCheckpointsAsync(vm, cancellationToken).ConfigureAwait(false);
        var tree = VirtualMachineCheckpoint.Tree(cps);
        return
        [
            .. tree.Select(item => new CheckpointNode
            {
                Id = item.Checkpoint.Id,
                Path = item.Checkpoint.Path,
                Name = item.Checkpoint.Name,
                ParentId = item.Checkpoint.ParentId,
                Depth = item.Depth,
                IsCurrent = item.Checkpoint.IsCurrent,
                IsAutomatic = item.Checkpoint.IsAutomatic,
                Kind = item.Checkpoint.Kind,
                CreationTime = Formatting.FormatDmtfDateTime(Text(item.Checkpoint.Row, "CreationTime")),
                Notes = Text(item.Checkpoint.Row, "Notes"),
            }),
        ];
    }

    public async Task<CheckpointNode> CreateCheckpointAsync(
        string vmId, string? name, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var cp = await _hyperV.CreateCheckpointAsync(vm, name, cancellationToken: cancellationToken).ConfigureAwait(false);
        return new CheckpointNode
        {
            Id = cp.Id,
            Path = cp.Path,
            Name = cp.Name,
            ParentId = cp.ParentId,
            Depth = 0,
            IsCurrent = true,
            IsAutomatic = cp.IsAutomatic,
            Kind = cp.Kind,
            CreationTime = Formatting.FormatDmtfDateTime(Text(cp.Row, "CreationTime")),
            Notes = Text(cp.Row, "Notes"),
        };
    }

    public async Task ApplyCheckpointAsync(
        string vmId, string checkpointId, CancellationToken cancellationToken = default)
    {
        var cp = await FindCheckpointAsync(vmId, checkpointId, cancellationToken).ConfigureAwait(false);
        await _hyperV.ApplyCheckpointAsync(cp, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task RevertToCurrentCheckpointAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var cps = await _hyperV.GetCheckpointsAsync(vm, cancellationToken).ConfigureAwait(false);
        var current = cps.FirstOrDefault(c => c.IsCurrent)
            ?? throw new InvalidOperationException("This virtual machine has no current checkpoint to revert to.");
        await _hyperV.ApplyCheckpointAsync(current, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task DeleteCheckpointAsync(
        string vmId, string checkpointId, bool deleteSubtree, CancellationToken cancellationToken = default)
    {
        var cp = await FindCheckpointAsync(vmId, checkpointId, cancellationToken).ConfigureAwait(false);
        await _hyperV.DeleteCheckpointAsync(cp, deleteSubtree, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task RenameCheckpointAsync(
        string vmId, string checkpointId, string newName, CancellationToken cancellationToken = default)
    {
        var trimmed = newName.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("Checkpoint name cannot be empty.", nameof(newName));
        }

        var cp = await FindCheckpointAsync(vmId, checkpointId, cancellationToken).ConfigureAwait(false);
        await _hyperV.RenameCheckpointAsync(cp, trimmed, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task ExportCheckpointAsync(
        string vmId, string checkpointId, string destinationDirectory, CancellationToken cancellationToken = default)
    {
        var dest = destinationDirectory.Trim();
        if (dest.Length == 0)
        {
            throw new ArgumentException("Export destination directory is required.", nameof(destinationDirectory));
        }

        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var cp = await FindCheckpointAsync(vmId, checkpointId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var exportXml = await CimXmlAsync(
            "Msvm_VirtualSystemExportSettingData",
            [
                ("CopySnapshotConfiguration", (byte)2),
                ("SnapshotVirtualSystem", cp.Path),
                ("CopyVmRuntimeInformation", true),
                ("CopyVmStorage", true),
                ("CreateVmExportSubdirectory", true),
            ],
            cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(
            service,
            "ExportSystemDefinition",
            [
                ("ComputerSystem", vm.Path),
                ("ExportDirectory", dest),
                ("ExportSettingData", exportXml),
            ],
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task<CheckpointDetails> GetCheckpointDetailsAsync(
        string vmId, string checkpointId, CancellationToken cancellationToken = default)
    {
        var cp = await FindCheckpointAsync(vmId, checkpointId, cancellationToken).ConfigureAwait(false);
        var snapGuid = (ExtractGuid(cp.Id) ?? cp.Id).ToUpperInvariant();

        ulong memoryMb = 0;
        var dynamicMemory = false;
        var memRow = await QueryFirstSafeAsync(
            $"SELECT * FROM Msvm_MemorySettingData WHERE InstanceID LIKE 'Microsoft:{snapGuid}%'",
            cancellationToken).ConfigureAwait(false);
        if (memRow is not null)
        {
            memoryMb = Uint64(memRow, "VirtualQuantity");
            dynamicMemory = Bool(memRow, "DynamicMemoryEnabled");
        }

        uint virtualProcessors = 0;
        var procRow = await QueryFirstSafeAsync(
            $"SELECT * FROM Msvm_ProcessorSettingData WHERE InstanceID LIKE 'Microsoft:{snapGuid}%'",
            cancellationToken).ConfigureAwait(false);
        if (procRow is not null)
        {
            virtualProcessors = Uint32(procRow, "VirtualQuantity");
        }

        var disks = new List<string>();
        var storageRows = await QuerySafeAsync(
            $"SELECT HostResource, ResourceSubType FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{snapGuid}%'",
            cancellationToken).ConfigureAwait(false);
        foreach (var r in storageRows)
        {
            var p = FirstStringInArray(r, "HostResource");
            if (!string.IsNullOrEmpty(p))
            {
                var kind = Text(r, "ResourceSubType").Contains("DVD", StringComparison.OrdinalIgnoreCase) ? "DVD" : "Disk";
                disks.Add($"[{kind}] {p}");
            }
        }

        var nics = new List<string>();
        foreach (var cls in new[] { "Msvm_SyntheticEthernetPortSettingData", "Msvm_EmulatedEthernetPortSettingData" })
        {
            var nicRows = await QuerySafeAsync(
                $"SELECT ElementName, Address FROM {cls} WHERE InstanceID LIKE 'Microsoft:{snapGuid}%'",
                cancellationToken).ConfigureAwait(false);
            foreach (var r in nicRows)
            {
                var name = NonEmpty(Text(r, "ElementName"), "Network Adapter");
                var mac = Formatting.FormatMacAddress(Text(r, "Address"));
                nics.Add(mac.Length == 0 ? name : $"{name} ({mac})");
            }
        }

        return new CheckpointDetails
        {
            VmId = vmId,
            CheckpointId = cp.Id,
            Path = cp.Path,
            Name = cp.Name,
            Notes = Text(cp.Row, "Notes"),
            CreationTime = Formatting.FormatDmtfDateTime(Text(cp.Row, "CreationTime")),
            Kind = cp.Kind,
            IsCurrent = cp.IsCurrent,
            IsAutomatic = cp.IsAutomatic,
            Generation = ParseGeneration(Text(cp.Row, "VirtualSystemSubType")),
            ConfigurationVersion = Text(cp.Row, "Version"),
            MemoryMb = memoryMb,
            DynamicMemory = dynamicMemory,
            VirtualProcessors = virtualProcessors,
            Disks = disks,
            NetworkAdapters = nics,
        };
    }

    public async Task UpdateCheckpointSettingsAsync(
        string vmId, string checkpointId, string name, string notes, CancellationToken cancellationToken = default)
    {
        var trimmed = name.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("Checkpoint name cannot be empty.", nameof(name));
        }

        var cp = await FindCheckpointAsync(vmId, checkpointId, cancellationToken).ConfigureAwait(false);
        var row = await _hvRows.GetRowAsync(cp.Path, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(
            row, [("ElementName", trimmed), ("Notes", notes)], cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "ModifySystemSettings", [("SystemSettings", xml)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<VmDriveAttachment>> ListVmDvdDrivesAsync(
        string vmId, CancellationToken cancellationToken = default)
    {
        var controllers = await LoadStorageControllersAsync(vmId.ToUpperInvariant(), cancellationToken).ConfigureAwait(false);
        return [.. controllers.SelectMany(c => c.Drives).Where(d => d.Kind == DriveKind.DvdDrive)];
    }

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

    public async Task<IReadOnlyList<HyperVJobInfo>> ListJobsAsync(CancellationToken cancellationToken = default)
    {
        var rows = await QuerySafeAsync("SELECT * FROM Msvm_ConcreteJob", cancellationToken).ConfigureAwait(false);
        var jobs = new List<HyperVJobInfo>(rows.Count);
        foreach (var r in rows)
        {
            var state = Uint16(r, "JobState");
            jobs.Add(new HyperVJobInfo
            {
                InstanceId = Text(r, "InstanceID"),
                Path = r.Path ?? "",
                Name = NonEmpty(Text(r, "Caption"), Text(r, "ElementName")),
                Description = Text(r, "Description"),
                JobState = state,
                StateLabel = JobStateLabel(state),
                Status = Text(r, "JobStatus"),
                PercentComplete = Uint16(r, "PercentComplete"),
                StartTime = Formatting.FormatDmtfDateTime(Text(r, "StartTime")),
                ElapsedTime = Formatting.FormatDmtfDateTime(Text(r, "ElapsedTime")),
                ErrorCode = Uint32(r, "ErrorCode"),
                ErrorDescription = NonEmpty(Text(r, "ErrorDescription"), Text(r, "ErrorSummaryDescription")),
                Cancellable = Bool(r, "Cancellable"),
            });
        }

        jobs.Sort((a, b) =>
        {
            var aActive = a.JobState is >= 2 and <= 6;
            var bActive = b.JobState is >= 2 and <= 6;
            var cmp = bActive.CompareTo(aActive);
            return cmp != 0 ? cmp : string.Compare(b.StartTime, a.StartTime, StringComparison.Ordinal);
        });
        return jobs;
    }

    public async Task CancelJobAsync(string jobPath, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(jobPath))
        {
            throw new ArgumentException("Job path is missing.", nameof(jobPath));
        }

        var output = await _hvRows.InvokeRowAsync(
            jobPath, "RequestStateChange", [("RequestedState", (ushort)4)], cancellationToken).ConfigureAwait(false);
        var ret = output.GetValue<long>("ReturnValue") ?? 0;
        if (ret != 0)
        {
            throw new InvalidOperationException($"Cancel job returned error code {ret}.");
        }
    }

    public async Task<IReadOnlyList<HostEventLogEntry>> ListHyperVEventsAsync(
        int maxCount = 150, CancellationToken cancellationToken = default)
    {
        List<WmiRow> rows;
        try
        {
            var since = DateTime.UtcNow.AddDays(-7).ToString("yyyyMMddHHmmss'.000000+000'", CultureInfo.InvariantCulture);
            rows = await QueryInAsync(
                CimV2Ns,
                $"SELECT RecordNumber, Logfile, SourceName, EventCode, Type, TimeGenerated, Message FROM Win32_NTLogEvent WHERE Logfile='System' AND TimeGenerated >= '{since}' AND (SourceName LIKE '%Hyper-V%' OR SourceName LIKE '%vmms%' OR SourceName LIKE '%vmsmp%' OR SourceName LIKE '%vhdmp%' OR SourceName LIKE '%vmbus%')",
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return [];
        }

        var items = new List<(string RawTime, HostEventLogEntry Entry)>(rows.Count);
        foreach (var r in rows)
        {
            var rawTime = Text(r, "TimeGenerated");
            items.Add((rawTime, new HostEventLogEntry
            {
                RecordNumber = Uint64(r, "RecordNumber"),
                LogFile = Text(r, "Logfile"),
                SourceName = Text(r, "SourceName"),
                EventCode = Uint32(r, "EventCode"),
                EventType = NonEmpty(Text(r, "Type"), "Information"),
                TimeGenerated = Formatting.FormatDmtfDateTime(rawTime),
                Message = Text(r, "Message").Trim(),
            }));
        }

        items.Sort((a, b) => string.Compare(b.RawTime, a.RawTime, StringComparison.Ordinal));
        var limit = Math.Max(1, maxCount);
        return [.. items.Take(limit).Select(i => i.Entry)];
    }

    // -------------------------------------------------------------------------
    // Shared Internal Helpers
    // -------------------------------------------------------------------------

    private async Task<List<WmiRow>> QueryAsync(string wql, CancellationToken cancellationToken)
    {
        var rows = new List<WmiRow>();
        await foreach (var row in _hvRows.QueryRowsAsync(wql, cancellationToken).ConfigureAwait(false))
        {
            rows.Add(row);
        }

        return rows;
    }

    private async Task<List<WmiRow>> QuerySafeAsync(string wql, CancellationToken cancellationToken)
    {
        try
        {
            return await QueryAsync(wql, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return [];
        }
    }

    private async Task<WmiRow?> QueryFirstAsync(string wql, CancellationToken cancellationToken)
    {
        await foreach (var row in _hvRows.QueryRowsAsync(wql, cancellationToken).ConfigureAwait(false))
        {
            return row;
        }

        return null;
    }

    private async Task<WmiRow?> QueryFirstSafeAsync(string wql, CancellationToken cancellationToken)
    {
        try
        {
            return await QueryFirstAsync(wql, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    private async Task<WmiRow?> QueryFirstInAsync(string ns, string wql, CancellationToken cancellationToken)
    {
        await foreach (var row in _wmi.QueryAsync(wql, ns, cancellationToken).ConfigureAwait(false))
        {
            return row;
        }

        return null;
    }

    private async Task<List<WmiRow>> QueryInAsync(string ns, string wql, CancellationToken cancellationToken)
    {
        var rows = new List<WmiRow>();
        await foreach (var row in _wmi.QueryAsync(wql, ns, cancellationToken).ConfigureAwait(false))
        {
            rows.Add(row);
        }

        return rows;
    }

    private Task<string> CimXmlAsync(
        string className, IReadOnlyList<(string Name, object? Value)> props, CancellationToken cancellationToken) =>
        _wmi.ToCimXmlAsync($"{HyperVNs}:{className}", props, cancellationToken);

    private async Task<VirtualMachine> RequireVmAsync(string vmId, CancellationToken cancellationToken)
    {
        if (!Guid.TryParse(vmId, out var guid))
        {
            throw new InvalidOperationException($"Invalid virtual machine GUID '{vmId}'.");
        }

        return await _hyperV.FindMachineAsync(guid, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException($"Virtual machine '{vmId}' was not found.");
    }

    private async Task<VirtualMachineCheckpoint> FindCheckpointAsync(
        string vmId, string checkpointId, CancellationToken cancellationToken)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var cps = await _hyperV.GetCheckpointsAsync(vm, cancellationToken).ConfigureAwait(false);
        return cps.FirstOrDefault(c => c.Id.Equals(checkpointId, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"Checkpoint '{checkpointId}' was not found.");
    }

    private async Task<WmiRow> RealizedVssdAsync(string vmId, CancellationToken cancellationToken)
    {
        var id = vmId.ToUpperInvariant();
        return await QueryFirstAsync(
            $"SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{id}' AND VirtualSystemType='{RealizedSystem}'",
            cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException($"Settings for virtual machine '{id}' were not found.");
    }

    private async Task<string> SingletonServiceAsync(string className, CancellationToken cancellationToken)
    {
        var row = await QueryFirstAsync($"SELECT * FROM {className}", cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException($"Hyper-V WMI service '{className}' is unavailable.");
        return RequirePath(row);
    }

    private async Task<string> HostComputerSystemPathAsync(CancellationToken cancellationToken)
    {
        var rows = await QueryAsync("SELECT * FROM Msvm_ComputerSystem", cancellationToken).ConfigureAwait(false);
        var host = rows.FirstOrDefault(r => !IsGuid(Text(r, "Name")))
            ?? throw new InvalidOperationException("Host Msvm_ComputerSystem instance not found.");
        return RequirePath(host);
    }

    private Task<WmiRow> AddResourceSettingsAsync(
        string servicePath, string vssdPath, IReadOnlyList<string> xmls, CancellationToken cancellationToken) =>
        _jobs.RunAsync(
            servicePath,
            "AddResourceSettings",
            [("AffectedConfiguration", vssdPath), ("ResourceSettings", xmls.ToArray())],
            cancellationToken: cancellationToken);

    private Task<WmiRow> ModifyResourceSettingsAsync(
        string servicePath, IReadOnlyList<string> xmls, CancellationToken cancellationToken) =>
        _jobs.RunAsync(
            servicePath,
            "ModifyResourceSettings",
            [("ResourceSettings", xmls.ToArray())],
            cancellationToken: cancellationToken);

    private Task<WmiRow> RemoveResourceSettingsAsync(
        string servicePath, IReadOnlyList<string> paths, CancellationToken cancellationToken) =>
        _jobs.RunAsync(
            servicePath,
            "RemoveResourceSettings",
            [("ResourceSettings", paths.ToArray())],
            cancellationToken: cancellationToken);

    private async Task<WmiRow> DefaultResourceTemplateAsync(
        string resourceSubtype, CancellationToken cancellationToken)
    {
        var cap = await QueryFirstAsync(
            $"SELECT * FROM Msvm_AllocationCapabilities WHERE ResourceSubType='{resourceSubtype}'",
            cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException($"Allocation capabilities not found for '{resourceSubtype}'.");
        var capPath = RequirePath(cap);
        var colon = capPath.IndexOf(':', StringComparison.Ordinal);
        var relPath = colon >= 0 ? capPath[(colon + 1)..] : capPath;
        var refs = await QueryAsync(
            $"REFERENCES OF {{{relPath}}} WHERE ResultClass=Msvm_SettingsDefineCapabilities",
            cancellationToken).ConfigureAwait(false);
        foreach (var r in refs)
        {
            if (Uint16(r, "ValueRole") == 0 && r.GetReference("PartComponent") is { } part)
            {
                return await _hvRows.GetRowAsync(part, cancellationToken).ConfigureAwait(false);
            }
        }

        throw new InvalidOperationException($"Default resource template not found for '{resourceSubtype}'.");
    }

    private static string RequirePath(WmiRow row) =>
        row.Path ?? throw new InvalidOperationException($"WMI instance '{row.ClassName}' has no object path.");

    private static string Text(WmiRow row, string prop) => row.GetString(prop) ?? "";

    private static bool Bool(WmiRow row, string prop) => row.GetValue<bool>(prop) == true;

    private static ushort Uint16(WmiRow row, string prop) => row.GetValue<ushort>(prop) ?? 0;

    private static uint Uint32(WmiRow row, string prop) => row.GetValue<uint>(prop) ?? 0;

    private static ulong Uint64(WmiRow row, string prop) => row.GetValue<ulong>(prop) ?? 0;

    private static string NonEmpty(string primary, string fallback) =>
        !string.IsNullOrWhiteSpace(primary) ? primary : fallback;

    private static string? FirstStringInArray(WmiRow row, string prop)
    {
        if (!row.TryGetValue(prop, out var raw) || raw is null)
        {
            return null;
        }

        if (raw is string s)
        {
            return s.Length > 0 ? s : null;
        }

        if (raw is string[] arr && arr.Length > 0)
        {
            return arr[0];
        }

        return null;
    }

    private static string? FirstReferenceInArray(WmiRow row, string prop) => FirstStringInArray(row, prop);

    private static byte ParseGeneration(string subtype) =>
        subtype.EndsWith(":2", StringComparison.Ordinal) ? (byte)2 : (byte)1;

    private static bool IsGuid(string text) => Guid.TryParseExact(text, "D", out _);

    private static string? ExtractGuid(string text)
    {
        if (text.Length < 36)
        {
            return null;
        }

        for (var i = 0; i <= text.Length - 36; i++)
        {
            var slice = text.AsSpan(i, 36);
            if (slice[8] == '-' && slice[13] == '-' && slice[18] == '-' && slice[23] == '-'
                && Guid.TryParseExact(slice, "D", out _))
            {
                return slice.ToString();
            }
        }

        return null;
    }

    private static string? ExtractCimXmlProp(string xml, string name)
    {
        var marker = $"NAME=\"{name}\"";
        var pos = xml.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (pos < 0)
        {
            return null;
        }

        var valStart = xml.IndexOf("<VALUE>", pos, StringComparison.OrdinalIgnoreCase);
        if (valStart < 0)
        {
            return null;
        }

        valStart += "<VALUE>".Length;
        var valEnd = xml.IndexOf("</VALUE>", valStart, StringComparison.OrdinalIgnoreCase);
        if (valEnd < 0)
        {
            return null;
        }

        return xml[valStart..valEnd]
            .Replace("&amp;", "&", StringComparison.Ordinal)
            .Replace("&lt;", "<", StringComparison.Ordinal)
            .Replace("&gt;", ">", StringComparison.Ordinal)
            .Replace("&quot;", "\"", StringComparison.Ordinal);
    }

    private static ulong ExtractCimXmlU64(string xml, string name, ulong fallback = 0) =>
        ExtractCimXmlProp(xml, name) is { } txt
        && ulong.TryParse(txt.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var val)
            ? val
            : fallback;

    private static string OperationalStatusLabel(ushort code) => code switch
    {
        2 => "Operating normally",
        3 => "Degraded",
        5 => "Predictive Failure",
        6 => "Error",
        10 => "Stopped",
        11 => "In Service",
        12 => "No Contact",
        13 => "Lost Communication",
        15 => "Dormant",
        _ => "",
    };

    private static string HeartbeatLabel(ushort code) => code switch
    {
        2 => "OK",
        6 => "Error",
        12 => "No Contact",
        13 => "Lost Communication",
        _ => "",
    };

    private static string ReplicationModeLabel(ushort code) => code switch
    {
        0 or 1 => "Not Enabled",
        2 => "Primary",
        3 => "Replica",
        4 => "Test Replica",
        5 => "Extended Replica",
        _ => "Unknown",
    };

    private static string ReplicationStateLabel(ushort code) => code switch
    {
        0 => "Disabled",
        1 => "Ready for initial replication",
        2 => "Initial replication in progress",
        3 => "Waiting to complete initial replication",
        4 => "Replicating",
        5 => "Synced replication complete",
        6 => "Recovered",
        7 => "Committed",
        8 => "Suspended",
        9 => "Critical",
        10 => "Waiting for start resynchronize",
        11 => "Resynchronizing",
        12 => "Resynchronize suspended",
        13 => "Failover in progress",
        14 => "Failback in progress",
        15 => "Failback complete",
        16 => "Waiting for update replication",
        17 => "Error",
        _ => "Unknown",
    };

    private static string ReplicationHealthLabel(ushort code) => code switch
    {
        0 => "Not Applicable",
        1 => "Normal",
        2 => "Warning",
        3 => "Critical",
        _ => "Unknown",
    };

    private static string JobStateLabel(ushort code) => code switch
    {
        2 => "New",
        3 => "Starting",
        4 => "Running",
        5 => "Suspended",
        6 => "Shutting Down",
        7 => "Completed",
        8 => "Terminated",
        9 => "Killed",
        10 => "Exception",
        11 => "Service",
        _ => "Unknown",
    };
}
