using System.Globalization;
using Devolutions.IronWmi;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.HvManager.Core;

// Reading and changing the settings of virtual machines and checkpoints: the Rust client/settings.rs.
public sealed partial class HyperVClient
{
    /// <summary>Device types of Hyper-V (<c>ResourceSubType</c>).</summary>
    internal static class Subtype
    {
        public const string Ide = "Microsoft:Hyper-V:Emulated IDE Controller";
        public const string Scsi = "Microsoft:Hyper-V:Synthetic SCSI Controller";
        public const string DiskDrive = "Microsoft:Hyper-V:Synthetic Disk Drive";
        public const string PhysicalDisk = "Microsoft:Hyper-V:Physical Disk Drive";
        public const string DvdDrive = "Microsoft:Hyper-V:Synthetic DVD Drive";
        public const string KeyStorage = "Microsoft:Hyper-V:Storage Logical Unit";
        public const string FloppyDrive = "Microsoft:Hyper-V:Synthetic Diskette Drive";
        public const string Floppy = "Microsoft:Hyper-V:Virtual Floppy Disk";
        public const string HardDisk = "Microsoft:Hyper-V:Virtual Hard Disk";
        public const string Dvd = "Microsoft:Hyper-V:Virtual CD/DVD Disk";
        public const string Ethernet = "Microsoft:Hyper-V:Synthetic Ethernet Port";
        public const string LegacyEthernet = "Microsoft:Hyper-V:Emulated Ethernet Port";
        public const string EthernetConnection = "Microsoft:Hyper-V:Ethernet Connection";
        public const string FibreChannel = "Microsoft:Hyper-V:Synthetic FibreChannel Port";
        public const string FibreChannelConnection = "Microsoft:Hyper-V:FibreChannel Connection";
    }

    /// <summary>Settings of a port of a virtual switch, one class for each feature.</summary>
    internal static class Feature
    {
        public const string Vlan = "Msvm_EthernetSwitchPortVlanSettingData";
        public const string Security = "Msvm_EthernetSwitchPortSecuritySettingData";
        public const string Offload = "Msvm_EthernetSwitchPortOffloadSettingData";
        public const string Bandwidth = "Msvm_EthernetSwitchPortBandwidthSettingData";
    }

    internal const uint VlanAccessMode = 1;
    private const ulong BitsPerMegabit = 1_000_000;

    /// <summary>A percentage of 100 in <c>Msvm_ProcessorSettingData</c>.</summary>
    private const ulong PercentUnit = 1000;

    /// <summary>Weight that turns an offload on.</summary>
    private const uint OffloadWeight = 100;

    /// <summary>Size of a key storage drive, in MB, in the form that Hyper-V reads.</summary>
    private const string KeyStorageConnection = "size=42";
    private const string NoPolicy = "00000000-0000-0000-0000-000000000000";

    private const ushort FailoverIpv4 = 4096;
    private const ushort FailoverIpv6 = 4097;
    private const ushort FailoverBoth = 4098;

    // ---------------------------------------------------------------------
    // Reading
    // ---------------------------------------------------------------------

    /// <summary>The settings of a virtual machine, or of its checkpoint <paramref name="checkpointId"/>, and what the host offers for them.</summary>
    public async Task<(VmSettings Settings, VmSettingsHost Host)> VmSettingsAsync(
        string vmId, string? checkpointId, CancellationToken cancellationToken = default)
    {
        var host = await VmSettingsHostAsync(cancellationToken).ConfigureAwait(false);
        var settings = await LoadSettingsAsync(vmId, checkpointId, host, cancellationToken).ConfigureAwait(false);
        return (settings, host);
    }

    public async Task<VmSettingsHost> VmSettingsHostAsync(CancellationToken cancellationToken = default)
    {
        var systems = await QueryInAsync(Cimv2Ns, "SELECT * FROM Win32_ComputerSystem", cancellationToken).ConfigureAwait(false);
        var system = systems.FirstOrDefault() ?? throw HvException.NotFound("Host", _config.Host);
        var host = new VmSettingsHost
        {
            Name = system.Text("Name"),
            LogicalProcessors = system.Number<uint>("NumberOfLogicalProcessors"),
            Switches = [.. await ListSwitchesAsync(cancellationToken).ConfigureAwait(false)],
            Sans = [.. await ListVirtualSansAsync(cancellationToken).ConfigureAwait(false)],
        };

        // The host describes the bounds and defaults of settings with instances of their classes.
        var numa = host.Numa;
        var range = host.MemoryRangeMb;
        foreach (var row in await DeviceRowsAsync("Msvm_MemorySettingData", "Definition", cancellationToken).ConfigureAwait(false))
        {
            var instance = row.Text("InstanceID");
            switch (instance[(instance.LastIndexOf('\\') + 1)..])
            {
                case "Default":
                    numa.MaxMemoryMbPerNode = row.Number<ulong>("MaxMemoryBlocksPerNumaNode");
                    break;
                case "Minimum":
                    range.Item1 = row.Number<ulong>("VirtualQuantity");
                    break;
                case "Maximum":
                    range.Item2 = row.Number<ulong>("VirtualQuantity");
                    host.MaxBufferPercent = row.Number<uint>("TargetMemoryBuffer");
                    break;
                default:
                    break;
            }
        }

        foreach (var row in await DeviceRowsAsync("Msvm_ProcessorSettingData", "Definition", cancellationToken).ConfigureAwait(false))
        {
            if (row.Text("InstanceID").EndsWith(@"\Default", StringComparison.Ordinal))
            {
                numa.MaxProcessorsPerNode = row.Number<uint>("MaxProcessorsPerNumaNode");
                numa.MaxNodesPerSocket = row.Number<uint>("MaxNumaNodesPerSocket");
                numa.ThreadsPerCore = row.Number<uint>("HwThreadsPerCore");
            }
        }

        host.Numa = numa;
        host.MemoryRangeMb = range;
        foreach (var row in await DeviceRowsAsync("Msvm_VirtualSystemSettingData", "Definition", cancellationToken).ConfigureAwait(false))
        {
            if (row.Text("InstanceID").Contains(@"\SecureBootTemplateId\", StringComparison.Ordinal))
            {
                host.SecureBootTemplates.Add(new(row.Text("SecureBootTemplateId"), NonEmpty(row.Text("Description"), row.Text("ElementName"))));
            }
        }

        foreach (var row in await QueryAsync("SELECT * FROM Msvm_ResourcePool", cancellationToken).ConfigureAwait(false))
        {
            if (!RowBool(row, "Primordial"))
            {
                host.Pools.Add(new(row.Text("ResourceSubType"), row.Text("PoolID")));
            }
        }

        foreach (var row in await QueryAsync("SELECT * FROM Msvm_DiskDrive", cancellationToken).ConfigureAwait(false))
        {
            // The drives of the virtual machines have the same class.
            if (!IsGuid(row.Text("SystemName")) && FullObjectPath(row) is { } id)
            {
                host.Disks.Add(new HostDevice { Id = id, Name = NonEmpty(row.Text("ElementName"), row.Text("DeviceID")) });
            }
        }

        host.DvdDrives = await HostDvdDrivesAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            host.MakesKeys = await MakesLocalKeysAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.Warn("Cannot read the configuration of the guardian service", e);
            host.MakesKeys = null;
        }

        return host;
    }

    internal async Task<List<HostDevice>> HostDvdDrivesAsync(CancellationToken cancellationToken)
    {
        var rows = await QueryInAsync(Cimv2Ns, "SELECT * FROM Win32_CDROMDrive", cancellationToken).ConfigureAwait(false);
        return
        [
            .. rows.Select(row => new HostDevice
            {
                Id = row.Text("PNPDeviceID"),
                Name = $"{row.Text("Drive")} {row.Text("Name")}".Trim(),
            }),
        ];
    }

    /// <summary>The instances of a class for the settings <paramref name="id"/>.</summary>
    internal Task<List<WmiRow>> DeviceRowsAsync(string className, string id, CancellationToken cancellationToken) =>
        QueryAsync($"SELECT * FROM {className} WHERE InstanceID LIKE 'Microsoft:{id}%'", cancellationToken);

    private async Task<VmSettings> LoadSettingsAsync(
        string vmId, string? checkpointId, VmSettingsHost host, CancellationToken cancellationToken)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var hasCheckpoints = (await new HyperVManager(_wmi).GetCheckpointsAsync(vm, cancellationToken).ConfigureAwait(false)).Count > 0;
        WmiRow system;
        if (checkpointId is not null)
        {
            var checkpoint = await FindCheckpointAsync(vmId, checkpointId, cancellationToken).ConfigureAwait(false);
            system = await _wmi.GetAsync(checkpoint.Path, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            system = await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false);
        }

        var id = TrimMicrosoft(system.Text("InstanceID")).ToUpperInvariant();
        var memoryRows = await DeviceRowsAsync("Msvm_MemorySettingData", id, cancellationToken).ConfigureAwait(false);
        var memory = memoryRows.FirstOrDefault() ?? throw HvException.NotFound("Memory settings", id);
        var processorRows = await DeviceRowsAsync("Msvm_ProcessorSettingData", id, cancellationToken).ConfigureAwait(false);
        var processor = processorRows.FirstOrDefault() ?? throw HvException.NotFound("Processor settings", id);
        var securityRows = await DeviceRowsAsync("Msvm_SecuritySettingData", id, cancellationToken).ConfigureAwait(false);
        var security = securityRows.FirstOrDefault();
        var generation = ParseGeneration(system.Text("VirtualSystemSubType"));
        var comPorts = await DeviceRowsAsync("Msvm_SerialPortSettingData", id, cancellationToken).ConfigureAwait(false);

        var settings = new VmSettings
        {
            Id = id,
            VmId = vmId.ToUpperInvariant(),
            Path = RowPath(system),
            IsCheckpoint = checkpointId is not null,
            HasCheckpoints = hasCheckpoints,
            State = StateOf(vm),
            Name = system.Text("ElementName"),
            Notes = Notes(system),
            CreationTime = Format.FormatDmtfDateTime(system.Text("CreationTime")),
            Generation = generation,
            Version = system.Text("Version"),
            HasNumLock = RowBool(system, "BIOSNumLock"),
            Memory = new MemorySettings
            {
                Path = RowPath(memory),
                IsDynamic = RowBool(memory, "DynamicMemoryEnabled"),
                StartupMb = memory.Number<ulong>("VirtualQuantity"),
                MinimumMb = memory.Number<ulong>("Reservation"),
                MaximumMb = memory.Number<ulong>("Limit"),
                BufferPercent = memory.Number<uint>("TargetMemoryBuffer"),
                Weight = memory.Number<uint>("Weight"),
            },
            Processor = new ProcessorSettings
            {
                Path = RowPath(processor),
                Count = processor.Number<uint>("VirtualQuantity"),
                ReservePercent = Percent(processor, "Reservation"),
                LimitPercent = Percent(processor, "Limit"),
                Weight = processor.Number<uint>("Weight"),
                IsCompatible = RowBool(processor, "LimitProcessorFeatures"),
                LimitsCpuid = RowBool(processor, "LimitCPUID"),
                ExposesVirtualization = RowBool(processor, "ExposeVirtualizationExtensions"),
            },
            Numa = new NumaSettings
            {
                MaxProcessorsPerNode = processor.Number<uint>("MaxProcessorsPerNumaNode"),
                MaxMemoryMbPerNode = memory.Number<ulong>("MaxMemoryBlocksPerNumaNode"),
                MaxNodesPerSocket = processor.Number<uint>("MaxNumaNodesPerSocket"),
                ThreadsPerCore = processor.Number<uint>("HwThreadsPerCore"),
            },
            Security = new SecuritySettings
            {
                Path = security is null ? "" : RowPath(security),
                HasSecureBoot = RowBool(system, "SecureBootEnabled"),
                SecureBootTemplate = system.Text("SecureBootTemplateId"),
                HasTpm = security is not null && RowBool(security, "TpmEnabled"),
                EncryptsState = security is not null && RowBool(security, "EncryptStateAndVmMigrationTraffic"),
                IsShielded = security is not null && RowBool(security, "ShieldingRequested"),
            },
            ComPorts = [.. comPorts.Select(row => new ComPort { Path = RowPath(row), Pipe = FirstStringInArray(row, "Connection") ?? "" })],
            IntegrationServices = await LoadIntegrationServicesAsync(id, cancellationToken).ConfigureAwait(false),
            CheckpointPolicy = CheckpointPolicies.FromCim(system.Number<ushort>("UserSnapshotType")),
            HasAutomaticCheckpoints = RowBool(system, "AutomaticSnapshotsEnabled"),
            CheckpointFolder = system.Text("SnapshotDataRoot"),
            SmartPagingFolder = system.Text("SwapFileDataRoot"),
            StartAction = AutoStartActions.FromCim(system.Number<ushort>("AutomaticStartupAction")),
            StartDelaySecs = Format.ParseWmiIntervalSeconds(system.Text("AutomaticStartupActionDelay")),
            StopAction = AutoStopActions.FromCim(system.Number<ushort>("AutomaticShutdownAction")),
        };
        if (generation == 1)
        {
            if (system.TryGetValue("BootOrder", out var value) && value is Array codes)
            {
                foreach (var code in codes)
                {
                    if (code is not null and not bool and not string && ToUInt64(code) is { } number && number <= ushort.MaxValue)
                    {
                        settings.BiosBootOrder.Add(new BiosBootDevice((ushort)number));
                    }
                }
            }
        }
        else
        {
            settings.BootOrder = await LoadBootOrderAsync(id, system, cancellationToken).ConfigureAwait(false);
        }

        await LoadStorageAsync(id, settings, host, cancellationToken).ConfigureAwait(false);
        settings.NetworkAdapters = await LoadNetworkAdaptersAsync(id, host, cancellationToken).ConfigureAwait(false);
        settings.FibreChannelAdapters = await LoadFibreChannelAdaptersAsync(id, cancellationToken).ConfigureAwait(false);
        if (!settings.IsCheckpoint)
        {
            var info = await VmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false);
            if (info.IsEnabled && info.Mode != ReplicationMode.TestReplica)
            {
                settings.Replication = await ReplicationDetailsAsync(vmId, cancellationToken).ConfigureAwait(false);
            }
        }

        return settings;
    }

    /// <summary>The boot entries, in the order in which the firmware tries them.</summary>
    private async Task<List<BootEntry>> LoadBootOrderAsync(string id, WmiRow system, CancellationToken cancellationToken)
    {
        var entries = new Dictionary<string, BootEntry>(StringComparer.Ordinal);
        foreach (var row in await DeviceRowsAsync("Msvm_BootSourceSettingData", id, cancellationToken).ConfigureAwait(false))
        {
            var instanceId = row.Text("InstanceID");
            entries[instanceId.ToUpperInvariant()] = new BootEntry
            {
                InstanceId = instanceId,
                Kind = BootEntryKinds.FromCode(row.Number<uint>("BootSourceType")),
                Description = NonEmpty(row.Text("BootSourceDescription"), row.Text("ElementName")),
                FirmwarePath = row.Text("FirmwareDevicePath"),
            };
        }

        // An entry that the order leaves out, such as a page of the firmware, is not one to try.
        var order = new List<BootEntry>();
        foreach (var path in ArrayStrings(system, "BootSourceOrder"))
        {
            if (entries.Remove(InstanceId(path).ToUpperInvariant(), out var entry))
            {
                entry.Path = path;
                order.Add(entry);
            }
        }

        return order;
    }

    private async Task LoadStorageAsync(string id, VmSettings settings, VmSettingsHost host, CancellationToken cancellationToken)
    {
        var devices = await DeviceRowsAsync("Msvm_ResourceAllocationSettingData", id, cancellationToken).ConfigureAwait(false);
        var media = await DeviceRowsAsync("Msvm_StorageAllocationSettingData", id, cancellationToken).ConfigureAwait(false);
        foreach (var row in devices)
        {
            ControllerKind kind;
            switch (row.Text("ResourceSubType"))
            {
                case Subtype.Ide:
                    kind = ControllerKind.Ide;
                    break;
                case Subtype.Scsi:
                    kind = ControllerKind.Scsi;
                    break;
                default:
                    continue;
            }

            settings.Controllers.Add(new Controller { Id = row.Text("InstanceID"), Path = RowPath(row), Kind = kind });
        }

        if (settings.Controllers.Any(controller => controller.Kind == ControllerKind.Ide))
        {
            // Hyper-V does not list the key storage drives with their class.
            var system = RelativeObjectPath(settings.Path);
            devices.AddRange(await QueryAsync(
                $"ASSOCIATORS OF {{{system}}} WHERE ResultClass=Msvm_VirtualLogicalUnitSettingData", cancellationToken)
                .ConfigureAwait(false));
        }

        settings.Controllers.Sort((a, b) =>
        {
            var byKind = (a.Kind == ControllerKind.Scsi).CompareTo(b.Kind == ControllerKind.Scsi);
            return byKind != 0 ? byKind : string.CompareOrdinal(a.Id, b.Id);
        });

        foreach (var row in devices)
        {
            var instance = row.Text("InstanceID");
            var inserted = media.FirstOrDefault(media => ParentInstanceId(media).Equals(instance, StringComparison.OrdinalIgnoreCase));
            var subtype = row.Text("ResourceSubType");
            DiskDriveKind kind;
            switch (subtype)
            {
                case Subtype.DiskDrive or Subtype.PhysicalDisk:
                    kind = inserted is not null && RowBool(inserted, "PersistentReservationsSupported")
                        ? DiskDriveKind.SharedDisk
                        : DiskDriveKind.HardDisk;
                    break;
                case Subtype.DvdDrive:
                    kind = DiskDriveKind.Dvd;
                    break;
                case Subtype.KeyStorage:
                    kind = DiskDriveKind.KeyStorage;
                    break;
                case Subtype.FloppyDrive:
                    settings.FloppyDrivePath = RowPath(row);
                    settings.Floppy = (inserted is null ? null : FirstStringInArray(inserted, "HostResource")) ?? "";
                    continue;
                default:
                    continue;
            }

            var resource = FirstStringInArray(inserted ?? row, "HostResource");
            DriveMedia content;
            if (resource is not null && inserted is not null)
            {
                // An image has a path, a drive of the host its Plug and Play identifier.
                content = kind != DiskDriveKind.Dvd
                    || !host.DvdDrives.Any(device => device.Id.Equals(resource, StringComparison.OrdinalIgnoreCase))
                        ? DriveMedia.File(resource)
                        : DriveMedia.Physical(resource);
            }
            else if (resource is not null && subtype == Subtype.PhysicalDisk)
            {
                content = DriveMedia.Physical(KnownDisk(host, resource));
            }
            else
            {
                content = DriveMedia.None;
            }

            var policy = inserted?.Text("StorageQoSPolicyID") ?? "";
            settings.Drives.Add(new Drive
            {
                Id = instance,
                Path = RowPath(row),
                Controller = ParentInstanceId(row),
                Location = uint.TryParse(row.Text("AddressOnParent"), NumberStyles.None, CultureInfo.InvariantCulture, out var location)
                    ? location
                    : 0,
                Kind = kind,
                MediaPath = inserted is null ? "" : RowPath(inserted),
                Media = content,
                Pool = inserted?.Text("PoolID") ?? "",
                MinIops = inserted?.Number<ulong>("IOPSReservation") ?? 0,
                MaxIops = inserted?.Number<ulong>("IOPSLimit") ?? 0,
                QualityPolicy = policy.Trim('{', '}') == NoPolicy ? "" : policy,
            });
        }
    }

    private async Task<List<NetworkAdapter>> LoadNetworkAdaptersAsync(
        string id, VmSettingsHost host, CancellationToken cancellationToken)
    {
        var ports = new List<(WmiRow Row, bool IsLegacy)>();
        foreach (var (className, isLegacy) in new[]
        {
            ("Msvm_SyntheticEthernetPortSettingData", false),
            ("Msvm_EmulatedEthernetPortSettingData", true),
        })
        {
            var rows = await DeviceRowsAsync(className, id, cancellationToken).ConfigureAwait(false);
            ports.AddRange(rows.Select(row => (row, isLegacy)));
        }

        if (ports.Count == 0)
        {
            return [];
        }

        var connections = await DeviceRowsAsync("Msvm_EthernetPortAllocationSettingData", id, cancellationToken).ConfigureAwait(false);
        var vlans = await DeviceRowsAsync(Feature.Vlan, id, cancellationToken).ConfigureAwait(false);
        var securities = await DeviceRowsAsync(Feature.Security, id, cancellationToken).ConfigureAwait(false);
        var offloads = await DeviceRowsAsync(Feature.Offload, id, cancellationToken).ConfigureAwait(false);
        var bandwidths = await DeviceRowsAsync(Feature.Bandwidth, id, cancellationToken).ConfigureAwait(false);
        var failovers = await DeviceRowsAsync("Msvm_FailoverNetworkAdapterSettingData", id, cancellationToken).ConfigureAwait(false);

        var adapters = new List<NetworkAdapter>(ports.Count);
        foreach (var (port, isLegacy) in ports)
        {
            var instance = port.Text("InstanceID");
            var connection = connections.FirstOrDefault(row => ParentInstanceId(row).Equals(instance, StringComparison.OrdinalIgnoreCase));
            var vlan = PartOf(vlans, instance);
            var security = PartOf(securities, instance);
            var offload = PartOf(offloads, instance);
            var bandwidth = PartOf(bandwidths, instance);
            var failover = PartOf(failovers, instance);
            var defaults = new NetworkAdapter(instance, isLegacy, "");
            var isConnected = connection is not null && connection.Number<ushort>("EnabledState") == Enabled;
            var switchId = (isConnected && FirstStringInArray(connection!, "HostResource") is { } resource
                ? ExtractGuid(resource)?.ToUpperInvariant()
                : null) ?? "";
            var (minMbps, maxMbps) = bandwidth is null
                ? (0ul, 0ul)
                : (bandwidth.Number<ulong>("Reservation") / BitsPerMegabit, bandwidth.Number<ulong>("Limit") / BitsPerMegabit);
            defaults.Path = RowPath(port);
            defaults.ConnectionPath = connection is null ? "" : RowPath(connection);
            defaults.Name = NonEmpty(port.Text("ElementName"), defaults.Name);
            defaults.Pool = connection?.Text("PoolID") ?? "";

            // The host may know the switch with another case.
            defaults.Switch = host.Switches.FirstOrDefault(known => known.Id.Equals(switchId, StringComparison.OrdinalIgnoreCase))?.Id
                ?? switchId;
            defaults.VlanId = vlan is not null && vlan.Number<uint>("OperationMode") == VlanAccessMode
                ? vlan.Number<ushort>("AccessVlanId")
                : null;
            defaults.HasStaticMac = RowBool(port, "StaticMacAddress");
            defaults.MacAddress = Format.FormatMacAddress(port.Text("Address"));
            defaults.AllowsMacSpoofing = security is not null && RowBool(security, "AllowMacSpoofing");
            defaults.HasDhcpGuard = security is not null && RowBool(security, "EnableDhcpGuard");
            defaults.HasRouterGuard = security is not null && RowBool(security, "EnableRouterGuard");
            defaults.IsProtected = RowBool(port, "ClusterMonitored");
            defaults.Mirroring = security is null ? PortMirroring.None : PortMirrorings.FromCode(security.Number<byte>("MonitorMode"));
            defaults.AllowsTeaming = security is not null && RowBool(security, "AllowTeaming");
            defaults.HasDeviceNaming = RowBool(port, "DeviceNamingEnabled");
            if (offload is not null)
            {
                defaults.HasVmq = offload.Number<uint>("VMQOffloadWeight") > 0;
                var limit = offload.Number<uint>("IPSecOffloadLimit");
                defaults.IpsecAssociations = limit > 0 ? limit : null;
            }

            defaults.HasSriov = offload is not null && offload.Number<uint>("IOVOffloadWeight") > 0;
            defaults.LimitsBandwidth = minMbps > 0 || maxMbps > 0;
            defaults.MinMbps = minMbps;
            defaults.MaxMbps = maxMbps;
            defaults.TestSwitch = connection?.Text("TestReplicaSwitchName") ?? "";
            defaults.FailoverIpv4 = failover is null ? new() : FailoverAddressOf(failover, false);
            defaults.FailoverIpv6 = failover is null ? new() : FailoverAddressOf(failover, true);
            adapters.Add(defaults);
        }

        return adapters;
    }

    private async Task<List<FibreChannelAdapter>> LoadFibreChannelAdaptersAsync(string id, CancellationToken cancellationToken)
    {
        var ports = await DeviceRowsAsync("Msvm_SyntheticFcPortSettingData", id, cancellationToken).ConfigureAwait(false);
        if (ports.Count == 0)
        {
            return [];
        }

        var connections = await DeviceRowsAsync("Msvm_FcPortAllocationSettingData", id, cancellationToken).ConfigureAwait(false);
        return
        [
            .. ports.Select(port =>
            {
                var instance = port.Text("InstanceID");
                var connection = connections.FirstOrDefault(row => ParentInstanceId(row).Equals(instance, StringComparison.OrdinalIgnoreCase));
                return new FibreChannelAdapter
                {
                    Id = instance,
                    Path = RowPath(port),
                    ConnectionPath = connection is null ? "" : RowPath(connection),
                    Name = NonEmpty(port.Text("ElementName"), "Fibre Channel Adapter"),
                    San = connection?.Text("PoolID") ?? "",
                    Primary = [port.Text("VirtualPortWWNN"), port.Text("VirtualPortWWPN")],
                    Secondary = [port.Text("SecondaryWWNN"), port.Text("SecondaryWWPN")],
                };
            }),
        ];
    }

    /// <summary>New world wide port names from the range of the host.</summary>
    public async Task<List<string>> GenerateWorldWideNamesAsync(uint count, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var output = await RunJobAsync(service, "GenerateWwpn", [("NumberOfWwpns", count)], cancellationToken).ConfigureAwait(false);
        var names = ArrayStrings(output, "GeneratedWwpn");
        return names.Count < count
            ? throw HvException.OperationFailed("GenerateWwpn", 0, "The host has no more world wide port names in its range.")
            : names;
    }

    // ---------------------------------------------------------------------
    // Changing
    // ---------------------------------------------------------------------

    /// <summary>
    /// Make the settings <paramref name="saved"/> of the host as <paramref name="wanted"/>, changing only what differs.
    /// </summary>
    /// <remarks>
    /// <paramref name="saved"/> follows every change that the host accepts, and <paramref name="wanted"/> gets the paths of the
    /// devices it adds: after a failure, another call goes on from there.
    /// </remarks>
    public async Task SaveVmSettingsAsync(VmSettings saved, VmSettings wanted, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(saved);
        ArgumentNullException.ThrowIfNull(wanted);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var hasOtherDevices = wanted.HasOtherDevices(saved);
        await SaveSystemAsync(service, saved, wanted, cancellationToken).ConfigureAwait(false);
        if (saved.IsCheckpoint)
        {
            return;
        }

        await SaveMemoryAsync(service, saved, wanted, cancellationToken).ConfigureAwait(false);
        await SaveProcessorAsync(service, saved, wanted, cancellationToken).ConfigureAwait(false);
        await SaveServicesAsync(service, saved, wanted, cancellationToken).ConfigureAwait(false);
        await SaveStorageAsync(service, saved, wanted, cancellationToken).ConfigureAwait(false);
        await SaveNetworkAdaptersAsync(service, saved, wanted, cancellationToken).ConfigureAwait(false);
        await SaveFibreChannelAdaptersAsync(service, saved, wanted, cancellationToken).ConfigureAwait(false);
        await SaveSecurityAsync(saved, wanted, cancellationToken).ConfigureAwait(false);
        if (!hasOtherDevices && !saved.BootOrder.SequenceEqual(wanted.BootOrder))
        {
            string[] order = [.. wanted.BootOrder.Select(entry => entry.Path)];
            await ModifySystemAsync(service, saved.Path, [("BootSourceOrder", order)], cancellationToken).ConfigureAwait(false);
            saved.BootOrder = [.. wanted.BootOrder.Select(entry => entry with { })];
        }

        await SaveReplicationAsync(saved, wanted, cancellationToken).ConfigureAwait(false);
    }

    internal async Task ModifySystemAsync(
        string service, string path, IReadOnlyList<(string Name, object? Value)> changes, CancellationToken cancellationToken)
    {
        var row = await _wmi.GetAsync(path, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(row, changes, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "ModifySystemSettings", [("SystemSettings", xml)], cancellationToken).ConfigureAwait(false);
    }

    internal async Task ModifyDeviceAsync(
        string service, string path, IReadOnlyList<(string Name, object? Value)> changes, CancellationToken cancellationToken)
    {
        if (changes.Count == 0)
        {
            return;
        }

        var row = await _wmi.GetAsync(path, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(row, changes, cancellationToken).ConfigureAwait(false);
        await ModifyResourceSettingsAsync(service, [xml], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Add a device from the defaults of its type. Returns its path.</summary>
    private async Task<string> AddDeviceAsync(
        string service, string system, string subtype, IReadOnlyList<(string Name, object? Value)> changes, CancellationToken cancellationToken)
    {
        var template = await DefaultResourceTemplateAsync(subtype, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(template, changes, cancellationToken).ConfigureAwait(false);
        var output = await AddResourceSettingsAsync(service, system, [xml], cancellationToken).ConfigureAwait(false);
        return FirstReferenceInArray(output, "ResultingResourceSettings")
            ?? throw HvException.OperationFailed("AddResourceSettings", 0, $"Hyper-V does not tell which device it added ({subtype}).");
    }

    private async Task RemoveDevicesAsync(string service, IEnumerable<string> paths, CancellationToken cancellationToken)
    {
        // One after the other: what is in a drive goes before the drive.
        foreach (var path in paths.Where(path => path.Length != 0))
        {
            await RemoveResourceSettingsAsync(service, [path], cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task SaveSystemAsync(string service, VmSettings saved, VmSettings wanted, CancellationToken cancellationToken)
    {
        var changes = new List<(string Name, object? Value)>();
        if (saved.Name != wanted.Name)
        {
            changes.Add(("ElementName", wanted.Name.Trim()));
        }

        if (saved.Notes != wanted.Notes)
        {
            changes.Add(("Notes", NotesValue(wanted.Notes)));
        }

        if (!saved.IsCheckpoint)
        {
            if (saved.HasNumLock != wanted.HasNumLock)
            {
                changes.Add(("BIOSNumLock", wanted.HasNumLock));
            }

            if (!saved.BiosBootOrder.SequenceEqual(wanted.BiosBootOrder))
            {
                changes.Add(("BootOrder", wanted.BiosBootOrder.Select(device => device.Code).ToArray()));
            }

            if (saved.Security.HasSecureBoot != wanted.Security.HasSecureBoot)
            {
                changes.Add(("SecureBootEnabled", wanted.Security.HasSecureBoot));
            }

            if (saved.Security.SecureBootTemplate != wanted.Security.SecureBootTemplate)
            {
                changes.Add(("SecureBootTemplateId", wanted.Security.SecureBootTemplate.Trim()));
            }

            if (saved.CheckpointPolicy != wanted.CheckpointPolicy)
            {
                changes.Add(("UserSnapshotType", (ushort)wanted.CheckpointPolicy));
            }

            if (saved.HasAutomaticCheckpoints != wanted.HasAutomaticCheckpoints)
            {
                changes.Add(("AutomaticSnapshotsEnabled", wanted.HasAutomaticCheckpoints));
            }

            if (saved.CheckpointFolder != wanted.CheckpointFolder)
            {
                changes.Add(("SnapshotDataRoot", wanted.CheckpointFolder.Trim()));
            }

            if (saved.SmartPagingFolder != wanted.SmartPagingFolder)
            {
                changes.Add(("SwapFileDataRoot", wanted.SmartPagingFolder.Trim()));
            }

            if (saved.StartAction != wanted.StartAction)
            {
                changes.Add(("AutomaticStartupAction", (ushort)wanted.StartAction));
            }

            if (saved.StartDelaySecs != wanted.StartDelaySecs)
            {
                changes.Add(("AutomaticStartupActionDelay", Format.FormatDmtfIntervalSeconds(wanted.StartDelaySecs)));
            }

            if (saved.StopAction != wanted.StopAction)
            {
                changes.Add(("AutomaticShutdownAction", (ushort)wanted.StopAction));
            }
        }

        if (changes.Count == 0)
        {
            return;
        }

        await ModifySystemAsync(service, saved.Path, changes, cancellationToken).ConfigureAwait(false);
        saved.Name = wanted.Name;
        saved.Notes = wanted.Notes;
        saved.HasNumLock = wanted.HasNumLock;
        saved.BiosBootOrder = [.. wanted.BiosBootOrder];
        saved.Security.HasSecureBoot = wanted.Security.HasSecureBoot;
        saved.Security.SecureBootTemplate = wanted.Security.SecureBootTemplate;
        saved.CheckpointPolicy = wanted.CheckpointPolicy;
        saved.HasAutomaticCheckpoints = wanted.HasAutomaticCheckpoints;
        saved.CheckpointFolder = wanted.CheckpointFolder;
        saved.SmartPagingFolder = wanted.SmartPagingFolder;
        saved.StartAction = wanted.StartAction;
        saved.StartDelaySecs = wanted.StartDelaySecs;
        saved.StopAction = wanted.StopAction;
    }

    private async Task SaveMemoryAsync(string service, VmSettings saved, VmSettings wanted, CancellationToken cancellationToken)
    {
        var memory = wanted.Memory;
        if (!memory.IsDynamic && memory.StartupMb != saved.Memory.StartupMb)
        {
            // Hyper-V keeps the bounds of dynamic memory, and refuses a size out of them.
            memory.MinimumMb = Math.Min(memory.MinimumMb, memory.StartupMb);
            memory.MaximumMb = Math.Max(memory.MaximumMb, memory.StartupMb);
        }

        var changes = new List<(string Name, object? Value)>();
        if (saved.Memory.IsDynamic != memory.IsDynamic)
        {
            changes.Add(("DynamicMemoryEnabled", memory.IsDynamic));
        }

        foreach (var (name, old, @new) in new[]
        {
            ("VirtualQuantity", saved.Memory.StartupMb, memory.StartupMb),
            ("Reservation", saved.Memory.MinimumMb, memory.MinimumMb),
            ("Limit", saved.Memory.MaximumMb, memory.MaximumMb),
            ("MaxMemoryBlocksPerNumaNode", saved.Numa.MaxMemoryMbPerNode, wanted.Numa.MaxMemoryMbPerNode),
        })
        {
            if (old != @new)
            {
                changes.Add((name, @new));
            }
        }

        if (saved.Memory.BufferPercent != memory.BufferPercent)
        {
            changes.Add(("TargetMemoryBuffer", memory.BufferPercent));
        }

        if (saved.Memory.Weight != memory.Weight)
        {
            changes.Add(("Weight", memory.Weight));
        }

        // Dynamic memory and a virtual NUMA topology exclude each other: the one goes before the other comes.
        var (wasDynamic, isDynamic) = (saved.Memory.IsDynamic, memory.IsDynamic);
        if (isDynamic && !wasDynamic)
        {
            await ModifySystemAsync(service, saved.Path, [("VirtualNumaEnabled", false)], cancellationToken).ConfigureAwait(false);
        }

        await ModifyDeviceAsync(service, saved.Memory.Path, changes, cancellationToken).ConfigureAwait(false);
        if (wasDynamic && !isDynamic)
        {
            await ModifySystemAsync(service, saved.Path, [("VirtualNumaEnabled", true)], cancellationToken).ConfigureAwait(false);
        }

        saved.Memory = memory with { };
        var numa = saved.Numa;
        numa.MaxMemoryMbPerNode = wanted.Numa.MaxMemoryMbPerNode;
        saved.Numa = numa;
    }

    private async Task SaveProcessorAsync(string service, VmSettings saved, VmSettings wanted, CancellationToken cancellationToken)
    {
        var (old, @new) = (saved.Processor, wanted.Processor);
        var changes = new List<(string Name, object? Value)>();
        foreach (var (name, was, now) in new[]
        {
            ("VirtualQuantity", (ulong)old.Count, (ulong)@new.Count),
            ("Reservation", old.ReservePercent * PercentUnit, @new.ReservePercent * PercentUnit),
            ("Limit", old.LimitPercent * PercentUnit, @new.LimitPercent * PercentUnit),
            ("MaxProcessorsPerNumaNode", (ulong)saved.Numa.MaxProcessorsPerNode, (ulong)wanted.Numa.MaxProcessorsPerNode),
            ("MaxNumaNodesPerSocket", (ulong)saved.Numa.MaxNodesPerSocket, (ulong)wanted.Numa.MaxNodesPerSocket),
            ("HwThreadsPerCore", (ulong)saved.Numa.ThreadsPerCore, (ulong)wanted.Numa.ThreadsPerCore),
        })
        {
            if (was != now)
            {
                changes.Add((name, now));
            }
        }

        if (old.Weight != @new.Weight)
        {
            changes.Add(("Weight", @new.Weight));
        }

        foreach (var (name, was, now) in new[]
        {
            ("LimitProcessorFeatures", old.IsCompatible, @new.IsCompatible),
            ("LimitCPUID", old.LimitsCpuid, @new.LimitsCpuid),
            ("ExposeVirtualizationExtensions", old.ExposesVirtualization, @new.ExposesVirtualization),
        })
        {
            if (was != now)
            {
                changes.Add((name, now));
            }
        }

        await ModifyDeviceAsync(service, saved.Processor.Path, changes, cancellationToken).ConfigureAwait(false);
        saved.Processor = @new with { };
        saved.Numa = wanted.Numa;
    }

    /// <summary>Integration services and COM ports.</summary>
    private async Task SaveServicesAsync(string service, VmSettings saved, VmSettings wanted, CancellationToken cancellationToken)
    {
        for (var index = 0; index < Math.Min(saved.IntegrationServices.Count, wanted.IntegrationServices.Count); index++)
        {
            var (old, @new) = (saved.IntegrationServices[index], wanted.IntegrationServices[index]);
            if (old.Enabled != @new.Enabled)
            {
                await ModifyDeviceAsync(service, old.Path, [("EnabledState", @new.Enabled ? Enabled : Disabled)], cancellationToken)
                    .ConfigureAwait(false);
                saved.IntegrationServices[index] = old with { Enabled = @new.Enabled };
            }
        }

        for (var index = 0; index < Math.Min(saved.ComPorts.Count, wanted.ComPorts.Count); index++)
        {
            var (old, @new) = (saved.ComPorts[index], wanted.ComPorts[index]);
            if (old.Pipe != @new.Pipe)
            {
                // A port without a pipe has one that is empty, not none.
                await ModifyDeviceAsync(service, old.Path, [("Connection", new[] { @new.Pipe.Trim() })], cancellationToken)
                    .ConfigureAwait(false);
                old.Pipe = @new.Pipe;
            }
        }
    }

    private async Task SaveStorageAsync(string service, VmSettings saved, VmSettings wanted, CancellationToken cancellationToken)
    {
        // Everything that leaves its place goes first: another drive may take it.
        for (var index = saved.Drives.Count - 1; index >= 0; index--)
        {
            var old = saved.Drives[index];
            var @new = wanted.Drives.Find(drive => drive.Id == old.Id);
            if (@new is not null && !old.IsReplacedBy(@new))
            {
                continue;
            }

            await RemoveDevicesAsync(service, [old.MediaPath, old.Path], cancellationToken).ConfigureAwait(false);
            if (@new is not null)
            {
                @new.Path = "";
                @new.MediaPath = "";
            }

            saved.Drives.RemoveAt(index);
        }

        for (var index = saved.Controllers.Count - 1; index >= 0; index--)
        {
            var old = saved.Controllers[index];
            if (wanted.Controller(old.Id) is null)
            {
                await RemoveDevicesAsync(service, [old.Path], cancellationToken).ConfigureAwait(false);
                saved.Controllers.RemoveAt(index);
            }
        }

        foreach (var controller in wanted.Controllers.Where(controller => controller.Path.Length == 0))
        {
            controller.Path = await AddDeviceAsync(service, saved.Path, Subtype.Scsi, [], cancellationToken).ConfigureAwait(false);
            saved.Controllers.Add(controller with { });
        }

        foreach (var drive in wanted.Drives)
        {
            if (saved.Drive(drive.Id) is { } same && same == drive)
            {
                continue;
            }

            if (drive.Path.Length == 0)
            {
                var parent = saved.Controller(drive.Controller) ?? throw HvException.NotFound("Controller", drive.Controller);
                var changes = new List<(string Name, object? Value)>
                {
                    ("Parent", parent.Path),
                    ("AddressOnParent", drive.Location.ToString(CultureInfo.InvariantCulture)),
                };
                string subtype;
                switch (drive.Kind, drive.Media)
                {
                    case (DiskDriveKind.HardDisk, DriveMedia.PhysicalMedia disk):
                        changes.Add(("HostResource", StringArray(disk.Id)));
                        subtype = Subtype.PhysicalDisk;
                        break;
                    case (DiskDriveKind.HardDisk or DiskDriveKind.SharedDisk, _):
                        subtype = Subtype.DiskDrive;
                        break;
                    case (DiskDriveKind.Dvd, _):
                        subtype = Subtype.DvdDrive;
                        break;
                    default:
                        changes.Add(("Connection", StringArray(KeyStorageConnection)));
                        subtype = Subtype.KeyStorage;
                        break;
                }

                drive.Path = await AddDeviceAsync(service, saved.Path, subtype, changes, cancellationToken).ConfigureAwait(false);

                // The drive is there even when what goes in it is refused.
                saved.Drives.Add(drive with { Media = DriveMedia.None });
            }

            await SaveMediaAsync(service, saved.Path, drive, cancellationToken).ConfigureAwait(false);
            var index = saved.Drives.FindIndex(old => old.Id == drive.Id);
            if (index >= 0)
            {
                saved.Drives[index] = drive with { };
            }
        }

        if (saved.Floppy != wanted.Floppy)
        {
            await SetFloppyMediaAsync(saved.VmId, wanted.Floppy, cancellationToken).ConfigureAwait(false);
            saved.Floppy = wanted.Floppy;
        }
    }

    /// <summary>Make what is in a drive that exists as its settings say.</summary>
    private async Task SaveMediaAsync(string service, string system, Drive drive, CancellationToken cancellationToken)
    {
        string resource;
        switch (drive.Media)
        {
            case DriveMedia.NoMedia:
                await RemoveDevicesAsync(service, [drive.MediaPath], cancellationToken).ConfigureAwait(false);
                drive.MediaPath = "";
                return;
            case DriveMedia.PhysicalMedia disk when !drive.IsDvd:
                await ModifyDeviceAsync(service, drive.Path, [("HostResource", StringArray(disk.Id))], cancellationToken)
                    .ConfigureAwait(false);
                return;
            case DriveMedia.FileMedia file:
                resource = file.Path;
                break;
            case DriveMedia.PhysicalMedia physical:
                resource = physical.Id;
                break;
            default:
                return;
        }

        var changes = new List<(string Name, object? Value)> { ("HostResource", StringArray(resource)) };
        if (!drive.IsDvd)
        {
            changes.AddRange(
            [
                ("PoolID", drive.Pool),
                ("IOPSReservation", drive.MinIops),
                ("IOPSLimit", drive.MaxIops),
                ("StorageQoSPolicyID", NonEmpty(drive.QualityPolicy, NoPolicy)),
                ("PersistentReservationsSupported", drive.Kind == DiskDriveKind.SharedDisk),
            ]);
        }

        if (drive.MediaPath.Length == 0)
        {
            changes.Add(("Parent", drive.Path));
            var subtype = drive.IsDvd ? Subtype.Dvd : Subtype.HardDisk;
            drive.MediaPath = await AddDeviceAsync(service, system, subtype, changes, cancellationToken).ConfigureAwait(false);
            return;
        }

        await ModifyDeviceAsync(service, drive.MediaPath, changes, cancellationToken).ConfigureAwait(false);
    }

    private async Task SaveNetworkAdaptersAsync(string service, VmSettings saved, VmSettings wanted, CancellationToken cancellationToken)
    {
        for (var index = saved.NetworkAdapters.Count - 1; index >= 0; index--)
        {
            var old = saved.NetworkAdapters[index];
            if (wanted.NetworkAdapter(old.Id) is null)
            {
                await RemoveDevicesAsync(service, [old.Path], cancellationToken).ConfigureAwait(false);
                saved.NetworkAdapters.RemoveAt(index);
            }
        }

        foreach (var adapter in wanted.NetworkAdapters)
        {
            if (adapter.Path.Length == 0)
            {
                var subtype = adapter.IsLegacy ? Subtype.LegacyEthernet : Subtype.Ethernet;
                adapter.Path = await AddDeviceAsync(service, saved.Path, subtype, [("ElementName", adapter.Name)], cancellationToken)
                    .ConfigureAwait(false);
                saved.NetworkAdapters.Add(new NetworkAdapter(adapter.Id, adapter.IsLegacy, "") { Path = adapter.Path });
            }

            var index = saved.NetworkAdapters.FindIndex(old => old.Id == adapter.Id);
            if (index < 0)
            {
                continue;
            }

            var old = saved.NetworkAdapters[index];
            if (old == adapter)
            {
                continue;
            }

            await SavePortAsync(service, old, adapter, cancellationToken).ConfigureAwait(false);
            await SaveConnectionAsync(service, saved.Path, old, adapter, cancellationToken).ConfigureAwait(false);
            await SavePortFeaturesAsync(service, old, adapter, cancellationToken).ConfigureAwait(false);
            if (old.FailoverIpv4 != adapter.FailoverIpv4 || old.FailoverIpv6 != adapter.FailoverIpv6)
            {
                await SaveFailoverAddressAsync(saved.VmId, adapter, cancellationToken).ConfigureAwait(false);
            }

            saved.NetworkAdapters[index] = adapter.Copy();
        }
    }

    private async Task SavePortAsync(string service, NetworkAdapter old, NetworkAdapter @new, CancellationToken cancellationToken)
    {
        var changes = new List<(string Name, object? Value)>();
        if (old.HasStaticMac != @new.HasStaticMac)
        {
            changes.Add(("StaticMacAddress", @new.HasStaticMac));
        }

        if (!@new.HasStaticMac && old.HasStaticMac)
        {
            // The host chooses another when it starts the machine, but refuses to keep the static one.
            changes.Add(("Address", ""));
        }
        else if (@new.HasStaticMac && (!old.HasStaticMac || old.MacAddress != @new.MacAddress))
        {
            changes.Add(("Address", HexDigits(@new.MacAddress)));
        }

        if (old.IsProtected != @new.IsProtected)
        {
            changes.Add(("ClusterMonitored", @new.IsProtected));
        }

        if (old.HasDeviceNaming != @new.HasDeviceNaming)
        {
            changes.Add(("DeviceNamingEnabled", @new.HasDeviceNaming));
        }

        await ModifyDeviceAsync(service, @new.Path, changes, cancellationToken).ConfigureAwait(false);
        old.HasStaticMac = @new.HasStaticMac;
        old.MacAddress = @new.MacAddress;
        old.IsProtected = @new.IsProtected;
        old.HasDeviceNaming = @new.HasDeviceNaming;
    }

    /// <summary>The connection of an adapter to a virtual switch. One that is not connected has it too, for its features.</summary>
    private async Task SaveConnectionAsync(
        string service, string system, NetworkAdapter old, NetworkAdapter @new, CancellationToken cancellationToken)
    {
        var isSame = old.Switch == @new.Switch && old.Pool == @new.Pool && old.TestSwitch == @new.TestSwitch;
        if (isSame && @new.ConnectionPath.Length != 0)
        {
            return;
        }

        var switchPath = @new.Switch.Length == 0 ? "" : await SwitchPathAsync(@new.Switch, cancellationToken).ConfigureAwait(false);
        var isConnected = switchPath.Length != 0 || @new.Pool.Length != 0;
        var changes = new List<(string Name, object? Value)>
        {
            ("HostResource", StringArray(switchPath)),
            ("EnabledState", isConnected ? Enabled : Disabled),
            ("PoolID", @new.Pool),
        };
        if (old.TestSwitch != @new.TestSwitch)
        {
            changes.Add(("TestReplicaSwitchName", @new.TestSwitch));
        }

        if (@new.ConnectionPath.Length == 0)
        {
            if (!isConnected)
            {
                // Unlike a change, an addition takes no empty name for "no switch".
                changes.RemoveAll(change => change.Name == "HostResource");
            }

            changes.Add(("Parent", @new.Path));
            @new.ConnectionPath = await AddDeviceAsync(service, system, Subtype.EthernetConnection, changes, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            await ModifyDeviceAsync(service, @new.ConnectionPath, changes, cancellationToken).ConfigureAwait(false);
        }

        old.ConnectionPath = @new.ConnectionPath;
        old.Switch = @new.Switch;
        old.Pool = @new.Pool;
        old.TestSwitch = @new.TestSwitch;
    }

    /// <summary>The path of a virtual switch with its server, as connections hold it.</summary>
    internal async Task<string> SwitchPathAsync(string id, CancellationToken cancellationToken)
    {
        var rows = await QueryAsync($"SELECT * FROM Msvm_VirtualEthernetSwitch WHERE Name='{id}'", cancellationToken).ConfigureAwait(false);
        return (rows.Count > 0 ? FullObjectPath(rows[0]) : null) ?? throw HvException.NotFound("Virtual switch", id);
    }

    private async Task SavePortFeaturesAsync(string service, NetworkAdapter old, NetworkAdapter @new, CancellationToken cancellationToken)
    {
        var connection = @new.ConnectionPath;
        if (old.VlanId != @new.VlanId)
        {
            List<(string Name, object? Value)>? changes = @new.VlanId is { } id
                ? [("OperationMode", VlanAccessMode), ("AccessVlanId", id)]
                : null;
            await SavePortFeatureAsync(service, connection, Feature.Vlan, changes, cancellationToken).ConfigureAwait(false);
            old.VlanId = @new.VlanId;
        }

        static List<(string Name, object? Value)> Security(NetworkAdapter adapter) =>
        [
            ("AllowMacSpoofing", adapter.AllowsMacSpoofing),
            ("EnableDhcpGuard", adapter.HasDhcpGuard),
            ("EnableRouterGuard", adapter.HasRouterGuard),
            ("MonitorMode", adapter.Mirroring.Code()),
            ("AllowTeaming", adapter.AllowsTeaming),
        ];
        if (!Security(old).SequenceEqual(Security(@new)))
        {
            await SavePortFeatureAsync(service, connection, Feature.Security, Security(@new), cancellationToken).ConfigureAwait(false);
        }

        static List<(string Name, object? Value)> Offload(NetworkAdapter adapter) =>
        [
            ("VMQOffloadWeight", adapter.HasVmq ? OffloadWeight : 0u),
            ("IPSecOffloadLimit", adapter.IpsecAssociations ?? 0u),
            ("IOVOffloadWeight", adapter.HasSriov ? OffloadWeight : 0u),
        ];
        if (!Offload(old).SequenceEqual(Offload(@new)))
        {
            await SavePortFeatureAsync(service, connection, Feature.Offload, Offload(@new), cancellationToken).ConfigureAwait(false);
        }

        static List<(string Name, object? Value)>? Bandwidth(NetworkAdapter adapter) => adapter.LimitsBandwidth
            ? [("Reservation", Bits(adapter.MinMbps)), ("Limit", Bits(adapter.MaxMbps))]
            : null;
        static ulong Bits(ulong megabits) => megabits > ulong.MaxValue / BitsPerMegabit ? ulong.MaxValue : megabits * BitsPerMegabit;
        var (was, now) = (Bandwidth(old), Bandwidth(@new));
        if (!(was is null ? now is null : now is not null && was.SequenceEqual(now)))
        {
            await SavePortFeatureAsync(service, connection, Feature.Bandwidth, now, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Add, change, or without <paramref name="changes"/> remove, a feature of the port of a connection.</summary>
    internal async Task SavePortFeatureAsync(
        string service,
        string connection,
        string className,
        IReadOnlyList<(string Name, object? Value)>? changes,
        CancellationToken cancellationToken)
    {
        var connectionId = InstanceId(connection);
        var rows = await DeviceRowsAsync(className, OwnerId(connectionId), cancellationToken).ConfigureAwait(false);
        var row = PartOf(rows, connectionId);
        string method;
        var arguments = new List<(string Name, object? Value)>();
        object feature;
        switch (row, changes)
        {
            case ({ } existing, null):
                method = "RemoveFeatureSettings";
                feature = RowPath(existing);
                break;
            case (null, null):
                return;
            case ({ } existing, { } wanted):
                method = "ModifyFeatureSettings";
                feature = await _wmi.ToCimXmlAsync(existing, wanted, cancellationToken).ConfigureAwait(false);
                break;
            default:
                var defaults = (await DeviceRowsAsync(className, "Definition", cancellationToken).ConfigureAwait(false)).FirstOrDefault()
                    ?? throw HvException.NotFound("Port feature", className);
                method = "AddFeatureSettings";
                arguments.Add(("AffectedConfiguration", connection));
                feature = await _wmi.ToCimXmlAsync(defaults, changes, cancellationToken).ConfigureAwait(false);
                break;
        }

        arguments.Add(("FeatureSettings", new[] { (string)feature }));
        await RunJobAsync(service, method, arguments, cancellationToken).ConfigureAwait(false);
    }

    private async Task SaveFailoverAddressAsync(string vmId, NetworkAdapter adapter, CancellationToken cancellationToken)
    {
        var rows = await DeviceRowsAsync("Msvm_FailoverNetworkAdapterSettingData", vmId, cancellationToken).ConfigureAwait(false);
        var row = PartOf(rows, InstanceId(adapter.Path)) ?? throw HvException.NotFound("Failover TCP/IP settings", adapter.Name);
        var xml = await _wmi.ToCimXmlAsync(row, FailoverChanges(adapter), cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(
            service,
            "SetFailoverNetworkAdapterSettings",
            [("ComputerSystem", vm.Path), ("NetworkSettings", new[] { xml })],
            cancellationToken).ConfigureAwait(false);
    }

    private async Task SaveFibreChannelAdaptersAsync(
        string service, VmSettings saved, VmSettings wanted, CancellationToken cancellationToken)
    {
        for (var index = saved.FibreChannelAdapters.Count - 1; index >= 0; index--)
        {
            var old = saved.FibreChannelAdapters[index];
            if (wanted.FibreChannelAdapter(old.Id) is null)
            {
                await RemoveDevicesAsync(service, [old.Path], cancellationToken).ConfigureAwait(false);
                saved.FibreChannelAdapters.RemoveAt(index);
            }
        }

        foreach (var adapter in wanted.FibreChannelAdapters)
        {
            var index = saved.FibreChannelAdapters.FindIndex(old => old.Id == adapter.Id);
            if (index >= 0 && saved.FibreChannelAdapters[index] == adapter)
            {
                continue;
            }

            List<(string Name, object? Value)> changes =
            [
                ("ElementName", adapter.Name),
                ("VirtualPortWWNN", HexDigits(adapter.Primary[0])),
                ("VirtualPortWWPN", HexDigits(adapter.Primary[1])),
                ("SecondaryWWNN", HexDigits(adapter.Secondary[0])),
                ("SecondaryWWPN", HexDigits(adapter.Secondary[1])),
            ];
            if (index >= 0)
            {
                await ModifyDeviceAsync(service, adapter.Path, changes, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                adapter.Path = await AddDeviceAsync(service, saved.Path, Subtype.FibreChannel, changes, cancellationToken)
                    .ConfigureAwait(false);
                var added = adapter.Copy();
                added.San = "";
                saved.FibreChannelAdapters.Add(added);
                index = saved.FibreChannelAdapters.Count - 1;
            }

            var old = saved.FibreChannelAdapters[index];
            if (old.San != adapter.San)
            {
                if (adapter.San.Length == 0)
                {
                    await RemoveDevicesAsync(service, [adapter.ConnectionPath], cancellationToken).ConfigureAwait(false);
                    adapter.ConnectionPath = "";
                }
                else
                {
                    var connection = new List<(string Name, object? Value)> { ("PoolID", adapter.San) };
                    if (adapter.ConnectionPath.Length == 0)
                    {
                        connection.Add(("Parent", adapter.Path));
                        adapter.ConnectionPath = await AddDeviceAsync(
                            service, saved.Path, Subtype.FibreChannelConnection, connection, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await ModifyDeviceAsync(service, adapter.ConnectionPath, connection, cancellationToken).ConfigureAwait(false);
                    }
                }
            }

            saved.FibreChannelAdapters[index] = adapter.Copy();
        }
    }

    private async Task SaveSecurityAsync(VmSettings saved, VmSettings wanted, CancellationToken cancellationToken)
    {
        var (old, @new) = (saved.Security, wanted.Security);
        if (old == @new || saved.Security.Path.Length == 0)
        {
            return;
        }

        var row = await _wmi.GetAsync(saved.Security.Path, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(SecurityService, cancellationToken).ConfigureAwait(false);
        static bool NeedsKey(SecuritySettings security) => security.HasTpm || security.EncryptsState || security.IsShielded;
        if (NeedsKey(@new) && !NeedsKey(old))
        {
            await EnsureKeyProtectorAsync(service, row, cancellationToken).ConfigureAwait(false);
        }

        var hasKeyStorage = wanted.Drives.Any(drive => drive.Kind == DiskDriveKind.KeyStorage);
        var xml = await _wmi.ToCimXmlAsync(
            row,
            [
                ("TpmEnabled", @new.HasTpm),
                ("EncryptStateAndVmMigrationTraffic", @new.EncryptsState),
                ("ShieldingRequested", @new.IsShielded),
                ("KsdEnabled", hasKeyStorage),
            ],
            cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "ModifySecuritySettings", [("SecuritySettingData", xml)], cancellationToken).ConfigureAwait(false);
        saved.Security = @new with { };
    }

    private async Task SaveReplicationAsync(VmSettings saved, VmSettings wanted, CancellationToken cancellationToken)
    {
        if (saved.Replication is not { } old || wanted.Replication is not { } @new)
        {
            return;
        }

        if (old.Settings != @new.Settings)
        {
            await ModifyReplicationSettingsAsync(wanted.VmId, @new.Settings, cancellationToken).ConfigureAwait(false);
            old = old with { Settings = @new.Settings };
            saved.Replication = old;
        }

        if (@new.ExtendedSettings is { } settings && old.ExtendedSettings != @new.ExtendedSettings)
        {
            await ModifyReplicationSettingsAsync(wanted.VmId, settings, cancellationToken).ConfigureAwait(false);
            saved.Replication = old with { ExtendedSettings = @new.ExtendedSettings };
        }
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    /// <summary>An array with <paramref name="text"/>, or empty without text.</summary>
    internal static string[] StringArray(string text)
    {
        text = text.Trim();
        return text.Length == 0 ? [] : [text];
    }

    private static uint Percent(WmiRow row, string property)
    {
        var value = row.Number<ulong>(property) / PercentUnit;
        return value > uint.MaxValue ? 100u : (uint)value;
    }

    private static string TrimMicrosoft(string text)
    {
        while (text.StartsWith("Microsoft:", StringComparison.Ordinal))
        {
            text = text["Microsoft:".Length..];
        }

        return text;
    }

    private static ulong? ToUInt64(object value)
    {
        try
        {
            return Convert.ToUInt64(value, CultureInfo.InvariantCulture);
        }
        catch (Exception e) when (e is OverflowException or InvalidCastException or FormatException)
        {
            return null;
        }
    }

    /// <summary>The <c>InstanceID</c> in the path of an instance; empty without one.</summary>
    internal static string InstanceId(string path) =>
        PathParts.Parse(path)?.Keys.FirstOrDefault(k => k.Name.Equals("InstanceID", StringComparison.OrdinalIgnoreCase)).Value
            ?? "";

    /// <summary>The identifier of the virtual machine or of the switch that a device with this <c>InstanceID</c> belongs to.</summary>
    internal static string OwnerId(string instance)
    {
        var id = instance.AsSpan();
        while (id.StartsWith("Microsoft:", StringComparison.Ordinal))
        {
            id = id["Microsoft:".Length..];
        }

        var slash = id.IndexOf('\\');
        return (slash >= 0 ? id[..slash] : id).ToString();
    }

    internal static string ParentInstanceId(WmiRow row) => InstanceId(row.Text("Parent"));

    /// <summary>The row whose <c>InstanceID</c> continues that of a device.</summary>
    internal static WmiRow? PartOf(IEnumerable<WmiRow> rows, string device) =>
        rows.FirstOrDefault(row =>
        {
            var id = row.Text("InstanceID");
            return id.Length > device.Length
                && id.StartsWith(device, StringComparison.OrdinalIgnoreCase)
                && id[device.Length] == '\\';
        });

    /// <summary>
    /// The disk of <paramref name="host"/> at a path, which may have its keys in another order. One that is not there any more
    /// is added to the list, to show it.
    /// </summary>
    internal static string KnownDisk(VmSettingsHost host, string path)
    {
        static SortedDictionary<string, string>? Key(string path)
        {
            if (PathParts.Parse(path) is not { } parts)
            {
                return null;
            }

            var keys = new SortedDictionary<string, string>(StringComparer.Ordinal);
            foreach (var (name, value) in parts.Keys)
            {
                keys[name.ToLowerInvariant()] = value.ToLowerInvariant();
            }

            return keys;
        }

        var wanted = Key(path);
        if (wanted is not null && host.Disks.Find(disk => Key(disk.Id) is { } keys && keys.SequenceEqual(wanted)) is { } disk)
        {
            return disk.Id;
        }

        host.Disks.Add(new HostDevice { Id = path, Name = "Disk that is not available" });
        return path;
    }

    /// <summary>The address for one version of IP: the arrays of the row mix both.</summary>
    private static FailoverAddress FailoverAddressOf(WmiRow row, bool isIpv6)
    {
        var protocol = row.Number<ushort>("ProtocolIFType");
        var own = isIpv6 ? FailoverIpv6 : FailoverIpv4;
        var addresses = ArrayStrings(row, "IPAddresses");
        var position = addresses.FindIndex(address => address.Contains(':', StringComparison.Ordinal) == isIpv6);
        if (position < 0)
        {
            return new();
        }

        List<string> OfVersion(string name) =>
            [.. ArrayStrings(row, name).Where(item => item.Contains(':', StringComparison.Ordinal) == isIpv6)];
        var subnets = ArrayStrings(row, "Subnets");
        var dns = OfVersion("DNSServers");
        return new FailoverAddress
        {
            IsUsed = protocol == own || protocol == FailoverBoth,
            Address = addresses[position],
            Subnet = position < subnets.Count ? subnets[position] : "",
            Gateway = OfVersion("DefaultGateways").FirstOrDefault() ?? "",
            PreferredDns = dns.Count > 0 ? dns[0] : "",
            AlternateDns = dns.Count > 1 ? dns[1] : "",
        };
    }

    internal static List<(string Name, object? Value)> FailoverChanges(NetworkAdapter adapter)
    {
        var (ipv4, ipv6) = (adapter.FailoverIpv4, adapter.FailoverIpv6);
        var used = new[] { ipv4, ipv6 }.Where(address => address.IsUsed).ToList();
        static string[] All(IEnumerable<string> values) => [.. values.Select(value => value.Trim()).Where(value => value.Length != 0)];
        var protocol = (ipv4.IsUsed, ipv6.IsUsed) switch
        {
            (false, true) => FailoverIpv6,
            (true, true) => FailoverBoth,
            _ => FailoverIpv4,
        };
        return
        [
            ("ProtocolIFType", protocol),

            // Without an address, the replica keeps what the guest has.
            ("DHCPEnabled", false),
            ("IPAddresses", All(used.Select(address => address.Address))),
            ("Subnets", All(used.Select(address => address.Subnet))),
            ("DefaultGateways", All(used.Select(address => address.Gateway))),
            ("DNSServers", All(used.SelectMany(address => new[] { address.PreferredDns, address.AlternateDns }))),
        ];
    }
}
