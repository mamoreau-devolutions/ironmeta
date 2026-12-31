using System.Globalization;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

public sealed partial class HyperVClient
{
    // -------------------------------------------------------------------------
    // Host Settings & Physical GPUs
    // -------------------------------------------------------------------------

    public async Task<HostSettings> GetHostSettingsAsync(CancellationToken cancellationToken = default)
    {
        var row = await QueryFirstAsync(
            "SELECT * FROM Msvm_VirtualSystemManagementServiceSettingData",
            cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Host Msvm_VirtualSystemManagementServiceSettingData not found.");

        var instanceId = Text(row, "InstanceID");
        var hostName = instanceId.StartsWith("Microsoft:", StringComparison.OrdinalIgnoreCase)
            ? instanceId["Microsoft:".Length..]
            : Config.Label;

        var settings = new HostSettings
        {
            ServiceSettingPath = RequirePath(row),
            HostName = hostName,
            DefaultVhdPath = Text(row, "DefaultVirtualHardDiskPath"),
            DefaultVmPath = Text(row, "DefaultExternalDataRoot"),
            NumaSpanningEnabled = Bool(row, "NumaSpanningEnabled"),
            EnhancedSessionModeEnabled = Bool(row, "EnhancedSessionModeEnabled"),
            MinMacAddress = Formatting.FormatMacAddress(Text(row, "MinimumMacAddress")),
            MaxMacAddress = Formatting.FormatMacAddress(Text(row, "MaximumMacAddress")),
            MinWwpnAddress = Text(row, "MinimumWWPNAddress"),
            MaxWwpnAddress = Text(row, "MaximumWWPNAddress"),
            CurrentWwnnAddress = Text(row, "CurrentWWNNAddress"),
            MaxLiveMigrations = 2,
            MaxStorageMigrations = 2,
            LiveMigrationAuthType = 1,
        };

        var mig = await QueryFirstSafeAsync(
            "SELECT * FROM Msvm_VirtualSystemMigrationServiceSettingData", cancellationToken).ConfigureAwait(false);
        if (mig is not null)
        {
            settings = settings with
            {
                MigrationSettingPath = mig.Path,
                LiveMigrationEnabled = Bool(mig, "EnableVirtualSystemMigration"),
                MaxLiveMigrations = Uint32(mig, "MaximumActiveVirtualSystemMigration"),
                MaxStorageMigrations = Uint32(mig, "MaximumActiveStorageMigration"),
                LiveMigrationCompression = Bool(mig, "EnableCompression"),
                LiveMigrationSmb = Bool(mig, "EnableSmbTransport"),
                LiveMigrationAuthType = Uint16(mig, "AuthenticationType"),
            };
        }

        var migNets = await QuerySafeAsync(
            "SELECT * FROM Msvm_VirtualSystemMigrationNetworkSettingData", cancellationToken).ConfigureAwait(false);
        foreach (var r in migNets)
        {
            settings.MigrationNetworks.Add(new HostMigrationNetwork(
                r.Path ?? "",
                Text(r, "SubnetNumber"),
                (byte)Uint16(r, "PrefixLength"),
                Uint32(r, "Metric")));
        }

        var gpus = await ListPhysicalGpusAsync(cancellationToken).ConfigureAwait(false);
        settings.PhysicalGpus.AddRange(gpus);

        var rep = await QueryFirstSafeAsync(
            "SELECT * FROM Msvm_ReplicationServiceSettingData", cancellationToken).ConfigureAwait(false);
        if (rep is not null)
        {
            var allowedAuth = Uint16(rep, "AllowedAuthenticationType");
            settings = settings with
            {
                Replication = new HostReplicationSettings
                {
                    SettingPath = rep.Path ?? "",
                    RecoveryServerEnabled = Bool(rep, "RecoveryServerEnabled"),
                    KerberosHttpEnabled = allowedAuth is 1 or 3,
                    HttpPort = Uint16(rep, "HttpPort"),
                    CertHttpsEnabled = allowedAuth is 2 or 3,
                    HttpsPort = Uint16(rep, "HttpsPort"),
                    CertThumbprint = Text(rep, "CertificateThumbPrint"),
                    AllowAnyAuthenticatedServer = Bool(rep, "AllowAnyAuthenticatedServer"),
                    DefaultStorageLocation = Text(rep, "DefaultStorageLocation"),
                },
            };
        }

        var authRows = await QuerySafeAsync(
            "SELECT * FROM Msvm_ReplicationAuthorizationSettingData", cancellationToken).ConfigureAwait(false);
        foreach (var r in authRows)
        {
            settings.ReplicationAuthEntries.Add(new ReplicationAuthEntry(
                r.Path ?? "",
                Text(r, "AllowedPrimarySystem"),
                Text(r, "StorageLocaction"),
                Text(r, "TrustGroup")));
        }

        return settings;
    }

    public async Task<IReadOnlyList<PhysicalGpuInfo>> ListPhysicalGpusAsync(CancellationToken cancellationToken = default)
    {
        var gpus = new List<PhysicalGpuInfo>();
        var partRows = await QuerySafeAsync("SELECT * FROM Msvm_PartitionableGpu", cancellationToken).ConfigureAwait(false);
        foreach (var r in partRows)
        {
            gpus.Add(new PhysicalGpuInfo
            {
                Name = NonEmpty(Text(r, "ElementName"), Text(r, "Name")),
                DevicePath = Text(r, "Name"),
                Partitionable = true,
                AvailableVramMb = Uint64(r, "AvailableVRAM") / (1024 * 1024),
                MaxPartitions = Uint32(r, "PartitionCount"),
            });
        }

        if (gpus.Count == 0)
        {
            try
            {
                var vidRows = await QueryInAsync(
                    CimV2Ns,
                    "SELECT Name, PNPDeviceID, AdapterRAM FROM Win32_VideoController",
                    cancellationToken).ConfigureAwait(false);
                foreach (var r in vidRows)
                {
                    gpus.Add(new PhysicalGpuInfo
                    {
                        Name = Text(r, "Name"),
                        DevicePath = Text(r, "PNPDeviceID"),
                        Partitionable = false,
                        AvailableVramMb = Uint64(r, "AdapterRAM") / (1024 * 1024),
                        MaxPartitions = 0,
                    });
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
            }
        }

        return gpus;
    }

    public async Task SaveHostSettingsAsync(HostSettings settings, CancellationToken cancellationToken = default)
    {
        var current = await _hvRows.GetRowAsync(settings.ServiceSettingPath, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(
            current,
            [
                ("DefaultVirtualHardDiskPath", settings.DefaultVhdPath),
                ("DefaultExternalDataRoot", settings.DefaultVmPath),
                ("NumaSpanningEnabled", settings.NumaSpanningEnabled),
                ("EnhancedSessionModeEnabled", settings.EnhancedSessionModeEnabled),
                ("MinimumMacAddress", Formatting.StripMacSeparators(settings.MinMacAddress)),
                ("MaximumMacAddress", Formatting.StripMacSeparators(settings.MaxMacAddress)),
            ],
            cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "ModifyServiceSettings", [("SettingData", xml)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        if (!string.IsNullOrEmpty(settings.MigrationSettingPath))
        {
            var migRow = await _hvRows.GetRowAsync(settings.MigrationSettingPath, cancellationToken).ConfigureAwait(false);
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
            var migSvc = await SingletonServiceAsync(MigrationService, cancellationToken).ConfigureAwait(false);
            await _jobs.RunAsync(migSvc, "ModifyServiceSettings", [("SettingData", migXml)], cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }

        if (!string.IsNullOrEmpty(settings.Replication.SettingPath))
        {
            var repRow = await _hvRows.GetRowAsync(settings.Replication.SettingPath, cancellationToken).ConfigureAwait(false);
            ushort authType = (settings.Replication.KerberosHttpEnabled, settings.Replication.CertHttpsEnabled) switch
            {
                (true, true) => 3,
                (false, true) => 2,
                _ => 1,
            };
            var repXml = await _wmi.ToCimXmlAsync(
                repRow,
                [
                    ("RecoveryServerEnabled", settings.Replication.RecoveryServerEnabled),
                    ("AllowedAuthenticationType", authType),
                    ("HttpPort", settings.Replication.HttpPort),
                    ("HttpsPort", settings.Replication.HttpsPort),
                    ("CertificateThumbPrint", settings.Replication.CertThumbprint),
                    ("AllowAnyAuthenticatedServer", settings.Replication.AllowAnyAuthenticatedServer),
                    ("DefaultStorageLocation", settings.Replication.DefaultStorageLocation),
                ],
                cancellationToken).ConfigureAwait(false);
            var repSvc = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
            await _jobs.RunAsync(repSvc, "ModifyServiceSettings", [("SettingData", repXml)], cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }
    }

    public async Task AddReplicationAuthEntryAsync(
        string primaryServer, string storageLocation, string trustGroup, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(primaryServer) || string.IsNullOrWhiteSpace(storageLocation))
        {
            throw new ArgumentException("Primary server and storage location are required.");
        }

        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        var xml = await CimXmlAsync(
            "Msvm_ReplicationAuthorizationSettingData",
            [
                ("AllowedPrimarySystem", primaryServer.Trim()),
                ("StorageLocaction", storageLocation.Trim()),
                ("TrustGroup", trustGroup.Trim()),
            ],
            cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "AddAuthorizationEntry", [("AuthorizationEntry", xml)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task RemoveReplicationAuthEntryAsync(
        string allowedPrimaryServer, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(
            service,
            "RemoveAuthorizationEntry",
            [("AllowedPrimarySystem", allowedPrimaryServer)],
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task AddMigrationNetworkAsync(
        string subnet, byte prefixLength, uint metric, CancellationToken cancellationToken = default)
    {
        var trimmed = subnet.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("Migration subnet cannot be empty.", nameof(subnet));
        }

        if (prefixLength > 128)
        {
            throw new ArgumentOutOfRangeException(nameof(prefixLength), "Prefix length must be 0..128.");
        }

        var service = await SingletonServiceAsync(MigrationService, cancellationToken).ConfigureAwait(false);
        var xml = await CimXmlAsync(
            "Msvm_VirtualSystemMigrationNetworkSettingData",
            [
                ("SubnetNumber", trimmed),
                ("PrefixLength", prefixLength),
                ("Metric", metric),
                ("Tags", new[] { "Microsoft:MigrationNetwork" }),
            ],
            cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(
            service,
            "AddNetworkSettings",
            [("NetworkSettings", new[] { xml })],
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task RemoveMigrationNetworkAsync(
        string networkPath, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(networkPath))
        {
            throw new ArgumentException("Migration network path is missing.", nameof(networkPath));
        }

        var service = await SingletonServiceAsync(MigrationService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(
            service,
            "RemoveNetworkSettings",
            [("NetworkSettings", new[] { networkPath })],
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task SaveMacAddressRangeAsync(string minMac, string maxMac, CancellationToken cancellationToken = default)
    {
        var row = await QueryFirstAsync(
            "SELECT * FROM Msvm_VirtualSystemManagementServiceSettingData", cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Host Msvm_VirtualSystemManagementServiceSettingData not found.");
        var xml = await _wmi.ToCimXmlAsync(
            row,
            [
                ("MinimumMacAddress", Formatting.StripMacSeparators(minMac)),
                ("MaximumMacAddress", Formatting.StripMacSeparators(maxMac)),
            ],
            cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "ModifyServiceSettings", [("SettingData", xml)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task SaveFcWwnRangeAsync(
        string wwnn, string minWwpn, string maxWwpn, CancellationToken cancellationToken = default)
    {
        var row = await QueryFirstAsync(
            "SELECT * FROM Msvm_VirtualSystemManagementServiceSettingData", cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException("Host Msvm_VirtualSystemManagementServiceSettingData not found.");
        var xml = await _wmi.ToCimXmlAsync(
            row,
            [
                ("CurrentWWNNAddress", Formatting.StripMacSeparators(wwnn)),
                ("MinimumWWPNAddress", Formatting.StripMacSeparators(minWwpn)),
                ("MaximumWWPNAddress", Formatting.StripMacSeparators(maxWwpn)),
            ],
            cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "ModifyServiceSettings", [("SettingData", xml)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    // -------------------------------------------------------------------------
    // Full VM Hardware & Management Settings
    // -------------------------------------------------------------------------

    public async Task<VmFullConfig> LoadVmConfigAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var id = vmId.ToUpperInvariant();
        var vssd = await RealizedVssdAsync(id, cancellationToken).ConfigureAwait(false);
        var vssdPath = RequirePath(vssd);
        var generation = ParseGeneration(Text(vssd, "VirtualSystemSubType"));

        var memRow = await QueryFirstAsync(
            $"SELECT * FROM Msvm_MemorySettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException($"Msvm_MemorySettingData not found for VM '{id}'.");
        var memory = new VmMemoryDetails
        {
            DynamicMemoryEnabled = Bool(memRow, "DynamicMemoryEnabled"),
            StartupMb = Uint64(memRow, "VirtualQuantity"),
            MinimumMb = Uint64(memRow, "Reservation"),
            MaximumMb = Uint64(memRow, "Limit"),
            BufferPercent = Uint32(memRow, "TargetMemoryBuffer"),
            Weight = Uint32(memRow, "Weight"),
            AssignedMb = Uint64(memRow, "VirtualQuantity"),
        };

        var procRow = await QueryFirstAsync(
            $"SELECT * FROM Msvm_ProcessorSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException($"Msvm_ProcessorSettingData not found for VM '{id}'.");
        var processor = new VmProcessorConfig
        {
            Path = RequirePath(procRow),
            VirtualProcessors = Uint32(procRow, "VirtualQuantity"),
            ReservePercent = Uint32(procRow, "Reservation") / 1000,
            LimitPercent = Uint32(procRow, "Limit") / 1000,
            Weight = Uint32(procRow, "Weight"),
            CompatibilityForMigration = Bool(procRow, "LimitProcessorFeatures"),
            LimitCpuid = Bool(procRow, "LimitCPUID"),
            ExposeVirtualizationExtensions = Bool(procRow, "ExposeVirtualizationExtensions"),
            HwThreadsPerCore = Uint32(procRow, "HwThreadsPerCore"),
            MaxProcessorsPerNumaNode = Uint32(procRow, "MaxProcessorsPerNumaNode"),
            MaxMemoryMbPerNumaNode = Uint64(memRow, "MaxMemoryBlocksPerNumaNode"),
            MaxNumaNodesPerSocket = Uint32(procRow, "MaxNumaNodesPerSocket"),
        };

        var security = new VmSecurityConfig
        {
            SecureBootEnabled = Bool(vssd, "SecureBootEnabled"),
            SecureBootTemplateId = Text(vssd, "SecureBootTemplateId"),
        };
        var secRow = await QueryFirstSafeAsync(
            $"SELECT * FROM Msvm_SecuritySettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        if (secRow is not null)
        {
            security = security with
            {
                Path = secRow.Path ?? "",
                TpmEnabled = Bool(secRow, "TpmEnabled"),
                EncryptStateAndMigration = Bool(secRow, "EncryptStateAndVmMigrationTraffic"),
                Shielded = Bool(secRow, "ShieldingRequested"),
            };
        }

        List<string> bootOrder;
        List<string> bootSourcePaths;
        if (generation == 1)
        {
            bootOrder = ParseGen1BootOrder(vssd);
            bootSourcePaths = [];
        }
        else
        {
            (bootOrder, bootSourcePaths) = await LoadGen2BootOrderAsync(id, cancellationToken).ConfigureAwait(false);
        }

        var floppyPath = generation == 1
            ? await LoadFloppyPathAsync(id, cancellationToken).ConfigureAwait(false)
            : "";
        var controllers = await LoadStorageControllersAsync(id, cancellationToken).ConfigureAwait(false);
        var adapters = (await GetVmNetworkAdaptersAsync(id, cancellationToken).ConfigureAwait(false)).ToList();
        var fcAdapters = await LoadFcAdaptersAsync(id, cancellationToken).ConfigureAwait(false);
        var comPorts = await LoadComPortsAsync(id, cancellationToken).ConfigureAwait(false);
        var integrationServices = await LoadIntegrationServicesAsync(id, cancellationToken).ConfigureAwait(false);

        return new VmFullConfig
        {
            VmId = id,
            VssdPath = vssdPath,
            Name = Text(vssd, "ElementName"),
            Notes = Text(vssd, "Notes"),
            Generation = generation,
            ConfigurationVersion = Text(vssd, "Version"),
            BiosNumLock = Bool(vssd, "BIOSNumLock"),
            BootOrder = bootOrder,
            BootSourcePaths = bootSourcePaths,
            FloppyPath = floppyPath,
            MemoryPath = RequirePath(memRow),
            Memory = memory,
            Processor = processor,
            Security = security,
            Controllers = controllers,
            NetworkAdapters = adapters,
            FcAdapters = fcAdapters,
            ComPorts = comPorts,
            IntegrationServices = integrationServices,
            CheckpointPolicy = PolicyLabelExtensions.CheckpointPolicyFromCim(Uint16(vssd, "UserSnapshotType")),
            AutomaticCheckpointsEnabled = Bool(vssd, "AutomaticSnapshotsEnabled"),
            CheckpointFileLocation = Text(vssd, "SnapshotDataRoot"),
            SmartPagingFileLocation = Text(vssd, "SwapFileDataRoot"),
            AutoStartAction = PolicyLabelExtensions.AutoStartFromCim(Uint16(vssd, "AutomaticStartupAction")),
            AutoStartDelaySecs = Formatting.ParseWmiIntervalSeconds(Text(vssd, "AutomaticStartupActionDelay")),
            AutoStopAction = PolicyLabelExtensions.AutoStopFromCim(Uint16(vssd, "AutomaticShutdownAction")),
        };
    }

    public async Task SaveVmConfigAsync(VmFullConfig cfg, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);

        // 1. VSSD
        var vssd = await _hvRows.GetRowAsync(cfg.VssdPath, cancellationToken).ConfigureAwait(false);
        var vssdChanges = new List<(string Name, object? Value)>
        {
            ("ElementName", cfg.Name),
            ("Notes", cfg.Notes),
            ("UserSnapshotType", (ushort)cfg.CheckpointPolicy),
            ("AutomaticSnapshotsEnabled", cfg.AutomaticCheckpointsEnabled),
            ("SnapshotDataRoot", cfg.CheckpointFileLocation),
            ("SwapFileDataRoot", cfg.SmartPagingFileLocation),
            ("AutomaticStartupAction", (ushort)cfg.AutoStartAction),
            ("AutomaticStartupActionDelay", Formatting.FormatDmtfIntervalSeconds(cfg.AutoStartDelaySecs)),
            ("AutomaticShutdownAction", (ushort)cfg.AutoStopAction),
        };
        if (cfg.Generation == 1)
        {
            vssdChanges.Add(("BIOSNumLock", cfg.BiosNumLock));
            if (cfg.BootOrder.Count > 0)
            {
                var codes = cfg.BootOrder.Select(Gen1BootCode).OfType<ushort>().ToArray();
                if (codes.Length > 0)
                {
                    vssdChanges.Add(("BootOrder", codes));
                }
            }
        }
        else
        {
            vssdChanges.Add(("SecureBootEnabled", cfg.Security.SecureBootEnabled));
            if (!string.IsNullOrWhiteSpace(cfg.Security.SecureBootTemplateId))
            {
                vssdChanges.Add(("SecureBootTemplateId", cfg.Security.SecureBootTemplateId.Trim()));
            }

            if (cfg.BootSourcePaths.Count > 0)
            {
                vssdChanges.Add(("BootSourceOrder", cfg.BootSourcePaths.ToArray()));
            }
        }

        var vssdXml = await _wmi.ToCimXmlAsync(vssd, vssdChanges, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "ModifySystemSettings", [("SystemSettings", vssdXml)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        // 2. Memory
        var memRow = await _hvRows.GetRowAsync(cfg.MemoryPath, cancellationToken).ConfigureAwait(false);
        var memChanges = new List<(string Name, object? Value)>
        {
            ("DynamicMemoryEnabled", cfg.Memory.DynamicMemoryEnabled),
            ("VirtualQuantity", cfg.Memory.StartupMb),
            ("Reservation", cfg.Memory.MinimumMb),
            ("Limit", cfg.Memory.MaximumMb),
            ("TargetMemoryBuffer", cfg.Memory.BufferPercent),
            ("Weight", cfg.Memory.Weight),
        };
        if (cfg.Processor.MaxMemoryMbPerNumaNode > 0)
        {
            memChanges.Add(("MaxMemoryBlocksPerNumaNode", cfg.Processor.MaxMemoryMbPerNumaNode));
        }

        var memXml = await _wmi.ToCimXmlAsync(memRow, memChanges, cancellationToken).ConfigureAwait(false);
        await ModifyResourceSettingsAsync(service, [memXml], cancellationToken).ConfigureAwait(false);

        // 3. Processor
        var procRow = await _hvRows.GetRowAsync(cfg.Processor.Path, cancellationToken).ConfigureAwait(false);
        var procChanges = new List<(string Name, object? Value)>
        {
            ("VirtualQuantity", (ulong)cfg.Processor.VirtualProcessors),
            ("Reservation", (ulong)cfg.Processor.ReservePercent * 1000UL),
            ("Limit", (ulong)cfg.Processor.LimitPercent * 1000UL),
            ("Weight", cfg.Processor.Weight),
            ("LimitProcessorFeatures", cfg.Processor.CompatibilityForMigration),
            ("LimitCPUID", cfg.Processor.LimitCpuid),
            ("ExposeVirtualizationExtensions", cfg.Processor.ExposeVirtualizationExtensions),
            ("HwThreadsPerCore", (ulong)cfg.Processor.HwThreadsPerCore),
        };
        if (cfg.Processor.MaxProcessorsPerNumaNode > 0)
        {
            procChanges.Add(("MaxProcessorsPerNumaNode", (ulong)cfg.Processor.MaxProcessorsPerNumaNode));
        }

        if (cfg.Processor.MaxNumaNodesPerSocket > 0)
        {
            procChanges.Add(("MaxNumaNodesPerSocket", (ulong)cfg.Processor.MaxNumaNodesPerSocket));
        }

        var procXml = await _wmi.ToCimXmlAsync(procRow, procChanges, cancellationToken).ConfigureAwait(false);
        await ModifyResourceSettingsAsync(service, [procXml], cancellationToken).ConfigureAwait(false);

        // 4. Security (vTPM / Shielding)
        if (!string.IsNullOrEmpty(cfg.Security.Path))
        {
            var secRow = await _hvRows.GetRowAsync(cfg.Security.Path, cancellationToken).ConfigureAwait(false);
            if (Bool(secRow, "TpmEnabled") != cfg.Security.TpmEnabled
                || Bool(secRow, "EncryptStateAndVmMigrationTraffic") != cfg.Security.EncryptStateAndMigration
                || Bool(secRow, "ShieldingRequested") != cfg.Security.Shielded)
            {
                var secXml = await _wmi.ToCimXmlAsync(
                    secRow,
                    [
                        ("TpmEnabled", cfg.Security.TpmEnabled),
                        ("EncryptStateAndVmMigrationTraffic", cfg.Security.EncryptStateAndMigration),
                        ("ShieldingRequested", cfg.Security.Shielded),
                    ],
                    cancellationToken).ConfigureAwait(false);
                var secSvc = await SingletonServiceAsync(SecurityService, cancellationToken).ConfigureAwait(false);
                await _jobs.RunAsync(
                    secSvc, "ModifySecuritySettings", [("SecuritySettingData", secXml)], cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        // 5. Integration Services
        var isXmls = new List<string>();
        foreach (var item in cfg.IntegrationServices)
        {
            if (string.IsNullOrEmpty(item.Path))
            {
                continue;
            }

            var row = await _hvRows.GetRowAsync(item.Path, cancellationToken).ConfigureAwait(false);
            var curEnabled = Uint16(row, "EnabledState") == 2;
            if (curEnabled != item.Enabled)
            {
                var xml = await _wmi.ToCimXmlAsync(
                    row, [("EnabledState", item.Enabled ? (ushort)2 : (ushort)3)], cancellationToken).ConfigureAwait(false);
                isXmls.Add(xml);
            }
        }

        if (isXmls.Count > 0)
        {
            await ModifyResourceSettingsAsync(service, isXmls, cancellationToken).ConfigureAwait(false);
        }

        // 6. COM Ports
        var comXmls = new List<string>();
        foreach (var port in cfg.ComPorts)
        {
            if (string.IsNullOrEmpty(port.Path))
            {
                continue;
            }

            var row = await _hvRows.GetRowAsync(port.Path, cancellationToken).ConfigureAwait(false);
            var cur = FirstStringInArray(row, "Connection") ?? "";
            var next = port.PipePath.Trim();
            if (!cur.Equals(next, StringComparison.Ordinal))
            {
                string[] connVal = next.Length == 0 ? [] : [next];
                var xml = await _wmi.ToCimXmlAsync(row, [("Connection", connVal)], cancellationToken).ConfigureAwait(false);
                comXmls.Add(xml);
            }
        }

        if (comXmls.Count > 0)
        {
            await ModifyResourceSettingsAsync(service, comXmls, cancellationToken).ConfigureAwait(false);
        }

        // 7. Hard Drives & QoS
        var diskXmls = new List<string>();
        foreach (var ctrl in cfg.Controllers)
        {
            foreach (var drv in ctrl.Drives)
            {
                if (drv.Kind != DriveKind.HardDrive || string.IsNullOrEmpty(drv.MediaPath))
                {
                    continue;
                }

                var row = await _hvRows.GetRowAsync(drv.MediaPath, cancellationToken).ConfigureAwait(false);
                var curPath = FirstStringInArray(row, "HostResource") ?? "";
                var curRes = Uint64(row, "IOPSReservation");
                var curLim = Uint64(row, "IOPSLimit");
                var nextPath = drv.HostResourcePath.Trim();
                if (!curPath.Equals(nextPath, StringComparison.Ordinal)
                    || curRes != drv.IopsReservation
                    || curLim != drv.IopsLimit)
                {
                    var changes = new List<(string Name, object? Value)>
                    {
                        ("IOPSReservation", drv.IopsReservation),
                        ("IOPSLimit", drv.IopsLimit),
                    };
                    if (nextPath.Length > 0)
                    {
                        changes.Add(("HostResource", new[] { nextPath }));
                    }

                    var xml = await _wmi.ToCimXmlAsync(row, changes, cancellationToken).ConfigureAwait(false);
                    diskXmls.Add(xml);
                }
            }
        }

        if (diskXmls.Count > 0)
        {
            await ModifyResourceSettingsAsync(service, diskXmls, cancellationToken).ConfigureAwait(false);
        }
    }

    // -------------------------------------------------------------------------
    // VM Device Operations (DVD, Floppy, NIC, Disk, SCSI, FC)
    // -------------------------------------------------------------------------

    public async Task SetDvdMediaAsync(
        string vmId, string drivePath, string? isoPath, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var vssdPath = RequirePath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        var id = vmId.ToUpperInvariant();

        var mediaRows = await QueryAsync(
            $"SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        var existing = mediaRows.FirstOrDefault(r =>
            Text(r, "Parent").Replace(@"\\", @"\", StringComparison.Ordinal)
                .Contains(drivePath, StringComparison.OrdinalIgnoreCase));
        var newIso = string.IsNullOrWhiteSpace(isoPath) ? null : isoPath.Trim();

        if (existing is not null && newIso is not null)
        {
            var xml = await _wmi.ToCimXmlAsync(existing, [("HostResource", new[] { newIso })], cancellationToken)
                .ConfigureAwait(false);
            await ModifyResourceSettingsAsync(service, [xml], cancellationToken).ConfigureAwait(false);
        }
        else if (existing is not null)
        {
            await RemoveResourceSettingsAsync(service, [RequirePath(existing)], cancellationToken).ConfigureAwait(false);
        }
        else if (newIso is not null)
        {
            var tmpl = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Virtual CD/DVD Disk", cancellationToken)
                .ConfigureAwait(false);
            var xml = await _wmi.ToCimXmlAsync(
                tmpl,
                [("Parent", drivePath), ("HostResource", new[] { newIso })],
                cancellationToken).ConfigureAwait(false);
            await AddResourceSettingsAsync(service, vssdPath, [xml], cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task SetFloppyMediaAsync(
        string vmId, string? vfdPath, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var vssdPath = RequirePath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        var id = vmId.ToUpperInvariant();

        var drive = await QueryFirstSafeAsync(
            $"SELECT * FROM Msvm_ResourceAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%' AND ResourceSubType='Microsoft:Hyper-V:Synthetic Diskette Drive'",
            cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException("No virtual floppy drive found on this virtual machine.");
        var drivePath = RequirePath(drive);
        var driveIid = Text(drive, "InstanceID");

        var mediaRows = await QuerySafeAsync(
            $"SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%' AND ResourceSubType='Microsoft:Hyper-V:Virtual Floppy Disk'",
            cancellationToken).ConfigureAwait(false);
        var existing = mediaRows.FirstOrDefault(r =>
            Text(r, "Parent").Replace(@"\\", @"\", StringComparison.Ordinal)
                .Contains(driveIid, StringComparison.OrdinalIgnoreCase));
        var newVfd = string.IsNullOrWhiteSpace(vfdPath) ? null : vfdPath.Trim();

        if (existing is not null && newVfd is not null)
        {
            var xml = await _wmi.ToCimXmlAsync(existing, [("HostResource", new[] { newVfd })], cancellationToken)
                .ConfigureAwait(false);
            await ModifyResourceSettingsAsync(service, [xml], cancellationToken).ConfigureAwait(false);
        }
        else if (existing is not null)
        {
            await RemoveResourceSettingsAsync(service, [RequirePath(existing)], cancellationToken).ConfigureAwait(false);
        }
        else if (newVfd is not null)
        {
            var tmpl = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Virtual Floppy Disk", cancellationToken)
                .ConfigureAwait(false);
            var xml = await _wmi.ToCimXmlAsync(
                tmpl,
                [("Parent", drivePath), ("HostResource", new[] { newVfd })],
                cancellationToken).ConfigureAwait(false);
            await AddResourceSettingsAsync(service, vssdPath, [xml], cancellationToken).ConfigureAwait(false);
        }
    }

    public Task AddNetworkAdapterAsync(
        string vmId, string? switchId, CancellationToken cancellationToken = default) =>
        AddNetworkAdapterCoreAsync(vmId, switchId, isLegacy: false, cancellationToken);

    public Task AddLegacyNetworkAdapterAsync(
        string vmId, string? switchId, CancellationToken cancellationToken = default) =>
        AddNetworkAdapterCoreAsync(vmId, switchId, isLegacy: true, cancellationToken);

    private async Task AddNetworkAdapterCoreAsync(
        string vmId, string? switchId, bool isLegacy, CancellationToken cancellationToken)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var vssdPath = RequirePath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        var subtype = isLegacy
            ? "Microsoft:Hyper-V:Emulated Ethernet Port"
            : "Microsoft:Hyper-V:Synthetic Ethernet Port";
        var tmpl = await DefaultResourceTemplateAsync(subtype, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(
            tmpl,
            [
                ("ElementName", isLegacy ? "Legacy Network Adapter" : "Network Adapter"),
                ("StaticMacAddress", false),
            ],
            cancellationToken).ConfigureAwait(false);
        var output = await AddResourceSettingsAsync(service, vssdPath, [xml], cancellationToken).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(switchId)
            && FirstReferenceInArray(output, "ResultingResourceSettings") is { } newNicPath)
        {
            await ConnectAdapterToSwitchAsync(vssdPath, newNicPath, switchId, cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task ConnectAdapterToSwitchAsync(
        string vssdPath, string nicSettingPath, string? switchId, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        string? switchPath = null;
        if (!string.IsNullOrWhiteSpace(switchId))
        {
            var sw = await QueryFirstAsync(
                $"SELECT * FROM Msvm_VirtualEthernetSwitch WHERE Name='{switchId.Trim().ToUpperInvariant()}'",
                cancellationToken).ConfigureAwait(false)
                ?? throw new InvalidOperationException($"Virtual switch '{switchId}' not found.");
            switchPath = RequirePath(sw);
        }

        var tmpl = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Ethernet Connection", cancellationToken)
            .ConfigureAwait(false);
        string[] hostRes = switchPath is null ? [] : [switchPath];
        var xml = await _wmi.ToCimXmlAsync(
            tmpl,
            [("Parent", nicSettingPath), ("HostResource", hostRes), ("EnabledState", (ushort)2)],
            cancellationToken).ConfigureAwait(false);
        await AddResourceSettingsAsync(service, vssdPath, [xml], cancellationToken).ConfigureAwait(false);
    }

    public async Task UpdateNetworkAdapterAsync(
        string vmId, VmNetworkAdapterInfo nic, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var vssdPath = RequirePath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        var id = vmId.ToUpperInvariant();

        if (!string.IsNullOrEmpty(nic.SettingPath))
        {
            var portRow = await _hvRows.GetRowAsync(nic.SettingPath, cancellationToken).ConfigureAwait(false);
            var changes = new List<(string Name, object? Value)>
            {
                ("StaticMacAddress", nic.StaticMacAddress),
                ("ClusterMonitored", nic.ProtectedNetwork),
            };
            if (nic.StaticMacAddress)
            {
                var raw = Formatting.StripMacSeparators(nic.MacAddress);
                if (raw.Length == 12)
                {
                    changes.Add(("Address", raw));
                }
            }

            var xml = await _wmi.ToCimXmlAsync(portRow, changes, cancellationToken).ConfigureAwait(false);
            await ModifyResourceSettingsAsync(service, [xml], cancellationToken).ConfigureAwait(false);
        }

        string? switchPath = null;
        if (!string.IsNullOrWhiteSpace(nic.SwitchId))
        {
            var sw = await QueryFirstSafeAsync(
                $"SELECT * FROM Msvm_VirtualEthernetSwitch WHERE Name='{nic.SwitchId.Trim().ToUpperInvariant()}'",
                cancellationToken).ConfigureAwait(false);
            switchPath = sw?.Path;
        }

        var activeConnPath = nic.ConnectionPath;
        if (!string.IsNullOrEmpty(nic.ConnectionPath))
        {
            var connRow = await _hvRows.GetRowAsync(nic.ConnectionPath, cancellationToken).ConfigureAwait(false);
            string[] hostRes = switchPath is null ? [] : [switchPath];
            var enabled = switchPath is not null ? (ushort)2 : (ushort)3;
            var xml = await _wmi.ToCimXmlAsync(
                connRow, [("HostResource", hostRes), ("EnabledState", enabled)], cancellationToken).ConfigureAwait(false);
            await ModifyResourceSettingsAsync(service, [xml], cancellationToken).ConfigureAwait(false);
        }
        else if (switchPath is not null)
        {
            var tmpl = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Ethernet Connection", cancellationToken)
                .ConfigureAwait(false);
            var xml = await _wmi.ToCimXmlAsync(
                tmpl,
                [("Parent", nic.SettingPath), ("HostResource", new[] { switchPath }), ("EnabledState", (ushort)2)],
                cancellationToken).ConfigureAwait(false);
            var outRow = await AddResourceSettingsAsync(service, vssdPath, [xml], cancellationToken).ConfigureAwait(false);
            activeConnPath = FirstReferenceInArray(outRow, "ResultingResourceSettings");
        }

        if (string.IsNullOrEmpty(activeConnPath))
        {
            return;
        }

        var slash = nic.InstanceId.LastIndexOf('\\');
        var adapterGuid = slash >= 0 ? nic.InstanceId[(slash + 1)..] : nic.InstanceId;

        // VLAN
        var vlans = await QuerySafeAsync(
            $"SELECT * FROM Msvm_EthernetSwitchPortVlanSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        var existingVlan = vlans.FirstOrDefault(v =>
            Text(v, "InstanceID").Contains(adapterGuid, StringComparison.OrdinalIgnoreCase));
        if (existingVlan is not null && nic.VlanId is { } vid)
        {
            var xml = await _wmi.ToCimXmlAsync(
                existingVlan, [("OperationMode", 1U), ("AccessVlanId", vid)], cancellationToken).ConfigureAwait(false);
            await _jobs.RunAsync(service, "ModifyFeatureSettings", [("FeatureSettings", new[] { xml })], cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }
        else if (existingVlan is not null && existingVlan.Path is { } vp)
        {
            await TryRunJobAsync(service, "RemoveFeatureSettings", [("FeatureSettings", new[] { vp })], cancellationToken)
                .ConfigureAwait(false);
        }
        else if (nic.VlanId is { } newVid)
        {
            var xml = await CimXmlAsync(
                "Msvm_EthernetSwitchPortVlanSettingData",
                [("OperationMode", 1U), ("AccessVlanId", newVid)],
                cancellationToken).ConfigureAwait(false);
            await TryRunJobAsync(
                service,
                "AddFeatureSettings",
                [("AffectedConfiguration", activeConnPath), ("FeatureSettings", new[] { xml })],
                cancellationToken).ConfigureAwait(false);
        }

        // Security
        var secs = await QuerySafeAsync(
            $"SELECT * FROM Msvm_EthernetSwitchPortSecuritySettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        (string, object?)[] secChanges =
        [
            ("AllowMacSpoofing", nic.MacSpoofingAllowed),
            ("EnableDhcpGuard", nic.DhcpGuard),
            ("EnableRouterGuard", nic.RouterGuard),
            ("MonitorMode", (byte)Math.Min((ushort)255, nic.PortMirroringMode)),
            ("AllowTeaming", nic.NicTeamingAllowed),
        ];
        var existingSec = secs.FirstOrDefault(s =>
            Text(s, "InstanceID").Contains(adapterGuid, StringComparison.OrdinalIgnoreCase));
        if (existingSec is not null)
        {
            var xml = await _wmi.ToCimXmlAsync(existingSec, secChanges, cancellationToken).ConfigureAwait(false);
            await TryRunJobAsync(service, "ModifyFeatureSettings", [("FeatureSettings", new[] { xml })], cancellationToken)
                .ConfigureAwait(false);
        }
        else if (nic.MacSpoofingAllowed || nic.DhcpGuard || nic.RouterGuard || nic.PortMirroringMode > 0 || nic.NicTeamingAllowed)
        {
            var xml = await CimXmlAsync("Msvm_EthernetSwitchPortSecuritySettingData", secChanges, cancellationToken)
                .ConfigureAwait(false);
            await TryRunJobAsync(
                service,
                "AddFeatureSettings",
                [("AffectedConfiguration", activeConnPath), ("FeatureSettings", new[] { xml })],
                cancellationToken).ConfigureAwait(false);
        }

        // Offload
        var offs = await QuerySafeAsync(
            $"SELECT * FROM Msvm_EthernetSwitchPortOffloadSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        var existingOff = offs.FirstOrDefault(o =>
            Text(o, "InstanceID").Contains(adapterGuid, StringComparison.OrdinalIgnoreCase));
        if (existingOff is not null)
        {
            var xml = await _wmi.ToCimXmlAsync(
                existingOff,
                [
                    ("VMQOffloadWeight", nic.VmqEnabled ? 100U : 0U),
                    ("IPSecOffloadLimit", nic.IpsecOffloadEnabled ? 512U : 0U),
                    ("IOVOffloadWeight", nic.SriovEnabled ? 100U : 0U),
                ],
                cancellationToken).ConfigureAwait(false);
            await TryRunJobAsync(service, "ModifyFeatureSettings", [("FeatureSettings", new[] { xml })], cancellationToken)
                .ConfigureAwait(false);
        }

        // Bandwidth
        var bws = await QuerySafeAsync(
            $"SELECT * FROM Msvm_EthernetSwitchPortBandwidthSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);
        (string, object?)[] bwChanges =
        [
            ("Reservation", nic.MinBandwidthMbps * 1_000_000UL),
            ("Limit", nic.MaxBandwidthMbps * 1_000_000UL),
        ];
        var existingBw = bws.FirstOrDefault(b =>
            Text(b, "InstanceID").Contains(adapterGuid, StringComparison.OrdinalIgnoreCase));
        if (existingBw is not null)
        {
            var xml = await _wmi.ToCimXmlAsync(existingBw, bwChanges, cancellationToken).ConfigureAwait(false);
            await TryRunJobAsync(service, "ModifyFeatureSettings", [("FeatureSettings", new[] { xml })], cancellationToken)
                .ConfigureAwait(false);
        }
        else if (nic.MinBandwidthMbps > 0 || nic.MaxBandwidthMbps > 0)
        {
            var xml = await CimXmlAsync("Msvm_EthernetSwitchPortBandwidthSettingData", bwChanges, cancellationToken)
                .ConfigureAwait(false);
            await TryRunJobAsync(
                service,
                "AddFeatureSettings",
                [("AffectedConfiguration", activeConnPath), ("FeatureSettings", new[] { xml })],
                cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task RemoveVmDeviceAsync(string settingPath, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await RemoveResourceSettingsAsync(service, [settingPath], cancellationToken).ConfigureAwait(false);
    }

    public async Task AddHardDriveAsync(
        string vmId, string controllerPath, uint location, string? vhdPath, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var vssdPath = RequirePath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        var driveTmpl = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Synthetic Disk Drive", cancellationToken)
            .ConfigureAwait(false);
        var driveXml = await _wmi.ToCimXmlAsync(
            driveTmpl,
            [
                ("Parent", controllerPath),
                ("AddressOnParent", location.ToString(CultureInfo.InvariantCulture)),
            ],
            cancellationToken).ConfigureAwait(false);
        var outRow = await AddResourceSettingsAsync(service, vssdPath, [driveXml], cancellationToken).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(vhdPath)
            && FirstReferenceInArray(outRow, "ResultingResourceSettings") is { } drivePath)
        {
            var diskTmpl = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Virtual Hard Disk", cancellationToken)
                .ConfigureAwait(false);
            var diskXml = await _wmi.ToCimXmlAsync(
                diskTmpl,
                [("Parent", drivePath), ("HostResource", new[] { vhdPath.Trim() })],
                cancellationToken).ConfigureAwait(false);
            await AddResourceSettingsAsync(service, vssdPath, [diskXml], cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task AddDvdDriveAsync(
        string vmId, string controllerPath, uint location, string? isoPath, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var vssdPath = RequirePath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        var dvdTmpl = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Synthetic DVD Drive", cancellationToken)
            .ConfigureAwait(false);
        var dvdXml = await _wmi.ToCimXmlAsync(
            dvdTmpl,
            [
                ("Parent", controllerPath),
                ("AddressOnParent", location.ToString(CultureInfo.InvariantCulture)),
            ],
            cancellationToken).ConfigureAwait(false);
        var outRow = await AddResourceSettingsAsync(service, vssdPath, [dvdXml], cancellationToken).ConfigureAwait(false);

        if (!string.IsNullOrWhiteSpace(isoPath)
            && FirstReferenceInArray(outRow, "ResultingResourceSettings") is { } drivePath)
        {
            await SetDvdMediaAsync(vmId, drivePath, isoPath, cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task AddFcAdapterAsync(
        string vmId, string? sanPoolId, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var vssdPath = RequirePath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        var tmpl = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Synthetic FibreChannel Port", cancellationToken)
            .ConfigureAwait(false);
        var props = new List<(string Name, object? Value)> { ("ElementName", "Fibre Channel Adapter") };
        if (!string.IsNullOrWhiteSpace(sanPoolId))
        {
            props.Add(("PoolID", sanPoolId.Trim()));
        }

        var xml = await _wmi.ToCimXmlAsync(tmpl, props, cancellationToken).ConfigureAwait(false);
        await AddResourceSettingsAsync(service, vssdPath, [xml], cancellationToken).ConfigureAwait(false);
    }

    public async Task AddScsiControllerAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var vssdPath = RequirePath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        var tmpl = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Synthetic SCSI Controller", cancellationToken)
            .ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(tmpl, null, cancellationToken).ConfigureAwait(false);
        await AddResourceSettingsAsync(service, vssdPath, [xml], cancellationToken).ConfigureAwait(false);
    }

    // -------------------------------------------------------------------------
    // Settings Load Helpers
    // -------------------------------------------------------------------------

    private async Task TryRunJobAsync(
        string service, string method, IReadOnlyList<(string Name, object? Value)> args, CancellationToken ct)
    {
        try
        {
            await _jobs.RunAsync(service, method, args, cancellationToken: ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
        }
    }

    private static List<string> ParseGen1BootOrder(WmiRow vssd)
    {
        var result = new List<string>();
        foreach (var code in vssd.GetArray<ushort>("BootOrder"))
        {
            result.Add(code switch
            {
                0 => "Floppy",
                1 => "CD",
                2 => "IDE",
                3 => "Legacy Network Adapter",
                _ => $"Device {code}",
            });
        }

        return result;
    }

    private static ushort? Gen1BootCode(string label) => label switch
    {
        "Floppy" => 0,
        "CD" => 1,
        "IDE" => 2,
        "Legacy Network Adapter" => 3,
        _ when label.StartsWith("Device ", StringComparison.Ordinal)
            && ushort.TryParse(label["Device ".Length..], NumberStyles.None, CultureInfo.InvariantCulture, out var n) => n,
        _ => null,
    };

    private async Task<(List<string> Labels, List<string> Paths)> LoadGen2BootOrderAsync(
        string vmId, CancellationToken cancellationToken)
    {
        var rows = await QuerySafeAsync(
            $"SELECT * FROM Msvm_BootSourceSettingData WHERE InstanceID LIKE 'Microsoft:{vmId}%'",
            cancellationToken).ConfigureAwait(false);
        var labels = new List<string>(rows.Count);
        var paths = new List<string>(rows.Count);
        foreach (var r in rows)
        {
            labels.Add(NonEmpty(Text(r, "BootSourceDescription"), Text(r, "ElementName")));
            paths.Add(r.Path ?? "");
        }

        return (labels, paths);
    }

    private async Task<string> LoadFloppyPathAsync(string vmId, CancellationToken cancellationToken)
    {
        var row = await QueryFirstSafeAsync(
            $"SELECT HostResource FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{vmId}%' AND ResourceSubType='Microsoft:Hyper-V:Virtual Floppy Disk'",
            cancellationToken).ConfigureAwait(false);
        return row is not null ? FirstStringInArray(row, "HostResource") ?? "" : "";
    }

    private async Task<List<VmFcAdapterInfo>> LoadFcAdaptersAsync(string vmId, CancellationToken cancellationToken)
    {
        var rows = await QuerySafeAsync(
            $"SELECT * FROM Msvm_SyntheticFcPortSettingData WHERE InstanceID LIKE 'Microsoft:{vmId}%'",
            cancellationToken).ConfigureAwait(false);
        return
        [
            .. rows.Select(r => new VmFcAdapterInfo
            {
                Path = r.Path ?? "",
                Name = NonEmpty(Text(r, "ElementName"), "Fibre Channel Adapter"),
                SanPoolId = Text(r, "PoolID"),
                PrimaryWwnn = Text(r, "VirtualPortWWNN"),
                PrimaryWwpn = Text(r, "VirtualPortWWPN"),
                SecondaryWwnn = Text(r, "SecondaryWWNN"),
                SecondaryWwpn = Text(r, "SecondaryWWPN"),
            }),
        ];
    }

    private async Task<List<VmStorageController>> LoadStorageControllersAsync(
        string vmId, CancellationToken cancellationToken)
    {
        var rasds = await QuerySafeAsync(
            $"SELECT * FROM Msvm_ResourceAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{vmId}%'",
            cancellationToken).ConfigureAwait(false);
        var storageRows = await QuerySafeAsync(
            $"SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{vmId}%'",
            cancellationToken).ConfigureAwait(false);

        var controllers = new List<VmStorageController>();
        foreach (var row in rasds)
        {
            var subtype = Text(row, "ResourceSubType");
            ControllerKind? kind = subtype switch
            {
                "Microsoft:Hyper-V:Emulated IDE Controller" => ControllerKind.Ide,
                "Microsoft:Hyper-V:Synthetic SCSI Controller" => ControllerKind.Scsi,
                _ => null,
            };
            if (kind is null)
            {
                continue;
            }

            _ = uint.TryParse(Text(row, "Address"), NumberStyles.None, CultureInfo.InvariantCulture, out var num);
            controllers.Add(new VmStorageController
            {
                InstanceId = Text(row, "InstanceID"),
                Path = row.Path ?? "",
                Kind = kind.Value,
                ControllerNumber = num,
                Name = $"{kind.Value.Label()} {num}",
            });
        }

        foreach (var row in rasds)
        {
            var subtype = Text(row, "ResourceSubType");
            DriveKind? driveKind = subtype switch
            {
                "Microsoft:Hyper-V:Synthetic Disk Drive" => DriveKind.HardDrive,
                "Microsoft:Hyper-V:Synthetic DVD Drive" => DriveKind.DvdDrive,
                _ => null,
            };
            if (driveKind is null)
            {
                continue;
            }

            var parentNorm = Text(row, "Parent").Replace(@"\\", @"\", StringComparison.Ordinal);
            var driveIid = Text(row, "InstanceID");
            _ = uint.TryParse(Text(row, "AddressOnParent"), NumberStyles.None, CultureInfo.InvariantCulture, out var loc);

            var media = storageRows.FirstOrDefault(s =>
                Text(s, "Parent").Replace(@"\\", @"\", StringComparison.Ordinal)
                    .Contains(driveIid, StringComparison.OrdinalIgnoreCase));

            var ctrl = controllers.FirstOrDefault(c =>
                parentNorm.Contains(c.InstanceId, StringComparison.OrdinalIgnoreCase));
            ctrl?.Drives.Add(new VmDriveAttachment
            {
                DrivePath = row.Path ?? "",
                MediaPath = media?.Path,
                Kind = driveKind.Value,
                ControllerKind = ctrl.Kind,
                ControllerNumber = ctrl.ControllerNumber,
                ControllerLocation = loc,
                HostResourcePath = media is not null ? FirstStringInArray(media, "HostResource") ?? "" : "",
                IopsReservation = media is not null ? Uint64(media, "IOPSReservation") : 0,
                IopsLimit = media is not null ? Uint64(media, "IOPSLimit") : 0,
            });
        }

        controllers.Sort((a, b) =>
        {
            var k = (a.Kind == ControllerKind.Scsi).CompareTo(b.Kind == ControllerKind.Scsi);
            return k != 0 ? k : a.ControllerNumber.CompareTo(b.ControllerNumber);
        });
        foreach (var c in controllers)
        {
            c.Drives.Sort((a, b) => a.ControllerLocation.CompareTo(b.ControllerLocation));
        }

        return controllers;
    }

    private async Task<List<VmComPortConfig>> LoadComPortsAsync(string vmId, CancellationToken cancellationToken)
    {
        var rows = await QuerySafeAsync(
            $"SELECT * FROM Msvm_SerialPortSettingData WHERE InstanceID LIKE 'Microsoft:{vmId}%'",
            cancellationToken).ConfigureAwait(false);
        return
        [
            .. rows.Select(r => new VmComPortConfig
            {
                Path = r.Path ?? "",
                Name = NonEmpty(Text(r, "ElementName"), "COM Port"),
                PipePath = FirstStringInArray(r, "Connection") ?? "",
            }),
        ];
    }

    private async Task<List<IntegrationServiceSetting>> LoadIntegrationServicesAsync(
        string vmId, CancellationToken cancellationToken)
    {
        (string ClassName, string Label)[] classes =
        [
            ("Msvm_ShutdownComponentSettingData", "Operating system shutdown"),
            ("Msvm_TimeSyncComponentSettingData", "Time synchronization"),
            ("Msvm_KvpExchangeComponentSettingData", "Data Exchange"),
            ("Msvm_HeartbeatComponentSettingData", "Heartbeat"),
            ("Msvm_VssComponentSettingData", "Backup (volume snapshot)"),
            ("Msvm_GuestServiceInterfaceComponentSettingData", "Guest services"),
        ];

        var list = new List<IntegrationServiceSetting>();
        foreach (var (className, label) in classes)
        {
            var row = await QueryFirstSafeAsync(
                $"SELECT * FROM {className} WHERE InstanceID LIKE 'Microsoft:{vmId}%'",
                cancellationToken).ConfigureAwait(false);
            if (row is not null)
            {
                list.Add(new IntegrationServiceSetting
                {
                    ClassName = className,
                    Path = row.Path ?? "",
                    DisplayName = label,
                    Enabled = Uint16(row, "EnabledState") == 2,
                });
            }
        }

        return list;
    }
}
