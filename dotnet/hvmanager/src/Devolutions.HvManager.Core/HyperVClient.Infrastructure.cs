using System.Globalization;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

public sealed partial class HyperVClient
{
    // -------------------------------------------------------------------------
    // Virtual Switch Manager
    // -------------------------------------------------------------------------

    public async Task<IReadOnlyList<VirtualSwitchInfo>> ListSwitchesAsync(CancellationToken cancellationToken = default)
    {
        var switches = await QueryAsync("SELECT * FROM Msvm_VirtualEthernetSwitch", cancellationToken).ConfigureAwait(false);
        var switchSettings = await QuerySafeAsync("SELECT * FROM Msvm_VirtualEthernetSwitchSettingData", cancellationToken)
            .ConfigureAwait(false);
        var extPorts = await QuerySafeAsync("SELECT * FROM Msvm_ExternalEthernetPort", cancellationToken).ConfigureAwait(false);
        var intPorts = await QuerySafeAsync("SELECT * FROM Msvm_InternalEthernetPort", cancellationToken).ConfigureAwait(false);
        var portAllocs = await QuerySafeAsync("SELECT * FROM Msvm_EthernetPortAllocationSettingData", cancellationToken)
            .ConfigureAwait(false);

        var result = new List<VirtualSwitchInfo>(switches.Count);
        foreach (var sw in switches)
        {
            var id = Text(sw, "Name");
            var path = RequirePath(sw);
            var name = Text(sw, "ElementName");
            var swSd = switchSettings.FirstOrDefault(sd =>
                Text(sd, "VirtualSystemIdentifier").Equals(id, StringComparison.OrdinalIgnoreCase));
            var notes = swSd is not null ? Text(swSd, "Notes") : "";
            var iovPreferred = swSd is not null && Bool(swSd, "IOVPreferred");

            string? externalAdapterName = null;
            var hasInternal = false;
            foreach (var alloc in portAllocs)
            {
                if (!Text(alloc, "InstanceID").Contains(id, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var hostRes = FirstStringInArray(alloc, "HostResource");
                if (hostRes is null)
                {
                    continue;
                }

                if (hostRes.Contains("Msvm_ExternalEthernetPort", StringComparison.OrdinalIgnoreCase))
                {
                    externalAdapterName = extPorts
                        .FirstOrDefault(p => hostRes.Contains(Text(p, "DeviceID"), StringComparison.OrdinalIgnoreCase))
                        is { } ext
                        ? Text(ext, "ElementName")
                        : hostRes;
                }
                else if (hostRes.Contains("Msvm_ComputerSystem", StringComparison.OrdinalIgnoreCase))
                {
                    hasInternal = true;
                }
            }

            if (!hasInternal)
            {
                hasInternal = intPorts.Any(p => Text(p, "ElementName").Equals(name, StringComparison.OrdinalIgnoreCase));
            }

            var switchType = externalAdapterName is not null
                ? VirtualSwitchType.External
                : hasInternal
                    ? VirtualSwitchType.Internal
                    : VirtualSwitchType.Private;

            result.Add(new VirtualSwitchInfo
            {
                Id = id,
                Path = path,
                Name = name,
                Notes = notes,
                SwitchType = switchType,
                ExternalAdapterName = externalAdapterName,
                AllowManagementOs = hasInternal,
                IovPreferred = iovPreferred,
            });
        }

        result.Sort((a, b) => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
        return result;
    }

    private async Task<IReadOnlyList<VirtualSwitchInfo>> ListSwitchesSafeAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await ListSwitchesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return [];
        }
    }

    public async Task<IReadOnlyList<PhysicalNetworkAdapter>> ListPhysicalAdaptersAsync(
        CancellationToken cancellationToken = default)
    {
        var rows = await QueryAsync("SELECT * FROM Msvm_ExternalEthernetPort", cancellationToken).ConfigureAwait(false);
        return
        [
            .. rows.Select(r => new PhysicalNetworkAdapter(
                Text(r, "DeviceID"),
                RequirePath(r),
                NonEmpty(Text(r, "ElementName"), Text(r, "Name")),
                Bool(r, "IsBound"))),
        ];
    }

    public async Task CreateSwitchAsync(NewSwitchSpec spec, CancellationToken cancellationToken = default)
    {
        var trimmed = spec.Name.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("Virtual switch name cannot be empty.", nameof(spec));
        }

        var service = await SingletonServiceAsync(SwitchManagementService, cancellationToken).ConfigureAwait(false);
        var swXml = await CimXmlAsync(
            "Msvm_VirtualEthernetSwitchSettingData",
            [
                ("ElementName", trimmed),
                ("Notes", new[] { spec.Notes }),
                ("IOVPreferred", spec.IovPreferred),
            ],
            cancellationToken).ConfigureAwait(false);

        var resourceSettings = new List<string>();
        var portTmpl = await DefaultResourceTemplateAsync("Microsoft:Hyper-V:Ethernet Connection", cancellationToken)
            .ConfigureAwait(false);

        switch (spec.SwitchType)
        {
            case VirtualSwitchType.Internal:
            {
                var hostCs = await HostComputerSystemPathAsync(cancellationToken).ConfigureAwait(false);
                var intXml = await _wmi.ToCimXmlAsync(
                    portTmpl,
                    [("ElementName", trimmed), ("HostResource", new[] { hostCs })],
                    cancellationToken).ConfigureAwait(false);
                resourceSettings.Add(intXml);
                break;
            }
            case VirtualSwitchType.External:
            {
                var extPath = spec.ExternalAdapterPath
                    ?? throw new ArgumentException("External switch requires a physical network adapter.", nameof(spec));
                var extXml = await _wmi.ToCimXmlAsync(
                    portTmpl,
                    [("ElementName", $"{trimmed} External"), ("HostResource", new[] { extPath })],
                    cancellationToken).ConfigureAwait(false);
                resourceSettings.Add(extXml);

                if (spec.AllowManagementOs)
                {
                    var hostCs = await HostComputerSystemPathAsync(cancellationToken).ConfigureAwait(false);
                    var intXml = await _wmi.ToCimXmlAsync(
                        portTmpl,
                        [("ElementName", trimmed), ("HostResource", new[] { hostCs })],
                        cancellationToken).ConfigureAwait(false);
                    resourceSettings.Add(intXml);
                }

                break;
            }
        }

        var args = new List<(string Name, object? Value)> { ("SystemSettings", swXml) };
        if (resourceSettings.Count > 0)
        {
            args.Add(("ResourceSettings", resourceSettings.ToArray()));
        }

        await _jobs.RunAsync(service, "DefineSystem", args, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<VirtualSwitchExtensionInfo>> ListSwitchExtensionsAsync(
        string switchId, CancellationToken cancellationToken = default)
    {
        var id = switchId.ToUpperInvariant();
        var rows = await QuerySafeAsync(
            $"SELECT * FROM Msvm_EthernetSwitchExtension WHERE SystemName='{id}'",
            cancellationToken).ConfigureAwait(false);
        return
        [
            .. rows.Select(r => new VirtualSwitchExtensionInfo(
                r.Path ?? "",
                NonEmpty(Text(r, "ElementName"), Text(r, "Name")),
                Text(r, "Vendor"),
                Text(r, "Version"),
                Uint16(r, "ExtensionType") switch
                {
                    1 => "Capture",
                    2 => "Filter",
                    3 => "Forwarding",
                    4 => "Monitoring",
                    _ => "Extension",
                },
                Uint16(r, "EnabledState") == 2)),
        ];
    }

    public async Task SetSwitchExtensionEnabledAsync(
        string extensionPath, bool enabled, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(extensionPath))
        {
            throw new ArgumentException("Extension path is missing.", nameof(extensionPath));
        }

        await _jobs.RunAsync(
            extensionPath,
            "RequestStateChange",
            [("RequestedState", enabled ? (ushort)2 : (ushort)3)],
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task ModifySwitchAsync(
        string switchId, string name, string notes, CancellationToken cancellationToken = default)
    {
        var trimmed = name.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("Virtual switch name cannot be empty.", nameof(name));
        }

        var id = switchId.ToUpperInvariant();
        var sd = await QueryFirstAsync(
            $"SELECT * FROM Msvm_VirtualEthernetSwitchSettingData WHERE VirtualSystemIdentifier='{id}'",
            cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException($"Virtual switch '{id}' settings not found.");
        var xml = await _wmi.ToCimXmlAsync(
            sd, [("ElementName", trimmed), ("Notes", new[] { notes })], cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(SwitchManagementService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "ModifySystemSettings", [("SystemSettings", xml)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task DeleteSwitchAsync(string switchPath, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(SwitchManagementService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "DestroySystem", [("AffectedSystem", switchPath)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    // -------------------------------------------------------------------------
    // Virtual SAN Manager & Floppy Disk
    // -------------------------------------------------------------------------

    public async Task<IReadOnlyList<VirtualSanInfo>> ListVirtualSansAsync(CancellationToken cancellationToken = default)
    {
        var rows = await QuerySafeAsync(
            "SELECT * FROM Msvm_ResourcePool WHERE ResourceSubType='Microsoft:Hyper-V:Synthetic FibreChannel Port' AND Primordial=FALSE",
            cancellationToken).ConfigureAwait(false);
        return
        [
            .. rows.Select(r => new VirtualSanInfo
            {
                Id = Text(r, "PoolID"),
                Path = r.Path ?? "",
                Name = NonEmpty(Text(r, "ElementName"), Text(r, "PoolID")),
                Notes = Text(r, "Description"),
            }),
        ];
    }

    public async Task<IReadOnlyList<HostHbaPort>> ListHostHbaPortsAsync(CancellationToken cancellationToken = default)
    {
        var rows = await QuerySafeAsync("SELECT * FROM Msvm_ExternalFcPort", cancellationToken).ConfigureAwait(false);
        return
        [
            .. rows.Select(r => new HostHbaPort(
                r.Path ?? "",
                NonEmpty(Text(r, "ElementName"), Text(r, "DeviceID")),
                Text(r, "WWNN"),
                Text(r, "WWPN"))),
        ];
    }

    public async Task CreateVirtualSanAsync(
        string name, string notes, IReadOnlyList<string> hbaPaths, CancellationToken cancellationToken = default)
    {
        var trimmed = name.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("Virtual SAN name cannot be empty.", nameof(name));
        }

        var service = await SingletonServiceAsync(ResourcePoolService, cancellationToken).ConfigureAwait(false);
        var poolXml = await CimXmlAsync(
            "Msvm_ResourcePoolSettingData",
            [
                ("ElementName", trimmed),
                ("PoolID", trimmed),
                ("Notes", notes),
                ("ResourceType", (ushort)7),
                ("ResourceSubType", "Microsoft:Hyper-V:Synthetic FibreChannel Port"),
            ],
            cancellationToken).ConfigureAwait(false);

        var allocXmls = new List<string>();
        foreach (var hba in hbaPaths)
        {
            var xml = await CimXmlAsync(
                "Msvm_FcPoolAllocationSettingData",
                [("HostResource", new[] { hba })],
                cancellationToken).ConfigureAwait(false);
            allocXmls.Add(xml);
        }

        await _jobs.RunAsync(
            service,
            "CreatePool",
            [
                ("PoolSettings", poolXml),
                ("ParentPools", Array.Empty<string>()),
                ("AllocationSettings", allocXmls.ToArray()),
            ],
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task DeleteVirtualSanAsync(string sanPath, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(ResourcePoolService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "DeletePool", [("Pool", sanPath)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task CreateVirtualFloppyDiskAsync(string path, CancellationToken cancellationToken = default)
    {
        var trimmed = path.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("Floppy disk path cannot be empty.", nameof(path));
        }

        var service = await SingletonServiceAsync(ImageManagementService, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "CreateVirtualFloppyDisk", [("Path", trimmed)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    // -------------------------------------------------------------------------
    // Virtual Hard Disk Management (Inspect, Create, Edit)
    // -------------------------------------------------------------------------

    public async Task<VirtualHardDiskInfo> InspectVhdAsync(string vhdPath, CancellationToken cancellationToken = default)
    {
        var trimmed = vhdPath.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("Virtual hard disk path cannot be empty.", nameof(vhdPath));
        }

        var service = await SingletonServiceAsync(ImageManagementService, cancellationToken).ConfigureAwait(false);
        var outSd = await _hvRows.InvokeRowAsync(
            service, "GetVirtualHardDiskSettingData", [("Path", trimmed)], cancellationToken).ConfigureAwait(false);
        var sdRet = outSd.GetValue<long>("ReturnValue") ?? 0;
        if (sdRet != 0)
        {
            throw new InvalidOperationException($"GetVirtualHardDiskSettingData failed with return code {sdRet}.");
        }

        var sdXml = Text(outSd, "SettingData");

        var outState = await _hvRows.InvokeRowAsync(
            service, "GetVirtualHardDiskState", [("Path", trimmed)], cancellationToken).ConfigureAwait(false);
        var stateXml = (outState.GetValue<long>("ReturnValue") ?? -1) == 0 ? Text(outState, "State") : "";

        return new VirtualHardDiskInfo
        {
            Path = ExtractCimXmlProp(sdXml, "Path") ?? trimmed,
            Format = VhdEnumExtensions.FormatFromCim((ushort)ExtractCimXmlU64(sdXml, "Format", 3)),
            DiskType = VhdEnumExtensions.TypeFromCim((ushort)ExtractCimXmlU64(sdXml, "Type", 3)),
            MaxInternalSizeBytes = ExtractCimXmlU64(sdXml, "MaxInternalSize"),
            FileSizeBytes = ExtractCimXmlU64(stateXml, "FileSize"),
            MinInternalSizeBytes = ExtractCimXmlU64(stateXml, "MinInternalSize"),
            ParentPath = ExtractCimXmlProp(sdXml, "ParentPath") ?? "",
            BlockSizeBytes = (uint)ExtractCimXmlU64(sdXml, "BlockSize"),
            LogicalSectorSize = (uint)ExtractCimXmlU64(sdXml, "LogicalSectorSize", 512),
            PhysicalSectorSize = (uint)ExtractCimXmlU64(sdXml, "PhysicalSectorSize", 4096),
            InUse = string.Equals(ExtractCimXmlProp(stateXml, "InUse"), "true", StringComparison.OrdinalIgnoreCase),
        };
    }

    public async Task CreateVhdAsync(NewVhdSpec spec, CancellationToken cancellationToken = default)
    {
        var trimmed = spec.Path.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("Virtual hard disk path cannot be empty.", nameof(spec));
        }

        var service = await SingletonServiceAsync(ImageManagementService, cancellationToken).ConfigureAwait(false);
        var props = new List<(string Name, object? Value)>
        {
            ("Path", trimmed),
            ("Format", (ushort)spec.Format),
            ("Type", (ushort)spec.DiskType),
        };
        if (spec.DiskType == VhdType.Differencing)
        {
            var parent = spec.ParentPath?.Trim();
            if (string.IsNullOrEmpty(parent))
            {
                throw new ArgumentException("Differencing disk requires a parent disk path.", nameof(spec));
            }

            props.Add(("ParentPath", parent));
        }
        else
        {
            props.Add(("MaxInternalSize", spec.MaxSizeBytes));
        }

        var xml = await CimXmlAsync("Msvm_VirtualHardDiskSettingData", props, cancellationToken).ConfigureAwait(false);
        await _jobs.RunAsync(service, "CreateVirtualHardDisk", [("VirtualDiskSettingData", xml)], cancellationToken: cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task EditVhdAsync(EditVhdOperation op, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(ImageManagementService, cancellationToken).ConfigureAwait(false);
        switch (op)
        {
            case EditVhdOperation.Compact compact:
                await _jobs.RunAsync(
                    service,
                    "CompactVirtualHardDisk",
                    [("Path", compact.Path), ("Mode", compact.Format == VhdFormat.Vhdx ? (ushort)1 : (ushort)0)],
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                break;

            case EditVhdOperation.Expand expand:
                await _jobs.RunAsync(
                    service,
                    "ResizeVirtualHardDisk",
                    [("Path", expand.Path), ("MaxInternalSize", expand.NewSizeBytes)],
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                break;

            case EditVhdOperation.Convert convert:
            {
                var xml = await CimXmlAsync(
                    "Msvm_VirtualHardDiskSettingData",
                    [
                        ("Path", convert.DestinationPath),
                        ("Format", (ushort)convert.Format),
                        ("Type", (ushort)convert.DiskType),
                    ],
                    cancellationToken).ConfigureAwait(false);
                await _jobs.RunAsync(
                    service,
                    "ConvertVirtualHardDisk",
                    [("SourcePath", convert.SourcePath), ("VirtualDiskSettingData", xml)],
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
            }

            case EditVhdOperation.Merge merge:
                await _jobs.RunAsync(
                    service,
                    "MergeVirtualHardDisk",
                    [("SourcePath", merge.SourcePath), ("DestinationPath", merge.DestinationPath ?? "")],
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
        }
    }

    // -------------------------------------------------------------------------
    // New VM Wizard, Export, Import, Move, Replication
    // -------------------------------------------------------------------------

    public async Task<string> CreateVmAsync(NewVmSpec spec, CancellationToken cancellationToken = default)
    {
        var trimmed = spec.Name.Trim();
        if (trimmed.Length == 0)
        {
            throw new ArgumentException("Virtual machine name cannot be empty.", nameof(spec));
        }

        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var subtype = spec.Generation == 2 ? "Microsoft:Hyper-V:SubType:2" : "Microsoft:Hyper-V:SubType:1";
        var vssdProps = new List<(string Name, object? Value)>
        {
            ("ElementName", trimmed),
            ("VirtualSystemSubType", subtype),
        };
        if (!string.IsNullOrWhiteSpace(spec.StorePath))
        {
            vssdProps.Add(("ConfigurationDataRoot", spec.StorePath.Trim()));
        }

        var vssdXml = await CimXmlAsync("Msvm_VirtualSystemSettingData", vssdProps, cancellationToken).ConfigureAwait(false);
        var outRow = await _jobs.RunAsync(
            service, "DefineSystem", [("SystemSettings", vssdXml)], cancellationToken: cancellationToken).ConfigureAwait(false);

        string vmId;
        if (outRow.GetReference("ResultingSystem") is { } resPath && ExtractGuid(resPath) is { } resGuid)
        {
            vmId = resGuid.ToUpperInvariant();
        }
        else
        {
            var vms = await _hyperV.GetMachinesAsync(cancellationToken).ConfigureAwait(false);
            var found = vms.LastOrDefault(m => m.Name.Equals(trimmed, StringComparison.Ordinal))
                ?? throw new InvalidOperationException($"Created virtual machine '{trimmed}' was not found.");
            vmId = found.Id.ToString("D").ToUpperInvariant();
        }

        // Configure memory
        var memRow = await QueryFirstSafeAsync(
            $"SELECT * FROM Msvm_MemorySettingData WHERE InstanceID LIKE 'Microsoft:{vmId}%'",
            cancellationToken).ConfigureAwait(false);
        if (memRow is not null)
        {
            var memXml = await _wmi.ToCimXmlAsync(
                memRow,
                [
                    ("VirtualQuantity", spec.StartupMemoryMb),
                    ("Reservation", Math.Min(spec.StartupMemoryMb, 512UL)),
                    ("DynamicMemoryEnabled", spec.DynamicMemory),
                ],
                cancellationToken).ConfigureAwait(false);
            await ModifyResourceSettingsAsync(service, [memXml], cancellationToken).ConfigureAwait(false);
        }

        // Default NIC
        await AddNetworkAdapterAsync(vmId, spec.SwitchId, cancellationToken).ConfigureAwait(false);

        // Disk
        string? vhdToAttach = null;
        switch (spec.DiskOption)
        {
            case NewVmDiskOption.CreateNew createNew:
                await CreateVhdAsync(
                    new NewVhdSpec
                    {
                        Path = createNew.Path,
                        Format = VhdFormat.Vhdx,
                        DiskType = VhdType.Dynamic,
                        MaxSizeBytes = createNew.SizeGb * 1024UL * 1024UL * 1024UL,
                    },
                    cancellationToken).ConfigureAwait(false);
                vhdToAttach = createNew.Path;
                break;

            case NewVmDiskOption.UseExisting useExisting when !string.IsNullOrWhiteSpace(useExisting.Path):
                vhdToAttach = useExisting.Path.Trim();
                break;
        }

        var vssdPath = RequirePath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        if (vhdToAttach is not null)
        {
            await AttachHardDiskAsync(vmId, vssdPath, spec.Generation, vhdToAttach, cancellationToken).ConfigureAwait(false);
        }

        if (!string.IsNullOrWhiteSpace(spec.InstallIsoPath))
        {
            await AttachDvdIsoAsync(vmId, vssdPath, spec.Generation, spec.InstallIsoPath.Trim(), cancellationToken)
                .ConfigureAwait(false);
        }

        return vmId;
    }

    public async Task<string> QuickCreateVmAsync(QuickCreateSpec spec, CancellationToken cancellationToken = default)
    {
        var vmName = spec.Name.Trim();
        if (vmName.Length == 0)
        {
            throw new ArgumentException("Virtual machine name cannot be empty.", nameof(spec));
        }

        var src = spec.InstallSourcePath.Trim();
        var isDiskImage = src.EndsWith(".vhdx", StringComparison.OrdinalIgnoreCase)
            || src.EndsWith(".vhd", StringComparison.OrdinalIgnoreCase)
            || src.EndsWith(".vhds", StringComparison.OrdinalIgnoreCase);

        NewVmDiskOption diskOpt;
        string? isoPath;
        if (isDiskImage)
        {
            diskOpt = new NewVmDiskOption.UseExisting(src);
            isoPath = null;
        }
        else
        {
            var defaultVhdDir = @"C:\ProgramData\Microsoft\Windows\Hyper-V\Virtual Hard Disks";
            try
            {
                var hs = await GetHostSettingsAsync(cancellationToken).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(hs.DefaultVhdPath))
                {
                    defaultVhdDir = hs.DefaultVhdPath;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
            }

            var safeName = string.Concat(vmName.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
            var vhdPath = $"{defaultVhdDir.TrimEnd('\\', '/')}\\{safeName}.vhdx";
            diskOpt = new NewVmDiskOption.CreateNew(vhdPath, Math.Max(16UL, spec.NewDiskSizeGb));
            isoPath = src.Length > 0 ? src : null;
        }

        var vmId = await CreateVmAsync(
            new NewVmSpec
            {
                Name = vmName,
                Generation = spec.Generation == 1 ? (byte)1 : (byte)2,
                StartupMemoryMb = Math.Max(512UL, spec.StartupMemoryMb),
                DynamicMemory = true,
                SwitchId = spec.SwitchId,
                DiskOption = diskOpt,
                InstallIsoPath = isoPath,
            },
            cancellationToken).ConfigureAwait(false);

        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var idUpper = vmId.ToUpperInvariant();

        if (spec.VirtualProcessors > 1)
        {
            var procRow = await QueryFirstSafeAsync(
                $"SELECT * FROM Msvm_ProcessorSettingData WHERE InstanceID LIKE 'Microsoft:{idUpper}%'",
                cancellationToken).ConfigureAwait(false);
            if (procRow is not null)
            {
                var procXml = await _wmi.ToCimXmlAsync(
                    procRow, [("VirtualQuantity", (ulong)spec.VirtualProcessors)], cancellationToken).ConfigureAwait(false);
                await ModifyResourceSettingsAsync(service, [procXml], cancellationToken).ConfigureAwait(false);
            }
        }

        if (spec.Generation != 1)
        {
            var vssd = await RealizedVssdAsync(idUpper, cancellationToken).ConfigureAwait(false);
            var changes = new List<(string Name, object? Value)>
            {
                ("SecureBootEnabled", spec.EnableSecureBoot),
            };
            if (!string.IsNullOrWhiteSpace(spec.SecureBootTemplateId))
            {
                changes.Add(("SecureBootTemplateId", spec.SecureBootTemplateId.Trim()));
            }

            var xml = await _wmi.ToCimXmlAsync(vssd, changes, cancellationToken).ConfigureAwait(false);
            await _jobs.RunAsync(service, "ModifySystemSettings", [("SystemSettings", xml)], cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }

        if (spec.StartAfterCreate)
        {
            await VmPowerActionAsync(vmId, VirtualMachineAction.Start, cancellationToken).ConfigureAwait(false);
        }

        return vmId;
    }

    private async Task AttachHardDiskAsync(
        string vmId, string vssdPath, byte generation, string vhdPath, CancellationToken cancellationToken)
    {
        var targetKind = generation == 2 ? ControllerKind.Scsi : ControllerKind.Ide;
        var controllers = await LoadStorageControllersAsync(vmId, cancellationToken).ConfigureAwait(false);
        if (targetKind == ControllerKind.Scsi && controllers.All(c => c.Kind != ControllerKind.Scsi))
        {
            await AddScsiControllerAsync(vmId, cancellationToken).ConfigureAwait(false);
            controllers = await LoadStorageControllersAsync(vmId, cancellationToken).ConfigureAwait(false);
        }

        var controller = controllers.FirstOrDefault(c => c.Kind == targetKind)
            ?? throw new InvalidOperationException($"No {targetKind.Label()} found on new VM.");
        await AddHardDriveAsync(vmId, controller.Path, 0, vhdPath, cancellationToken).ConfigureAwait(false);
        _ = vssdPath;
    }

    private async Task AttachDvdIsoAsync(
        string vmId, string vssdPath, byte generation, string isoPath, CancellationToken cancellationToken)
    {
        var controllers = await LoadStorageControllersAsync(vmId, cancellationToken).ConfigureAwait(false);
        if (generation == 1)
        {
            var existingDvd = controllers.SelectMany(c => c.Drives).FirstOrDefault(d => d.Kind == DriveKind.DvdDrive);
            if (existingDvd is not null)
            {
                await SetDvdMediaAsync(vmId, existingDvd.DrivePath, isoPath, cancellationToken).ConfigureAwait(false);
                return;
            }
        }

        var targetKind = generation == 2 ? ControllerKind.Scsi : ControllerKind.Ide;
        var controller = controllers.FirstOrDefault(c => c.Kind == targetKind);
        if (controller is not null)
        {
            await AddDvdDriveAsync(vmId, controller.Path, (uint)controller.Drives.Count, isoPath, cancellationToken)
                .ConfigureAwait(false);
        }

        _ = vssdPath;
    }

    public async Task ExportVmAsync(ExportVmSpec spec, CancellationToken cancellationToken = default)
    {
        var dest = spec.DestinationDirectory.Trim();
        if (dest.Length == 0)
        {
            throw new ArgumentException("Export destination directory is required.", nameof(spec));
        }

        var vm = await RequireVmAsync(spec.VmId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var exportXml = await CimXmlAsync(
            "Msvm_VirtualSystemExportSettingData",
            [
                ("CopySnapshotConfiguration", (byte)0),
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

    public async Task ImportVmAsync(ImportVmSpec spec, CancellationToken cancellationToken = default)
    {
        var defPath = spec.DefinitionPath.Trim();
        if (defPath.Length == 0)
        {
            throw new ArgumentException("Virtual machine definition file path is required.", nameof(spec));
        }

        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var outRow = await _jobs.RunAsync(
            service,
            "ImportSystemDefinition",
            [
                ("SystemDefinitionFile", defPath),
                ("SnapshotFolder", spec.SnapshotFolder.Trim()),
                ("GenerateNewSystemIdentifier", spec.ImportType == ImportVmType.CopyNewId),
            ],
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (outRow.GetReference("ImportedSystem") is { } plannedPath)
        {
            await _jobs.RunAsync(service, "ValidatePlannedSystem", [("PlannedSystem", plannedPath)], cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            await _jobs.RunAsync(service, "RealizePlannedSystem", [("PlannedSystem", plannedPath)], cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }
    }

    public async Task MoveVmAsync(MoveVmSpec spec, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(MigrationService, cancellationToken).ConfigureAwait(false);
        switch (spec)
        {
            case MoveVmSpec.MoveToHost toHost:
            {
                if (string.IsNullOrWhiteSpace(toHost.DestinationHost))
                {
                    throw new ArgumentException("Destination Hyper-V server name is required.", nameof(spec));
                }

                var vm = await RequireVmAsync(toHost.VmId, cancellationToken).ConfigureAwait(false);
                var migXml = await CimXmlAsync(
                    "Msvm_VirtualSystemMigrationSettingData",
                    [("MigrationType", toHost.IncludeStorage ? (ushort)32771 : (ushort)32768), ("TransportType", (ushort)5)],
                    cancellationToken).ConfigureAwait(false);
                var args = new List<(string Name, object? Value)>
                {
                    ("ComputerSystem", vm.Path),
                    ("DestinationHost", toHost.DestinationHost.Trim()),
                    ("MigrationSettingData", migXml),
                };
                if (toHost.IncludeStorage && !string.IsNullOrWhiteSpace(toHost.DestinationStoragePath))
                {
                    var vssd = await RealizedVssdAsync(toHost.VmId, cancellationToken).ConfigureAwait(false);
                    var dest = toHost.DestinationStoragePath.Trim();
                    var newVssd = await _wmi.ToCimXmlAsync(
                        vssd,
                        [
                            ("ConfigurationDataRoot", dest),
                            ("SnapshotDataRoot", dest),
                            ("SwapFileDataRoot", dest),
                        ],
                        cancellationToken).ConfigureAwait(false);
                    args.Add(("NewSystemSettingData", newVssd));
                }

                await _jobs.RunAsync(service, "MigrateVirtualSystemToHost", args, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                break;
            }

            case MoveVmSpec.MoveStorage storage:
            {
                var root = storage.DestinationRoot.Trim();
                if (root.Length == 0)
                {
                    throw new ArgumentException("Destination folder path is required.", nameof(spec));
                }

                var vm = await RequireVmAsync(storage.VmId, cancellationToken).ConfigureAwait(false);
                var vssd = await RealizedVssdAsync(storage.VmId, cancellationToken).ConfigureAwait(false);
                var snapDir = storage.MoveAllToSingleLocation || string.IsNullOrWhiteSpace(storage.SnapshotDestination)
                    ? root
                    : storage.SnapshotDestination.Trim();
                var swapDir = storage.MoveAllToSingleLocation || string.IsNullOrWhiteSpace(storage.SmartPagingDestination)
                    ? root
                    : storage.SmartPagingDestination.Trim();
                var vhdDir = storage.MoveAllToSingleLocation || string.IsNullOrWhiteSpace(storage.VhdDestination)
                    ? root
                    : storage.VhdDestination.Trim();

                var newVssd = await _wmi.ToCimXmlAsync(
                    vssd,
                    [
                        ("ConfigurationDataRoot", root),
                        ("SnapshotDataRoot", snapDir),
                        ("SwapFileDataRoot", swapDir),
                    ],
                    cancellationToken).ConfigureAwait(false);
                var migXml = await CimXmlAsync(
                    "Msvm_VirtualSystemMigrationSettingData",
                    [("MigrationType", (ushort)32769)],
                    cancellationToken).ConfigureAwait(false);

                var id = storage.VmId.ToUpperInvariant();
                var disks = await QuerySafeAsync(
                    $"SELECT * FROM Msvm_StorageAllocationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%' AND ResourceSubType='Microsoft:Hyper-V:Virtual Hard Disk'",
                    cancellationToken).ConfigureAwait(false);
                var newResources = new List<string>();
                foreach (var d in disks)
                {
                    var oldPath = FirstStringInArray(d, "HostResource");
                    if (string.IsNullOrEmpty(oldPath))
                    {
                        continue;
                    }

                    var fileName = Path.GetFileName(oldPath.Replace('/', '\\'));
                    var target = $"{vhdDir.TrimEnd('\\', '/')}\\{fileName}";
                    var xml = await _wmi.ToCimXmlAsync(d, [("HostResource", new[] { target })], cancellationToken)
                        .ConfigureAwait(false);
                    newResources.Add(xml);
                }

                var args = new List<(string Name, object? Value)>
                {
                    ("ComputerSystem", vm.Path),
                    ("MigrationSettingData", migXml),
                    ("NewSystemSettingData", newVssd),
                };
                if (newResources.Count > 0)
                {
                    args.Add(("NewResourceSettingData", newResources.ToArray()));
                }

                await _jobs.RunAsync(service, "MigrateVirtualSystemToHost", args, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                break;
            }
        }
    }

    public async Task EnableReplicationAsync(EnableReplicationSpec spec, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(spec.ReplicaServer))
        {
            throw new ArgumentException("Replica server name is required.", nameof(spec));
        }

        var vm = await RequireVmAsync(spec.VmId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        var id = spec.VmId.ToUpperInvariant();

        var existing = await QueryFirstSafeAsync(
            $"SELECT * FROM Msvm_ReplicationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
            cancellationToken).ConfigureAwait(false);

        var props = new List<(string Name, object? Value)>
        {
            ("RecoveryConnectionPoint", spec.ReplicaServer.Trim()),
            ("RecoveryServerPortNumber", spec.ReplicaPort),
            ("AuthenticationType", spec.AuthType),
            ("CompressionEnabled", spec.CompressionEnabled),
            ("ReplicationInterval", spec.FrequencySeconds),
            ("RecoveryHistory", spec.RecoveryHistory),
            ("ApplicationConsistentSnapshotInterval", spec.AppConsistentIntervalHours),
        };
        if (!string.IsNullOrWhiteSpace(spec.CertThumbprint))
        {
            props.Add(("RootCertificateThumbPrint", spec.CertThumbprint.Trim()));
        }

        var rsdXml = existing is not null
            ? await _wmi.ToCimXmlAsync(existing, props, cancellationToken).ConfigureAwait(false)
            : await CimXmlAsync("Msvm_ReplicationSettingData", props, cancellationToken).ConfigureAwait(false);

        await _jobs.RunAsync(
            service,
            "CreateReplicationRelationship",
            [("ComputerSystem", vm.Path), ("ReplicationSettingData", rsdXml)],
            cancellationToken: cancellationToken).ConfigureAwait(false);

        if (spec.StartImmediately)
        {
            await _jobs.RunAsync(
                service,
                "StartReplication",
                [("ComputerSystem", vm.Path), ("InitialReplicationType", (ushort)1)],
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<ReplicationHealthStats> GetReplicationHealthAsync(
        string vmId, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var baseInfo = await GetVmReplicationInfoAsync(vmId, cancellationToken).ConfigureAwait(false);
        var stats = new ReplicationHealthStats
        {
            VmId = vm.Id.ToString("D").ToUpperInvariant(),
            VmName = vm.Name,
            Enabled = baseInfo.Enabled,
            Mode = baseInfo.Mode,
            State = baseInfo.State,
            Health = baseInfo.Health,
            PrimaryServer = baseInfo.PrimaryServer,
            ReplicaServer = baseInfo.ReplicaServer,
            LastReplicationTime = baseInfo.LastReplicationTime,
        };

        if (!stats.Enabled)
        {
            return stats;
        }

        try
        {
            var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
            var output = await _hvRows.InvokeRowAsync(
                service, "GetReplicationStatistics", [("ComputerSystem", vm.Path)], cancellationToken).ConfigureAwait(false);
            if ((output.GetValue<long>("ReturnValue") ?? -1) == 0)
            {
                var xml = Text(output, "ReplicationStatistics");
                stats = stats with
                {
                    SuccessfulReplications = (uint)ExtractCimXmlU64(xml, "SuccessfulReplicationCount"),
                    MissedReplications = (uint)ExtractCimXmlU64(xml, "ReplicationMissCount"),
                    AverageSizeBytes = ExtractCimXmlU64(xml, "AverageReplicationSize"),
                    MaxSizeBytes = ExtractCimXmlU64(xml, "MaxReplicationSize"),
                    AverageLatencySecs = ExtractCimXmlU64(xml, "AverageReplicationLatency"),
                };
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
        }

        return stats;
    }

    public async Task ReplicationActionAsync(
        string vmId, ReplicationAction action, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(ReplicationService, cancellationToken).ConfigureAwait(false);
        switch (action)
        {
            case ReplicationAction.Pause:
                await _jobs.RunAsync(service, "SetReplicationState", [("ComputerSystem", vm.Path), ("RequestedState", (ushort)32771)], cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationAction.Resume:
                await _jobs.RunAsync(service, "SetReplicationState", [("ComputerSystem", vm.Path), ("RequestedState", (ushort)32772)], cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationAction.PlannedFailover or ReplicationAction.Failover:
                await _jobs.RunAsync(service, "InitiateFailover", [("ComputerSystem", vm.Path)], cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationAction.CommitFailover:
                await _jobs.RunAsync(service, "CommitFailover", [("ComputerSystem", vm.Path)], cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationAction.CancelFailover:
                await _jobs.RunAsync(service, "RevertFailover", [("ComputerSystem", vm.Path)], cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationAction.TestFailover:
                await _jobs.RunAsync(service, "TestReplicaSystem", [("ComputerSystem", vm.Path)], cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationAction.StopTestFailover:
                await VmDeleteAsync(vmId, cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationAction.ReverseReplication:
            {
                var id = vmId.ToUpperInvariant();
                var rsd = await QueryFirstAsync(
                    $"SELECT * FROM Msvm_ReplicationSettingData WHERE InstanceID LIKE 'Microsoft:{id}%'",
                    cancellationToken).ConfigureAwait(false)
                    ?? throw new InvalidOperationException("ReplicationSettingData not found.");
                var xml = await _wmi.ToCimXmlAsync(rsd, null, cancellationToken).ConfigureAwait(false);
                await _jobs.RunAsync(service, "ReverseReplicationRelationship", [("ComputerSystem", vm.Path), ("ReplicationSettingData", xml)], cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
            }
            case ReplicationAction.Resynchronize:
                await _jobs.RunAsync(service, "Resynchronize", [("ComputerSystem", vm.Path)], cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationAction.RemoveReplication:
                await _jobs.RunAsync(service, "RemoveReplicationRelationship", [("ComputerSystem", vm.Path)], cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
            case ReplicationAction.ResetStatistics:
                await _jobs.RunAsync(service, "ResetReplicationStatistics", [("ComputerSystem", vm.Path)], cancellationToken: cancellationToken).ConfigureAwait(false);
                break;
        }
    }
}
