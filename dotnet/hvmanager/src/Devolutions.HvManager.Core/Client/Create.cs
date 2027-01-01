// Making virtual machines.

using System.Runtime.CompilerServices;

namespace Devolutions.HvManager.Core;

public sealed partial class HyperVClient
{
    private const ulong Gb = 1024 * 1024 * 1024;

    /// <summary>Create a virtual machine. Returns its identifier. Nothing is left of it when a step fails.</summary>
    public async Task<string> CreateVmAsync(NewVmSpec spec, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        CheckNewVm(spec);
        var id = await DefineVmAsync(spec, cancellationToken).ConfigureAwait(false);
        var hasNewDisk = new StrongBox<bool>();
        try
        {
            await ConfigureNewVmAsync(id, spec, hasNewDisk, cancellationToken).ConfigureAwait(false);
            return id;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await VmDeleteAsync(id, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                Log.Warn("Cannot delete the virtual machine that could not be configured", e);
            }

            if (hasNewDisk.Value && CreatedDiskPath(spec.Disk) is { } path)
            {
                try
                {
                    await DeleteHostFileAsync(path, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    Log.Warn("Cannot delete the virtual hard disk of the virtual machine that could not be configured", e);
                }
            }

            throw;
        }
    }

    /// <summary>Create a virtual machine from an image or from a copy of a virtual hard disk.</summary>
    public async Task<string> QuickCreateVmAsync(QuickCreateSpec spec, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        var source = spec.Source.Trim();
        var dot = source.LastIndexOf('.');
        var extension = dot < 0 ? null : source[(dot + 1)..].ToLowerInvariant();
        var isDisk = extension is "vhd" or "vhdx";
        if (source.Length != 0 && !isDisk && extension != "iso")
        {
            throw HvException.InvalidInput(
                "The installation source is an image (.iso) or a virtual hard disk (.vhdx, .vhd).");
        }

        var folder = (await HostSettingsAsync(cancellationToken).ConfigureAwait(false)).DefaultVhdPath;
        var path = await FreeFileNameAsync(folder, VmFileNames.FileNameOf(spec.Name), "vhdx", cancellationToken)
            .ConfigureAwait(false);
        return await CreateVmAsync(
            new NewVmSpec
            {
                Name = spec.Name,
                StorePath = null,
                Generation = spec.Generation,
                Processors = spec.Processors,
                StartupMemoryMb = spec.StartupMemoryMb,
                DynamicMemory = true,
                SwitchId = spec.SwitchId,
                Disk = isDisk ? NewVmDisk.Copy(source, path) : NewVmDisk.New(path, spec.DiskSizeGb),
                Installation = isDisk || source.Length == 0 ? InstallSource.Later : InstallSource.Image(source),
                SecureBoot = spec.SecureBoot,
                UsesHyperVSocket = spec.UsesHyperVSocket,
                BootSource = spec.BootSource,
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>A path in <paramref name="folder"/> that no file has.</summary>
    private async Task<string> FreeFileNameAsync(string folder, string name, string extension, CancellationToken cancellationToken)
    {
        var path = HostPaths.HostJoin(folder, $"{name}.{extension}");
        var number = 2u;
        while (await FileExistsAsync(path, cancellationToken).ConfigureAwait(false))
        {
            path = HostPaths.HostJoin(folder, $"{name} ({number}).{extension}");
            number++;
        }

        return path;
    }

    private async Task<string> DefineVmAsync(NewVmSpec spec, CancellationToken cancellationToken)
    {
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var properties = new List<(string Name, object? Value)>
        {
            ("ElementName", spec.Name.Trim()),
            ("VirtualSystemSubType", $"Microsoft:Hyper-V:SubType:{spec.Generation}"),
        };
        if (spec.UsesHyperVSocket)
        {
            properties.Add(("EnhancedSessionTransportType", HyperVSocket));
        }

        if (spec.StorePath is { } store && !string.IsNullOrWhiteSpace(store))
        {
            var folder = HostPaths.HostJoin(store.Trim(), VmFileNames.FileNameOf(spec.Name));
            foreach (var root in (string[])["ConfigurationDataRoot", "SnapshotDataRoot", "SwapFileDataRoot"])
            {
                properties.Add((root, folder));
            }
        }

        var xml = await _wmi.ToCimXmlAsync("Msvm_VirtualSystemSettingData", properties, cancellationToken).ConfigureAwait(false);
        var output = await RunJobAsync(service, "DefineSystem", [("SystemSettings", xml)], cancellationToken)
            .ConfigureAwait(false);
        return output.GetReference("ResultingSystem") is { } system && ExtractGuid(system) is { } id
            ? id.ToUpperInvariant()
            : throw HvException.OperationFailed("DefineSystem", 0, "Hyper-V does not tell which virtual machine it created.");
    }

    private async Task ConfigureNewVmAsync(
        string id, NewVmSpec spec, StrongBox<bool> hasNewDisk, CancellationToken cancellationToken)
    {
        var (saved, host) = await VmSettingsAsync(id, null, cancellationToken).ConfigureAwait(false);
        var wanted = saved.Copy();
        ApplyNewVm(spec, wanted, host);
        if (wanted.Problem(saved, host) is { } problem)
        {
            throw HvException.InvalidInput(problem.Text);
        }

        (string Path, NewVhdContent Content)? newDisk = spec.Disk switch
        {
            NewVmDisk.NewDisk disk => (disk.Path, NewVhdContent.Blank(disk.SizeGb > ulong.MaxValue / Gb ? ulong.MaxValue : disk.SizeGb * Gb)),
            NewVmDisk.CopyDisk disk => (disk.Path, NewVhdContent.Copy(disk.Source.Trim())),
            _ => null,
        };
        if (newDisk is { } create)
        {
            await CreateVhdAsync(
                new NewVhdSpec(create.Path.Trim(), VhdFormat.Vhdx, VhdType.Dynamic, create.Content),
                cancellationToken).ConfigureAwait(false);
            hasNewDisk.Value = true;
        }

        await SaveVmSettingsAsync(saved, wanted, cancellationToken).ConfigureAwait(false);

        // The firmware lists the devices once they exist.
        if (spec.Generation == 2 && FirstBootDevice(spec) is not null)
        {
            var (again, _) = await VmSettingsAsync(id, null, cancellationToken).ConfigureAwait(false);
            var reordered = again.Copy();
            StartFrom(spec, reordered);
            await SaveVmSettingsAsync(again, reordered, cancellationToken).ConfigureAwait(false);
        }

        if (spec.BootSource is { } source && spec.Generation == 2)
        {
            await AddBootSourceAsync(id, source, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Add an entry to the boot order.</summary>
    private async Task AddBootSourceAsync(string id, BootSource source, CancellationToken cancellationToken)
    {
        // The management service of Hyper-V crashes when there is none.
        if (string.IsNullOrWhiteSpace(source.DevicePath))
        {
            throw HvException.InvalidInput("What the virtual machine starts from has no firmware path.");
        }

        var xml = await _wmi.ToCimXmlAsync(
            "Msvm_BootSourceSettingData",
            [
                ("BootSourceType", source.Kind),
                ("OtherLocation", source.Location),
                ("FirmwareDevicePath", source.DevicePath),
                ("BootSourceDescription", source.Description),
            ],
            cancellationToken).ConfigureAwait(false);
        var system = RowPath(await RealizedVssdAsync(id, cancellationToken).ConfigureAwait(false));
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(
            service,
            "AddBootSourceSettings",
            [("AffectedConfiguration", system), ("BootSourceSettings", new[] { xml })],
            cancellationToken).ConfigureAwait(false);
    }

    internal static void CheckNewVm(NewVmSpec spec)
    {
        var isFirstOnly = spec.Installation is InstallSource.HostDvdSource or InstallSource.FloppySource;
        var problem = string.IsNullOrWhiteSpace(spec.Name) ? "Enter the name of the virtual machine."
            : spec.Generation is not (1 or 2) ? "A virtual machine is of generation 1 or 2."
            : spec.Generation == 2 && isFirstOnly
                ? "The second generation has no access to the DVD drives of the server, and no diskette drive."
            : null;
        if (problem is not null)
        {
            throw HvException.InvalidInput(problem);
        }
    }

    /// <summary>Put what <paramref name="spec"/> asks for in the settings that Hyper-V gave to the virtual machine.</summary>
    internal static void ApplyNewVm(NewVmSpec spec, VmSettings settings, VmSettingsHost host)
    {
        var isSecond = spec.Generation == 2;
        settings.Processor.Count = Math.Max(spec.Processors ?? (host.LogicalProcessors / 2), 1);
        var memory = settings.Memory;
        memory.StartupMb = spec.StartupMemoryMb;
        memory.IsDynamic = spec.DynamicMemory;
        memory.MinimumMb = Math.Min(memory.MinimumMb, memory.StartupMb);
        memory.MaximumMb = Math.Max(memory.MaximumMb, memory.StartupMb);
        if (isSecond)
        {
            switch (spec.SecureBoot)
            {
                case SecureBootSetup.OffSetup:
                    settings.Security.HasSecureBoot = false;
                    break;
                case SecureBootSetup.TemplateSetup template:
                    settings.Security.HasSecureBoot = true;
                    settings.Security.SecureBootTemplate = template.Id;
                    break;
            }
        }

        // Only a legacy adapter starts the first generation from the network.
        var isLegacy = !isSecond && spec.Installation is InstallSource.NetworkSource;
        var adapterId = settings.AddNetworkAdapter(isLegacy);
        if (settings.NetworkAdapter(adapterId) is { } adapter && spec.SwitchId is { } switchId)
        {
            adapter.Switch = switchId;
        }

        List<string> OfKind(ControllerKind kind) =>
            [.. settings.Controllers.Where(controller => controller.Kind == kind).Select(controller => controller.Id)];

        var scsi = OfKind(ControllerKind.Scsi) is [var first, ..] ? first : settings.AddScsiController();
        string forDisk, forDvd;
        if (isSecond)
        {
            (forDisk, forDvd) = (scsi, scsi);
        }
        else
        {
            var ide = OfKind(ControllerKind.Ide);
            (forDisk, forDvd) = (ide.ElementAtOrDefault(0) ?? "", ide.ElementAtOrDefault(1) ?? "");
        }

        var diskPath = spec.Disk is NewVmDisk.ExistingDisk existing ? existing.Path : CreatedDiskPath(spec.Disk);
        if (diskPath is not null)
        {
            AddNewDrive(settings, forDisk, DiskDriveKind.HardDisk, DriveMedia.File(diskPath.Trim()));
        }

        var dvd = spec.Installation switch
        {
            InstallSource.ImageSource image => DriveMedia.File(image.Path.Trim()),
            InstallSource.HostDvdSource hostDvd => DriveMedia.Physical(hostDvd.Id),

            // The first generation always gets a DVD drive.
            _ when !isSecond => DriveMedia.None,
            _ => null,
        };
        if (dvd is not null)
        {
            AddNewDrive(settings, forDvd, DiskDriveKind.Dvd, dvd);
        }

        if (spec.Installation is InstallSource.FloppySource floppy)
        {
            settings.Floppy = floppy.Path.Trim();
        }

        if (!isSecond)
        {
            StartFrom(spec, settings);
        }
    }

    /// <summary>The path of a disk that the creation makes.</summary>
    private static string? CreatedDiskPath(NewVmDisk disk) => disk switch
    {
        NewVmDisk.NewDisk created => created.Path,
        NewVmDisk.CopyDisk copied => copied.Path,
        _ => null,
    };

    private static void AddNewDrive(VmSettings settings, string controller, DiskDriveKind kind, DriveMedia media)
    {
        if (settings.AddDrive(controller, kind) is { } id && settings.Drive(id) is { } drive)
        {
            drive.Media = media;
        }
    }

    private enum FirstDevice
    {
        HardDisk,
        Dvd,
        Floppy,
        Network,
    }

    /// <summary>What the virtual machine starts from, when it is not what Hyper-V chooses.</summary>
    private static FirstDevice? FirstBootDevice(NewVmSpec spec) => spec.Installation switch
    {
        InstallSource.ImageSource or InstallSource.HostDvdSource => FirstDevice.Dvd,
        InstallSource.FloppySource => FirstDevice.Floppy,
        InstallSource.NetworkSource => FirstDevice.Network,
        _ when spec.Disk is NewVmDisk.ExistingDisk or NewVmDisk.CopyDisk => FirstDevice.HardDisk,
        _ => null,
    };

    /// <summary>Move the device of the installation to the start of the boot order.</summary>
    internal static void StartFrom(NewVmSpec spec, VmSettings settings)
    {
        if (FirstBootDevice(spec) is not { } first)
        {
            return;
        }

        if (spec.Generation == 1)
        {
            var device = first switch
            {
                FirstDevice.Floppy => BiosBootDevice.Floppy,
                FirstDevice.Dvd => BiosBootDevice.Cd,
                FirstDevice.HardDisk => BiosBootDevice.HardDrive,
                _ => BiosBootDevice.Network,
            };
            settings.BiosBootOrder = [.. settings.BiosBootOrder.OrderBy(other => other != device)];
            return;
        }

        bool IsFirst(BootEntry entry) => first switch
        {
            FirstDevice.Network => entry.Kind == BootEntryKind.Network,
            FirstDevice.Dvd or FirstDevice.HardDisk =>
                settings.Drive(entry.DeviceId) is { } drive && drive.IsDvd == (first == FirstDevice.Dvd),
            _ => false,
        };

        settings.BootOrder = [.. settings.BootOrder.Where(IsFirst), .. settings.BootOrder.Where(entry => !IsFirst(entry))];
    }
}
