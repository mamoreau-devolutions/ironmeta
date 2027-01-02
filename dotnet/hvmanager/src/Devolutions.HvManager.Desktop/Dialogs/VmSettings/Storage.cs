using System.Globalization;
using Devolutions.HvManager.Core;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>Controllers, the drives on them, and the diskette drive: <c>vm_settings/storage.rs</c>.</summary>
internal static class VmSettingsStorage
{
    private enum MediaKind
    {
        None,
        File,
        Physical,
    }

    private static Action<VmDraft, T> OnDrive<T>(string id, Action<Drive, T> change) => (draft, value) =>
    {
        if (draft.Wanted.Drive(id) is { } drive)
        {
            change(drive, value);
        }
    };

    /// <summary>A button that removes a device, and goes to the page of what it was on.</summary>
    public static void RemoveButton(Form<VmDraft> form, string id, SettingsPage next) =>
        form.Buttons(
        [
            new("Remove", form =>
            {
                form.Draft.Wanted.RemoveDevice(id);
                VmSettingsDialog.Go(form, next);
            }),
        ]);

    public static void Controller(Form<VmDraft> form, string id)
    {
        var (settings, newDrive) = (form.Draft.Wanted, form.Draft.NewDrive);
        if (settings.Controller(id) is not { } controller)
        {
            return;
        }

        var isScsi = controller.Kind == ControllerKind.Scsi;
        VmSettingsDialog.Begin(form, settings.ControllerName(id), isScsi ? Edit.ScsiDrive : Edit.IdeDrive);
        var drives = settings.DrivesOf(id);
        form.Fact("Locations in use:", $"{drives.Count} of {controller.Locations}");
        if (isScsi && settings.Generation == 1)
        {
            form.Note("The first generation does not start from a SCSI controller: its system disk needs an IDE controller.");
        }

        form.Heading("Add a drive");
        var options = new[] { DiskDriveKind.HardDisk, DiskDriveKind.Dvd, DiskDriveKind.SharedDisk }
            .Where(kind => settings.Accepts(controller, kind))
            .Select(kind => (kind, kind.Label()))
            .ToList();
        var current = settings.Accepts(controller, newDrive) ? newDrive : DiskDriveKind.HardDisk;
        var isFull = settings.FreeLocations(controller, "").Count == 0;
        if (isFull)
        {
            form.Warning("The controller has no free location.");
        }

        form.SetEditable(form.IsEditable && !isFull);
        form.Choices(options, current, (draft, value) => draft.NewDrive = value);
        if (current == DiskDriveKind.SharedDisk)
        {
            form.Note("A shared drive is a virtual hard disk that the virtual machines of a guest cluster use at the same time.");
        }

        form.Buttons(
        [
            new("Add", form =>
            {
                if (form.Draft.Wanted.AddDrive(id, current) is { } added)
                {
                    VmSettingsDialog.Go(form, SettingsPage.Drive(added));
                }
            }),
        ]);
        if (isScsi)
        {
            form.Heading("Remove the controller");
            form.Note("Its drives go with it. The files of the virtual hard disks stay.");
            form.SetEditable(settings.Allows(Edit.Hardware));
            RemoveButton(form, id, SettingsPage.AddHardware);
        }
    }

    /// <summary>The controller and the location of a drive.</summary>
    private static void Place(Form<VmDraft> form, VmSettings settings, Drive drive)
    {
        var controllers = settings.Controllers
            .Where(controller => controller.Id == drive.Controller || settings.Accepts(controller, drive.Kind))
            .ToList();
        var names = controllers.Select(controller => settings.ControllerName(controller.Id)).ToList();
        var selected = controllers.FindIndex(controller => controller.Id == drive.Controller);
        if (selected < 0)
        {
            return;
        }

        var current = controllers[selected];
        var id = drive.Id;
        form.Select("Controller:", names, selected, (form, index) =>
        {
            if (index >= controllers.Count)
            {
                return;
            }

            var target = controllers[index];
            form.Change(draft =>
            {
                // The same location when it is free there.
                var free = draft.Wanted.FreeLocations(target, id);
                if (draft.Wanted.Drive(id) is not { } drive || free.Count == 0)
                {
                    return;
                }

                drive.Location = free.Contains(drive.Location) ? drive.Location : free[0];
                drive.Controller = target.Id;
            });
        });
        var free = settings.FreeLocations(current, drive.Id);
        var locations = Enumerable.Range(0, (int)current.Locations)
            .Select(location => free.Contains((uint)location)
                ? location.ToString(CultureInfo.InvariantCulture)
                : string.Create(CultureInfo.InvariantCulture, $"{location} (in use)"))
            .ToList();
        form.Select("Location:", locations, (int)drive.Location, (form, index) =>
        {
            if (form.Draft.Wanted.Drive(id) is { } drive)
            {
                drive.Location = (uint)index;
            }
        });
    }

    public static void Drive(Form<VmDraft> form, string id)
    {
        var (settings, host) = (form.Draft.Wanted, form.Draft.Host);
        if (settings.Drive(id) is not { } drive)
        {
            return;
        }

        var isScsi = settings.Controller(drive.Controller)?.Kind == ControllerKind.Scsi;
        VmSettingsDialog.Begin(form, drive.Kind.Label(), isScsi ? Edit.ScsiDrive : Edit.IdeDrive);
        var isMovable = form.IsEditable;
        if (drive.Kind == DiskDriveKind.KeyStorage)
        {
            form.Note("Holds the key with which the guest encrypts its disks. It has no file.");
            Place(form, settings, drive);
            RemoveButton(form, id, SettingsPage.Security);
            return;
        }

        Place(form, settings, drive);
        if (drive.Kind == DiskDriveKind.HardDisk)
        {
            form.Note("A system that is installed on this disk may not start from another place.");
        }

        form.Heading("Media");
        if (drive.IsDvd)
        {
            form.SetEditable(settings.Allows(Edit.DvdMedia));
            DvdMedia(form, settings, host, drive);
        }
        else
        {
            DiskMedia(form, settings, host, drive);
        }

        form.SetEditable(isMovable);
        form.Heading("Remove");
        form.Note(drive.IsDvd
            ? "Removes the drive from the virtual machine. The image file stays."
            : "Disconnects the disk from the virtual machine. Its file stays.");
        RemoveButton(form, id, SettingsPage.Controller(drive.Controller));
    }

    /// <summary>A list of drives of the host. The current one stays in it when the host does not show it any more.</summary>
    private static void DeviceChoice(Form<VmDraft> form, string label, Drive drive, IReadOnlyList<HostDevice> devices, string current)
    {
        List<HostDevice> all = [.. devices];
        int? selected = all.FindIndex(device => string.Equals(device.Id, current, StringComparison.OrdinalIgnoreCase));
        if (selected < 0)
        {
            selected = null;
            if (current.Length != 0)
            {
                selected = all.Count;
                all.Add(new HostDevice { Id = current, Name = "The drive in use, not available now" });
            }
        }

        var id = drive.Id;
        form.Select(label, all.Select(device => device.Name).ToList(), selected, (form, index) =>
        {
            if (form.Draft.Wanted.Drive(id) is { } drive && index < all.Count)
            {
                drive.Media = DriveMedia.Physical(all[index].Id);
            }
        });
    }

    private static MediaKind KindOf(DriveMedia media) => media switch
    {
        DriveMedia.FileMedia => MediaKind.File,
        DriveMedia.PhysicalMedia => MediaKind.Physical,
        _ => MediaKind.None,
    };

    private static DriveMedia Empty(MediaKind kind, IReadOnlyList<HostDevice> devices) => kind switch
    {
        MediaKind.File => DriveMedia.File(""),
        MediaKind.Physical => DriveMedia.Physical(devices.Count > 0 ? devices[0].Id : ""),
        _ => DriveMedia.None,
    };

    private static void DvdMedia(Form<VmDraft> form, VmSettings settings, VmSettingsHost host, Drive drive)
    {
        var kind = KindOf(drive.Media);
        List<(MediaKind, string)> options = [(MediaKind.None, "None"), (MediaKind.File, "Image file (.iso)")];

        // The second generation has no access to the DVD drives of the host.
        if (settings.Generation == 1 && (host.DvdDrives.Count != 0 || kind == MediaKind.Physical))
        {
            options.Add((MediaKind.Physical, "DVD drive of the server"));
        }

        var devices = host.DvdDrives;
        form.Choices(options, kind, OnDrive<MediaKind>(drive.Id, (drive, value) =>
        {
            if (KindOf(drive.Media) != value)
            {
                drive.Media = Empty(value, devices);
            }
        }));
        switch (drive.Media)
        {
            case DriveMedia.FileMedia file:
                form.Path("Image file:", file.Path, PathKind.IsoFiles, OnDrive<string>(drive.Id, (drive, value) =>
                    drive.Media = DriveMedia.File(value)));
                break;
            case DriveMedia.PhysicalMedia physical:
                DeviceChoice(form, "Drive:", drive, host.DvdDrives, physical.Id);
                break;
        }
    }

    private static void DiskMedia(Form<VmDraft> form, VmSettings settings, VmSettingsHost host, Drive drive)
    {
        var isShared = drive.Kind == DiskDriveKind.SharedDisk;
        var kind = KindOf(drive.Media) is MediaKind.None ? MediaKind.File : KindOf(drive.Media);
        if (!isShared)
        {
            var devices = host.Disks;
            form.Choices<MediaKind>(
                [(MediaKind.File, "Virtual hard disk"), (MediaKind.Physical, "Physical hard disk")],
                kind,
                OnDrive<MediaKind>(drive.Id, (drive, value) =>
                {
                    if (KindOf(drive.Media) != value)
                    {
                        drive.Media = value == MediaKind.File ? DriveMedia.None : Empty(value, devices);
                    }
                }));
        }

        if (drive.Media is DriveMedia.PhysicalMedia physical)
        {
            DeviceChoice(form, "Disk:", drive, host.Disks, physical.Id);
            form.Note("Only the disks that are offline on the server are listed. Its Disk Management takes them offline.");
            return;
        }

        PoolChoice(form, host, drive);
        form.Path("File of the virtual hard disk:", drive.File() ?? "", PathKind.VhdFiles, OnDrive<string>(drive.Id, (drive, value) =>
            drive.Media = value.Trim().Length == 0 ? DriveMedia.None : DriveMedia.File(value)));
        var id = drive.Id;
        form.Buttons(
        [
            new("New\u2026", form => DialogLauncher.OpenNewVhdWizard(
                form.State,
                form.ServerKey,
                isShared ? NewDiskUse.SharedDrive : NewDiskUse.HardDrive,
                path => form.Change(OnDrive<string>(id, (drive, path) => drive.Media = DriveMedia.File(path)).Bind(path)))),
        ]);

        // Looking at the file changes nothing in the settings.
        form.SetEditable(true);
        List<FormCommand<VmDraft>> tools =
        [
            new("Inspect\u2026", form => WithFile(form, id, path => DialogLauncher.OpenInspectVhd(form.State, form.ServerKey, path))),
        ];
        if (!settings.HasCheckpoints && !settings.IsCheckpoint)
        {
            tools.Add(new("Edit\u2026", form => WithFile(form, id, path => DialogLauncher.OpenEditVhdWizard(form.State, form.ServerKey, path))));
        }

        form.Buttons(tools);
        if (settings.HasCheckpoints)
        {
            form.Note("The disk cannot be edited while the virtual machine has checkpoints: they depend on it.");
        }

        if (drive.QualityPolicy.Length != 0)
        {
            form.Note("A storage quality of service policy applies to this disk.");
        }

        if (settings.Replication is { } details && details.Info.IsEnabled && drive.Path.Length == 0)
        {
            form.Warning("This disk will not be replicated: the disks to replicate are chosen when replication is set up.");
        }
    }

    internal static Action<VmDraft> Bind<T>(this Action<VmDraft, T> change, T value) => draft => change(draft, value);

    private static void WithFile(Form<VmDraft> form, string id, Action<string> open)
    {
        if (form.Draft.Wanted.Drive(id)?.File() is { Length: > 0 } file)
        {
            open(file);
        }
        else
        {
            form.ShowError("Enter the path of a virtual hard disk.");
        }
    }

    /// <summary>The resource pool of a disk, when the host has some or the disk is in one.</summary>
    private static void PoolChoice(Form<VmDraft> form, VmSettingsHost host, Drive drive)
    {
        var id = drive.Id;
        PoolList(form, host.PoolsOf(VmSettingsHost.DiskPool), drive.Pool, (form, pool) =>
        {
            if (form.Draft.Wanted.Drive(id) is { } drive)
            {
                drive.Pool = pool;
            }
        });
    }

    /// <summary>The resource pools of a kind, with "None" for none, and a warning when the current one is gone.</summary>
    internal static void PoolList<D>(Form<D> form, IReadOnlyList<string> pools, string current, Action<Form<D>, string> set)
        where D : class
    {
        if (pools.Count == 0 && current.Length == 0)
        {
            return;
        }

        List<string> all = ["", .. pools];
        var isKnown = all.Contains(current);
        if (!isKnown)
        {
            all.Add(current);
        }

        var names = all.Select(pool => pool.Length == 0 ? "None" : pool).ToList();
        form.Select("Resource pool:", names, all.IndexOf(current), (form, index) =>
        {
            if (index < all.Count)
            {
                set(form, all[index]);
            }
        });
        if (!isKnown)
        {
            form.Warning($"The resource pool {current} was renamed or deleted.");
        }
    }

    public static void Quality(Form<VmDraft> form, string id)
    {
        VmSettingsDialog.Begin(form, "Quality of Service", Edit.DriveQuality);
        if (form.Draft.Wanted.Drive(id) is not { } drive)
        {
            return;
        }

        if (drive.Media is DriveMedia.PhysicalMedia)
        {
            form.Note("The speed of a physical disk cannot be managed.");
            return;
        }

        if (drive.QualityPolicy.Length != 0)
        {
            form.Note("A storage administrator manages the speed of this disk with a policy.");
            form.Fact("Policy:", drive.QualityPolicy);
            form.Note("Remove a policy that is not the right one, then ask for another.");
            form.Buttons(
            [
                new("Remove Policy", form => form.Change(draft =>
                {
                    if (draft.Wanted.Drive(id) is { } drive)
                    {
                        drive.QualityPolicy = "";
                    }
                })),
            ]);
            form.SetEditable(false);
        }

        var isManaged = drive.MinIops != 0 || drive.MaxIops != 0;
        form.Toggle("Manage the speed of this disk", isManaged, OnDrive<bool>(id, (drive, value) =>
        {
            const ulong FirstLimit = 500;
            drive.MinIops = 0;
            drive.MaxIops = value ? FirstLimit : 0;
        }));
        if (!isManaged)
        {
            return;
        }

        form.Number("Minimum (operations per second):", drive.MinIops, 0, 1_000_000_000, OnDrive<ulong>(id, (drive, value) => drive.MinIops = value));
        form.Number("Maximum (operations per second):", drive.MaxIops, 0, 1_000_000_000, OnDrive<ulong>(id, (drive, value) => drive.MaxIops = value));
        form.Note("An operation is 8 KB or less: larger ones count as several. 0 sets no minimum or no maximum. Below the minimum the server only raises an event.");
    }

    public static void Floppy(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "Diskette Drive", Edit.FloppyMedia);
        form.Note("Virtual floppy disk file (.vfd) in the drive. Leave it empty for none.");
        form.Path("File:", form.Draft.Wanted.Floppy, PathKind.FloppyFiles, (draft, value) => draft.Wanted.Floppy = value);
        form.Buttons([new("Eject", form => form.Change(draft => draft.Wanted.Floppy = ""))]);
    }
}
