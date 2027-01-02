using System.Globalization;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

// New Virtual Machine Wizard.

internal enum DiskChoice
{
    New,
    Existing,
    Later,
}

internal enum InstallChoice
{
    Later,
    Image,
    HostDvd,
    Floppy,
    Network,
}

internal sealed class NewVmDraft
{
    private const ulong DefaultMemoryMb = 4096;

    public NewVmDraft(VmSettingsHost host, HostSettings settings)
    {
        var (smallest, largest) = host.MemoryRangeMb;
        MemoryMb = Math.Clamp(DefaultMemoryMb, smallest, Math.Max(largest, smallest));
        HostDvd = host.DvdDrives.FirstOrDefault()?.Id ?? "";
        Host = host;
        DefaultVhdPath = settings.DefaultVhdPath;
        Folder = settings.DefaultVmPath;
    }

    public VmSettingsHost Host { get; }

    public string DefaultVhdPath { get; }

    public string Name { get; set; } = "New Virtual Machine";

    public bool HasOwnFolder { get; set; }

    public string Folder { get; set; }

    public byte Generation { get; set; } = 1;

    public ulong MemoryMb { get; set; }

    public bool HasDynamicMemory { get; set; }

    public string? Switch { get; set; }

    public DiskChoice Disk { get; set; } = DiskChoice.New;

    /// <summary>Name of the new disk; null while it follows that of the virtual machine.</summary>
    public string? OwnDiskName { get; set; }

    /// <summary>Folder of the new disk; null while it follows that of the virtual machine.</summary>
    public string? OwnDiskFolder { get; set; }

    public ulong DiskSizeGb { get; set; } = 127;

    public string ExistingDisk { get; set; } = "";

    public InstallChoice ChosenInstall { get; set; } = InstallChoice.Later;

    public string Image { get; set; } = "";

    public string HostDvd { get; set; }

    public string Floppy { get; set; } = "";

    public string DiskName() => OwnDiskName ?? $"{VmFileNames.FileNameOf(Name)}.vhdx";

    public string DiskFolder()
    {
        if (OwnDiskFolder is { } folder)
        {
            return folder;
        }

        if (HasOwnFolder)
        {
            var own = HostPaths.HostJoin(Folder.Trim(), VmFileNames.FileNameOf(Name));
            return HostPaths.HostJoin(own, "Virtual Hard Disks");
        }

        return DefaultVhdPath;
    }

    /// <summary>The choice, when the generation and the network still allow it.</summary>
    public InstallChoice Install() =>
        Disk != DiskChoice.New || !InstallChoices().Contains(ChosenInstall) ? InstallChoice.Later : ChosenInstall;

    public List<InstallChoice> InstallChoices()
    {
        List<InstallChoice> choices = [InstallChoice.Later, InstallChoice.Image];
        if (Generation == 1)
        {
            if (Host.DvdDrives.Count > 0)
            {
                choices.Add(InstallChoice.HostDvd);
            }

            choices.Add(InstallChoice.Floppy);
        }

        if (Switch is not null)
        {
            choices.Add(InstallChoice.Network);
        }

        return choices;
    }

    public NewVmSpec Spec() => new()
    {
        Name = Name.Trim(),
        StorePath = HasOwnFolder ? Folder.Trim() : null,
        Generation = Generation,
        Processors = null,
        StartupMemoryMb = MemoryMb,
        DynamicMemory = HasDynamicMemory,
        SwitchId = Switch,
        Disk = Disk switch
        {
            DiskChoice.New => NewVmDisk.New(HostPaths.HostJoin(DiskFolder().Trim(), DiskName().Trim()), DiskSizeGb),
            DiskChoice.Existing => NewVmDisk.Existing(ExistingDisk.Trim()),
            _ => NewVmDisk.None,
        },
        Installation = Install() switch
        {
            InstallChoice.Image => InstallSource.Image(Image.Trim()),
            InstallChoice.HostDvd => InstallSource.HostDvd(HostDvd),
            InstallChoice.Floppy => InstallSource.Floppy(Floppy.Trim()),
            InstallChoice.Network => InstallSource.Network,
            _ => InstallSource.Later,
        },
        SecureBoot = SecureBootSetup.Default,
    };

    public string SwitchName() =>
        Switch is { } id && Host.Switches.FirstOrDefault(other => other.Id == id) is { } found ? found.Name : "Not connected";
}

public static partial class DialogLauncher
{
    public static partial void OpenNewVmWizard(AppState state, string serverKey) => NewVmWizard.Open(state, serverKey);
}

internal static class NewVmWizard
{
    private const ulong MaxDiskGb = 64 * 1024;

    /// <summary>Read what the host offers, then open the wizard.</summary>
    public static void Open(AppState state, string serverKey) =>
        state.Run(
            serverKey,
            Lane.Shared,
            "Reading what the server offers\u2026",
            async client =>
            {
                var host = await client.VmSettingsHostAsync().ConfigureAwait(false);
                var settings = await client.HostSettingsAsync().ConfigureAwait(false);
                return (host, settings);
            },
            (state, result) =>
            {
                if (result.IsOk)
                {
                    state.ReportFailure(() => Show(state, serverKey, new NewVmDraft(result.Value.host, result.Value.settings)));
                }
                else
                {
                    state.ReportError(AppState.ErrorText(result.Error));
                }
            });

    private static void Show(AppState state, string serverKey, NewVmDraft draft)
    {
        var dialog = new Dialog<NewVmDraft>
        {
            Title = $"New Virtual Machine Wizard \u2014 {draft.Host.Name}",
            Size = (860, 580),
            Accept = "Finish",
            FinishesEarly = true,
            Pages =
            [
                new Page<NewVmDraft>("Name and Location", NamePage).Checked(NameProblem),
                new Page<NewVmDraft>("Generation", GenerationPage),
                new Page<NewVmDraft>("Memory", MemoryPage),
                new Page<NewVmDraft>("Network", NetworkPage),
                new Page<NewVmDraft>("Virtual Hard Disk", DiskPage).Checked(DiskProblem),
                new Page<NewVmDraft>("Installation", InstallPage)
                    .Checked(InstallProblem)
                    .ShownIf(draft => draft.Disk == DiskChoice.New),
                new Page<NewVmDraft>("Summary", SummaryPage),
            ],
            Submit = Create,
        };
        Forms.OpenDialog(state, serverKey, dialog, draft);
    }

    private static void NamePage(Form<NewVmDraft> form)
    {
        var (name, hasOwnFolder, folder) = (form.Draft.Name, form.Draft.HasOwnFolder, form.Draft.Folder);
        form.Note(
            "Choose a name that tells what the virtual machine is for. \"Finish\" creates it with the usual values for the pages that follow.");
        form.Text("Name:", name, (draft, value) => draft.Name = value);
        form.Toggle("Store the virtual machine in another folder", hasOwnFolder, (draft, value) => draft.HasOwnFolder = value);
        if (hasOwnFolder)
        {
            form.Path("Folder:", folder, PathKind.Folder, (draft, value) => draft.Folder = value);
            form.Note(
                "The virtual machine gets a folder with its name there. Checkpoints go to it too: choose a disk with enough room.");
        }
        else
        {
            form.Fact("Folder:", folder);
        }
    }

    private static string? NameProblem(NewVmDraft draft)
    {
        if (draft.Name.Trim().Length == 0)
        {
            return "Enter the name of the virtual machine.";
        }

        return draft.HasOwnFolder && draft.Folder.Trim().Length == 0 ? "Enter the folder of the virtual machine." : null;
    }

    private static void GenerationPage(Form<NewVmDraft> form)
    {
        var current = form.Draft.Generation;
        form.Choices([((byte)1, "Generation 1")], current, (draft, value) => draft.Generation = value);
        form.Note("With a BIOS and IDE disks, as in earlier versions of Hyper-V. For 32-bit systems and old ones.");
        form.Choices([((byte)2, "Generation 2")], current, (draft, value) => draft.Generation = value);
        form.Note("With UEFI firmware, Secure Boot and SCSI disks. The guest must be a 64-bit system that supports it.");
        form.Warning("The generation cannot change later.");
    }

    private static void MemoryPage(Form<NewVmDraft> form)
    {
        var (memory, isDynamic) = (form.Draft.MemoryMb, form.Draft.HasDynamicMemory);
        var (smallest, largest) = form.Draft.Host.MemoryRangeMb;
        form.Note("More memory than the least that the operating system asks for makes it faster.");
        form.Number("Memory at startup (MB):", memory, smallest, largest, (draft, value) => draft.MemoryMb = value);
        form.Note(string.Create(CultureInfo.InvariantCulture, $"From {smallest} to {largest} MB."));
        form.Check("Use dynamic memory", isDynamic, (draft, value) => draft.HasDynamicMemory = value);
        form.Note("The virtual machine then gets more or less memory as its guest needs it.");
    }

    private static void NetworkPage(Form<NewVmDraft> form)
    {
        var (switches, current) = (form.Draft.Host.Switches, form.Draft.Switch);
        form.Note("The virtual machine gets one network adapter. It can be connected to a virtual switch now or later.");
        SwitchSelect(form, "Connection:", switches, current, (draft, id) => draft.Switch = id);
    }

    /// <summary>A list of the switches, after "Not connected".</summary>
    internal static void SwitchSelect<D>(
        Form<D> form, string label, IReadOnlyList<VirtualSwitchInfo> switches, string? current, Action<D, string?> set)
        where D : class
    {
        List<string> names = ["Not connected", .. switches.Select(item => item.Name)];
        var index = switches.Select(item => item.Id).ToList().IndexOf(current!);
        form.Select(label, names, index + 1, (form, index) => set(form.Draft, index > 0 ? switches[index - 1].Id : null));
    }

    private static void DiskPage(Form<NewVmDraft> form)
    {
        var draft = form.Draft;
        var (choice, name, folder, size, existing) =
            (draft.Disk, draft.DiskName(), draft.DiskFolder(), draft.DiskSizeGb, draft.ExistingDisk);
        static void Set(NewVmDraft draft, DiskChoice value) => draft.Disk = value;
        form.Choices([(DiskChoice.New, "Create a virtual hard disk")], choice, Set);
        if (choice == DiskChoice.New)
        {
            form.Note("A VHDX file that grows as data is written. The New Virtual Hard Disk Wizard makes the other types.");
            form.Text("Name of the file:", name, (draft, value) => draft.OwnDiskName = value);
            form.Path("Folder:", folder, PathKind.Folder, (draft, value) => draft.OwnDiskFolder = value);
            form.Number("Size (GB, 64 TB at most):", size, 1, MaxDiskGb, (draft, value) => draft.DiskSizeGb = value);
        }

        form.Choices([(DiskChoice.Existing, "Use a virtual hard disk that exists")], choice, Set);
        if (choice == DiskChoice.Existing)
        {
            form.Path("File:", existing, PathKind.VhdFiles, (draft, value) => draft.ExistingDisk = value);
        }

        form.Choices([(DiskChoice.Later, "Attach a virtual hard disk later")], choice, Set);
    }

    private static bool HasExtension(string path, params string[] extensions)
    {
        path = path.Trim();
        var dot = path.LastIndexOf('.');
        if (dot < 0)
        {
            return false;
        }

        var extension = path[(dot + 1)..];
        return extensions.Any(expected => extension.Equals(expected, StringComparison.OrdinalIgnoreCase));
    }

    internal static string? DiskProblem(NewVmDraft draft) => draft.Disk switch
    {
        DiskChoice.New when !HasExtension(draft.DiskName(), "vhdx") => "The name of the disk must end with .vhdx.",
        DiskChoice.New when draft.DiskFolder().Trim().Length == 0 => "Enter the folder of the disk.",
        DiskChoice.Existing when draft.Generation == 2 && !HasExtension(draft.ExistingDisk, "vhdx", "avhdx") =>
            "The second generation needs a VHDX file.",
        DiskChoice.Existing when !HasExtension(draft.ExistingDisk, "vhdx", "vhd", "avhdx", "avhd") =>
            "Choose a virtual hard disk (.vhdx or .vhd).",
        _ => null,
    };

    private static void InstallPage(Form<NewVmDraft> form)
    {
        var draft = form.Draft;
        var (choices, current, image, drives, drive, floppy, generation) =
            (draft.InstallChoices(), draft.Install(), draft.Image, draft.Host.DvdDrives, draft.HostDvd, draft.Floppy, draft.Generation);
        form.Note("The virtual machine starts from the installation media that you choose here.");
        foreach (var choice in choices)
        {
            var label = choice switch
            {
                InstallChoice.Image => "Install from an image file (.iso)",
                InstallChoice.HostDvd => "Install from a DVD drive of the server",
                InstallChoice.Floppy => "Install from a virtual floppy disk (.vfd)",
                InstallChoice.Network => "Install over the network",
                _ => "Install an operating system later",
            };
            form.Choices([(choice, label)], current, (draft, value) => draft.ChosenInstall = value);
            if (choice != current)
            {
                continue;
            }

            switch (choice)
            {
                case InstallChoice.Image:
                    form.Path("Image file:", image, PathKind.IsoFiles, (draft, value) => draft.Image = value);
                    break;
                case InstallChoice.Floppy:
                    form.Path("Floppy disk:", floppy, PathKind.FloppyFiles, (draft, value) => draft.Floppy = value);
                    break;
                case InstallChoice.HostDvd:
                    {
                        var list = drives.ToList();
                        var selected = list.FindIndex(other => other.Id == drive);
                        form.Select(
                            "Drive:",
                            [.. list.Select(item => item.Name)],
                            selected < 0 ? null : selected,
                            (form, index) =>
                            {
                                if (index < list.Count)
                                {
                                    form.Draft.HostDvd = list[index].Id;
                                }
                            });
                        break;
                    }

                case InstallChoice.Network when generation == 1:
                    form.Note("The virtual machine gets a legacy network adapter: only that one can start it.");
                    break;
            }
        }

        if (!choices.Contains(InstallChoice.Network))
        {
            form.Note("To install over the network, connect the network adapter first.");
        }
    }

    private static string? InstallProblem(NewVmDraft draft) => draft.Install() switch
    {
        InstallChoice.Image when !draft.Image.Trim().EndsWith(".iso", StringComparison.OrdinalIgnoreCase) =>
            "Choose an image file (.iso).",
        InstallChoice.Floppy when !draft.Floppy.Trim().EndsWith(".vfd", StringComparison.OrdinalIgnoreCase) =>
            "Choose a virtual floppy disk (.vfd).",
        _ => null,
    };

    private static void SummaryPage(Form<NewVmDraft> form)
    {
        var (spec, switchName) = (form.Draft.Spec(), form.Draft.SwitchName());
        form.Note("The wizard will create this virtual machine.");
        form.Fact("Name:", spec.Name);
        if (spec.StorePath is { } folder)
        {
            form.Fact("Folder:", folder);
        }

        form.Fact("Generation:", spec.Generation.ToString(CultureInfo.InvariantCulture));
        var dynamic = spec.DynamicMemory ? ", dynamic" : "";
        form.Fact("Memory:", string.Create(CultureInfo.InvariantCulture, $"{spec.StartupMemoryMb} MB{dynamic}"));
        form.Fact("Network:", switchName);
        var disk = spec.Disk switch
        {
            NewVmDisk.NewDisk created => string.Create(CultureInfo.InvariantCulture, $"{created.Path} (new, {created.SizeGb} GB)"),
            NewVmDisk.ExistingDisk existing => existing.Path,
            NewVmDisk.CopyDisk copy => copy.Path,
            _ => "None",
        };
        form.Fact("Virtual hard disk:", disk);
        var source = spec.Installation switch
        {
            InstallSource.ImageSource image => image.Path,
            InstallSource.FloppySource floppy => floppy.Path,
            InstallSource.HostDvdSource => "From a DVD drive of the server",
            InstallSource.NetworkSource => "Over the network",
            _ => "Installed later",
        };
        form.Fact("Operating system:", source);
    }

    private static void Create(Form<NewVmDraft> form)
    {
        var spec = form.Draft.Spec();
        var name = spec.Name;
        form.SubmitThen(
            Lane.Dedicated,
            $"Creating {name}\u2026",
            $"Created {name}.",
            client => client.CreateVmAsync(spec),
            (form, id) =>
            {
                form.State.SelectVms([id]);
                form.Close();
            });
    }
}
