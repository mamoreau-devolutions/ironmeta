using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

// New Virtual Hard Disk Wizard.

internal enum VhdContentChoice
{
    Blank,
    PhysicalDisk,
    VirtualDisk,
}

internal sealed class NewVhdDraft
{
    public NewDiskUse Using { get; init; }

    public VhdFormat Format { get; set; }

    public VhdType DiskType { get; set; } = VhdType.Dynamic;

    public string Name { get; set; } = "";

    public string Folder { get; set; } = "";

    public VhdContentChoice Content { get; set; }

    public ulong SizeGb { get; set; } = 127;

    /// <summary>The disks of the host, once they are read.</summary>
    public IReadOnlyList<PhysicalDisk>? Disks { get; set; }

    public string PhysicalDisk { get; set; } = "";

    public string SourcePath { get; set; } = "";

    public string ParentPath { get; set; } = "";

    public Action<string> Created { get; init; } = _ => { };

    public string Path => HostPaths.HostJoin(Folder.Trim(), Name.Trim());

    /// <summary>Whether the disk can be a differencing one.</summary>
    public bool CanDiffer => Format != VhdFormat.Vhds && Using != NewDiskUse.SharedDrive;

    /// <summary>Keep the extension that the format asks for.</summary>
    public void SetFormat(VhdFormat format)
    {
        Name = NewVhdWizard.WithExtension(Name, format);
        Format = format;
        if (!CanDiffer && DiskType == VhdType.Differencing)
        {
            DiskType = VhdType.Dynamic;
        }

        SizeGb = Math.Min(SizeGb, format.MaxSizeGb());
    }

    public NewVhdSpec Spec()
    {
        var content = (DiskType, Content) switch
        {
            (VhdType.Differencing, _) => NewVhdContent.Differences(ParentPath.Trim()),
            (_, VhdContentChoice.Blank) => NewVhdContent.Blank(SizeGb * NewVhdWizard.Gb),
            (_, VhdContentChoice.PhysicalDisk) => NewVhdContent.Copy(PhysicalDisk),
            _ => NewVhdContent.Copy(SourcePath.Trim()),
        };
        return new NewVhdSpec(Path, Format, DiskType, content);
    }
}

public static partial class DialogLauncher
{
    public static partial void OpenNewVhdWizard(AppState state, string serverKey, NewDiskUse use, Action<string> created) =>
        state.ReportFailure(() => NewVhdWizard.Open(state, serverKey, use, created));
}

internal static class NewVhdWizard
{
    internal const ulong Gb = 1024 * 1024 * 1024;

    public static bool Accepts(this NewDiskUse use, VhdFormat format) => use switch
    {
        NewDiskUse.HardDrive => format != VhdFormat.Vhds,
        NewDiskUse.SharedDrive => format != VhdFormat.Vhd,
        _ => true,
    };

    /// <summary>The name with the extension of a format in place of the one of another format.</summary>
    public static string WithExtension(string name, VhdFormat format)
    {
        name = name.Trim();
        var stem = name;
        var dot = name.LastIndexOf('.');
        if (dot >= 0)
        {
            var extension = name[(dot + 1)..];
            if (VhdFormats.All.Any(other => extension.Equals(other.Extension(), StringComparison.OrdinalIgnoreCase)))
            {
                stem = name[..dot];
            }
        }

        return stem.Length == 0 ? "" : $"{stem}.{format.Extension()}";
    }

    /// <summary>Open the wizard. <paramref name="created"/> gets the path of the new disk.</summary>
    public static void Open(AppState state, string serverKey, NewDiskUse use, Action<string> created)
    {
        var format = use == NewDiskUse.SharedDrive ? VhdFormat.Vhds : VhdFormat.Vhdx;
        var dialog = new Dialog<NewVhdDraft>
        {
            Title = "New Virtual Hard Disk Wizard",
            Size = (820, 560),
            Accept = "Finish",
            FinishesEarly = true,
            Pages =
            [
                new Page<NewVhdDraft>("Disk Format", FormatPage),
                new Page<NewVhdDraft>("Disk Type", TypePage),
                new Page<NewVhdDraft>("Name and Location", LocationPage).Checked(LocationProblem),
                new Page<NewVhdDraft>("Parent Disk", ParentPage)
                    .Checked(draft => draft.ParentPath.Trim().Length == 0 ? "Enter the path of the parent disk." : null)
                    .ShownIf(draft => draft.DiskType == VhdType.Differencing),
                new Page<NewVhdDraft>("Content", ContentPage)
                    .Checked(ContentProblem)
                    .ShownIf(draft => draft.DiskType != VhdType.Differencing),
                new Page<NewVhdDraft>("Summary", SummaryPage),
            ],
            Submit = Create,
        };
        var draft = new NewVhdDraft
        {
            Using = use,
            Format = format,
            Name = WithExtension("New Virtual Hard Disk", format),
            Created = created,
        };
        var form = Forms.OpenDialog(state, serverKey, dialog, draft);
        form.Load(
            "Reading the settings of the server\u2026",
            client => client.HostSettingsAsync(),
            (form, settings) => form.Change(draft =>
            {
                if (draft.Folder.Length == 0)
                {
                    draft.Folder = settings.DefaultVhdPath;
                }
            }));
    }

    public static string FormatNote(VhdFormat format) => format switch
    {
        VhdFormat.Vhd => "Up to 2,040 GB. Older versions of Windows and other hypervisors read it.",
        VhdFormat.Vhds =>
            "For disks that the virtual machines of a guest cluster share. They can be backed up and resized from the server. Needs Windows 10 or Windows Server 2016.",
        _ => "Up to 64 TB. It survives a power failure better and suits disks with large sectors. Needs Windows 8 or Windows Server 2012.",
    };

    public static string TypeNote(VhdType type) => type switch
    {
        VhdType.Fixed =>
            "The file has its full size from the start. Best for applications with much disk activity; it takes longer to create.",
        VhdType.Differencing => "The file only holds the changes to another disk, the parent, which must not change any more.",
        _ => "The file is small and grows as data is written. Best for most virtual machines.",
    };

    public static string? ExtensionProblem(string path, VhdFormat format)
    {
        var dot = path.LastIndexOf('.');
        var hasExtension = dot >= 0 && path[(dot + 1)..].Equals(format.Extension(), StringComparison.OrdinalIgnoreCase);
        return hasExtension ? null : $"The name must end with .{format.Extension()} for this format.";
    }

    private static void FormatPage(Form<NewVhdDraft> form)
    {
        var (use, current) = (form.Draft.Using, form.Draft.Format);
        foreach (var format in VhdFormats.All)
        {
            if (use.Accepts(format))
            {
                form.Choices([(format, format.Label())], current, (draft, value) => draft.SetFormat(value));
                form.Note(FormatNote(format));
            }
        }
    }

    private static void TypePage(Form<NewVhdDraft> form)
    {
        var (canDiffer, current) = (form.Draft.CanDiffer, form.Draft.DiskType);
        foreach (var type in (VhdType[])[VhdType.Fixed, VhdType.Dynamic, VhdType.Differencing])
        {
            if (type != VhdType.Differencing || canDiffer)
            {
                form.Choices([(type, type.Label())], current, (draft, value) => draft.DiskType = value);
                form.Note(TypeNote(type));
            }
        }
    }

    private static void LocationPage(Form<NewVhdDraft> form)
    {
        var (name, folder) = (form.Draft.Name, form.Draft.Folder);
        form.Text("Name of the file:", name, (draft, value) => draft.Name = value);
        form.Path("Folder:", folder, PathKind.Folder, (draft, value) => draft.Folder = value);
    }

    internal static string? LocationProblem(NewVhdDraft draft)
    {
        if (draft.Name.Trim().Length == 0)
        {
            return "Enter the name of the file.";
        }

        if (draft.Name.IndexOfAny(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) >= 0)
        {
            return "The name of a file cannot have any of \\ / : * ? \" < > |";
        }

        if (draft.Folder.Trim().Length == 0)
        {
            return "Enter the folder of the file.";
        }

        return ExtensionProblem(draft.Name.Trim(), draft.Format);
    }

    private static void ParentPage(Form<NewVhdDraft> form)
    {
        form.Note("The new disk starts with the content of this one, and keeps the changes. The parent must have the same format.");
        form.Path("Parent disk:", form.Draft.ParentPath, PathKind.VhdFiles, (draft, value) => draft.ParentPath = value);
    }

    private static void ContentPage(Form<NewVhdDraft> form)
    {
        var draft = form.Draft;
        var (content, sizeGb, largest, source, disks, physicalDisk) =
            (draft.Content, draft.SizeGb, draft.Format.MaxSizeGb(), draft.SourcePath, draft.Disks, draft.PhysicalDisk);
        form.Choices(
            [
                (VhdContentChoice.Blank, "A blank disk"),
                (VhdContentChoice.PhysicalDisk, "A copy of a physical disk of the server"),
                (VhdContentChoice.VirtualDisk, "A copy of a virtual hard disk"),
            ],
            content,
            (draft, value) => draft.Content = value);
        switch (content)
        {
            case VhdContentChoice.Blank:
                form.Number("Size (GB):", sizeGb, 1, largest, (draft, value) => draft.SizeGb = value);
                form.Note($"At most {largest} GB in this format.");
                break;
            case VhdContentChoice.VirtualDisk:
                form.Path("Disk to copy:", source, PathKind.VhdFiles, (draft, value) => draft.SourcePath = value);
                break;
            default:
                PhysicalDisks(form, disks, physicalDisk);
                break;
        }
    }

    private static void PhysicalDisks(Form<NewVhdDraft> form, IReadOnlyList<PhysicalDisk>? disks, string current)
    {
        if (disks is null)
        {
            form.Load(
                "Reading the disks of the server\u2026",
                client => client.ListPhysicalDisksAsync(),
                (form, disks) => form.Change(draft =>
                {
                    if (disks.Count > 0)
                    {
                        draft.PhysicalDisk = disks[0].Path;
                    }

                    draft.Disks = disks;
                }));
            return;
        }

        if (disks.Count == 0)
        {
            form.Warning("The server shows no disk to this account. Only administrators can see them.");
            return;
        }

        form.Choices(
            [.. disks.Select(disk => (disk.Path, $"{disk.Path} \u2014 {disk.Name}, {Format.FormatBytes(disk.SizeBytes)}"))],
            current,
            (draft, value) => draft.PhysicalDisk = value);
        form.Note("The copy is only consistent when nothing writes to the disk meanwhile.");
    }

    private static string? ContentProblem(NewVhdDraft draft) => draft.Content switch
    {
        VhdContentChoice.PhysicalDisk when draft.PhysicalDisk.Length == 0 => "Choose the disk to copy.",
        VhdContentChoice.VirtualDisk when draft.SourcePath.Trim().Length == 0 => "Enter the path of the disk to copy.",
        _ => null,
    };

    private static void SummaryPage(Form<NewVhdDraft> form)
    {
        var spec = form.Draft.Spec();
        form.Note("The wizard will create this virtual hard disk.");
        form.Fact("Format:", spec.Format.Label());
        form.Fact("Type:", spec.DiskType.Label());
        form.Fact("File:", spec.Path);
        switch (spec.Content)
        {
            case NewVhdContent.BlankContent blank:
                form.Fact("Size:", Format.FormatBytes(blank.SizeBytes));
                break;
            case NewVhdContent.DifferencesContent differences:
                form.Fact("Parent:", differences.ParentPath);
                break;
            case NewVhdContent.CopyContent copy:
                form.Fact("Copy of:", copy.SourcePath);
                break;
        }
    }

    private static void Create(Form<NewVhdDraft> form)
    {
        var spec = form.Draft.Spec();
        var path = spec.Path;
        form.SubmitThen<Unit>(
            Lane.Dedicated,
            $"Creating {path}\u2026",
            $"Created {path}.",
            async client =>
            {
                await client.CreateVhdAsync(spec).ConfigureAwait(false);
                return default;
            },
            (form, _) =>
            {
                form.Draft.Created(path);
                form.Close();
            });
    }
}
