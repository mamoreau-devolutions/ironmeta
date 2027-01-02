using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

// Edit Virtual Hard Disk Wizard.

internal sealed class EditVhdDraft
{
    public string Path { get; set; } = "";

    /// <summary>What <see cref="Path"/> is, once it is read.</summary>
    public VirtualHardDiskInfo? ReadInfo { get; set; }

    public VhdAction? Action { get; set; }

    public ulong SizeGb { get; set; } = 1;

    /// <summary>Whether a merge goes to a new disk and not to the parent.</summary>
    public bool MergesToNew { get; set; }

    public VhdFormat Format { get; set; } = VhdFormat.Vhdx;

    public VhdType DiskType { get; set; } = VhdType.Dynamic;

    public string Destination { get; set; } = "";

    public string Parent { get; set; } = "";

    public bool IgnoresMismatch { get; set; }

    /// <summary>What was read, when it is still the disk of <see cref="Path"/>.</summary>
    public VirtualHardDiskInfo? Info() =>
        ReadInfo is { } info && info.Path.Equals(Path.Trim(), StringComparison.OrdinalIgnoreCase) ? info : null;

    public void SetInfo(VirtualHardDiskInfo info)
    {
        Path = info.Path;
        Format = info.Format == VhdFormat.Vhd ? VhdFormat.Vhdx : VhdFormat.Vhd;
        DiskType = info.DiskType;
        Parent = info.ParentPath;
        Destination = "";
        MergesToNew = false;
        IgnoresMismatch = false;
        Action = null;
        if (info.Actions() is [var action, ..])
        {
            SetAction(action, info);
        }

        ReadInfo = info;
    }

    public void SetAction(VhdAction action, VirtualHardDiskInfo info)
    {
        Action = action;
        switch (action)
        {
            case VhdAction.Expand:
                SizeGb = info.ExpandRangeGb().Smallest;
                break;
            case VhdAction.Shrink:
                SizeGb = info.ShrinkRangeGb()?.Smallest ?? 1;
                break;

            // The merged disk stands by itself.
            case VhdAction.Merge:
                DiskType = VhdType.Dynamic;
                break;
            case VhdAction.Convert:
                DiskType = info.DiskType;
                break;
        }
    }

    /// <summary>Whether the operation writes a new file.</summary>
    public bool MakesDisk => Action == VhdAction.Convert || (Action == VhdAction.Merge && MergesToNew);

    public EditVhdOperation? Operation()
    {
        if (Info() is not { } info || Action is not { } action)
        {
            return null;
        }

        var path = info.Path;
        if (MakesDisk)
        {
            return new EditVhdOperation.Convert(path, Destination.Trim(), Format, DiskType, Parent.Trim());
        }

        return action switch
        {
            VhdAction.Compact => new EditVhdOperation.Compact(path, info.Format),
            VhdAction.Expand or VhdAction.Shrink => new EditVhdOperation.Resize(path, SizeGb * NewVhdWizard.Gb),
            VhdAction.Reconnect => new EditVhdOperation.Reconnect(path, Parent.Trim(), IgnoresMismatch),
            _ => new EditVhdOperation.MergeToParent(path, info.ParentPath),
        };
    }
}

public static partial class DialogLauncher
{
    public static partial void OpenEditVhdWizard(AppState state, string serverKey, string path) =>
        state.ReportFailure(() => EditVhdWizard.Open(state, serverKey, path));
}

internal static class EditVhdWizard
{
    /// <summary>Open the wizard for a disk, or for one to choose when <paramref name="path"/> is empty.</summary>
    public static void Open(AppState state, string serverKey, string path)
    {
        var dialog = new Dialog<EditVhdDraft>
        {
            Title = "Edit Virtual Hard Disk Wizard",
            Size = (840, 600),
            Accept = "Finish",
            Pages =
            [
                new Page<EditVhdDraft>("Virtual Hard Disk", DiskPage)
                    .Checked(draft => draft.Path.Trim().Length == 0 ? "Enter the path of a virtual hard disk." : null),
                new Page<EditVhdDraft>("Action", ActionPage).Checked(ActionProblem),
                new Page<EditVhdDraft>("Options", OptionsPage)
                    .Checked(OptionsProblem)
                    .ShownIf(draft => draft.Action is { } action && action != VhdAction.Compact),
                new Page<EditVhdDraft>("Summary", SummaryPage),
            ],
            Submit = Edit,
        };
        Forms.OpenDialog(state, serverKey, dialog, new EditVhdDraft { Path = path.Trim() });
    }

    private static void DiskPage(Form<EditVhdDraft> form)
    {
        form.Path("File:", form.Draft.Path, PathKind.VhdFiles, (draft, value) => draft.Path = value);
        form.Warning(
            "Do not edit a disk that has checkpoints or that is the parent of differencing disks: they would be lost. Nor one that is replicated, or that a virtual machine uses in a chain.");
    }

    private static (string Label, string Note) ActionLabel(VhdAction action) => action switch
    {
        VhdAction.Compact => (
            "Compact",
            "Makes the file smaller, by dropping the space that the guest freed. The size of the disk stays the same."),
        VhdAction.Convert => ("Convert", "Copies the disk to another one with another format or type. The disk stays as it is."),
        VhdAction.Expand => ("Expand", "Makes the disk larger. The guest must extend its partitions afterwards."),
        VhdAction.Shrink => ("Shrink", "Makes the disk smaller, by the space after its last partition."),
        VhdAction.Merge => (
            "Merge",
            "Puts the changes that a differencing disk holds together with its parent, in the parent or in a new disk."),
        _ => ("Reconnect", "Tells the disk where its parent is now."),
    };

    private static void ActionPage(Form<EditVhdDraft> form)
    {
        var (path, info, current) = (form.Draft.Path.Trim(), form.Draft.Info(), form.Draft.Action);
        if (info is null)
        {
            form.Draft.Action = null;
            form.Load(
                "Reading the virtual hard disk\u2026",
                client => client.InspectVhdAsync(path),
                (form, info) =>
                {
                    // The user may have gone back to another path meanwhile.
                    if (form.Draft.Path.Trim() == path)
                    {
                        form.Change(draft => draft.SetInfo(info));
                    }
                });
            return;
        }

        var actions = info.Actions();
        if (actions.Count == 0)
        {
            form.Warning("Nothing can be done with this disk while it is in use.");
        }

        foreach (var action in actions)
        {
            var (label, note) = ActionLabel(action);
            form.Choices([((VhdAction?)action, label)], current, (draft, _) => draft.SetAction(action, info));
            form.Note(note);
        }

        form.Heading("The disk");
        InspectVhd.Describe(form, info);
    }

    internal static string? ActionProblem(EditVhdDraft draft)
    {
        if (draft.Info() is null)
        {
            return "The disk was not read.";
        }

        return draft.Action is null ? "Nothing can be done with this disk." : null;
    }

    private static void OptionsPage(Form<EditVhdDraft> form)
    {
        var (info, action, sizeGb) = (form.Draft.Info(), form.Draft.Action, form.Draft.SizeGb);
        if (info is null || action is null)
        {
            return;
        }

        switch (action.Value)
        {
            case VhdAction.Compact:
                break;
            case VhdAction.Convert:
                NewDisk(form, info);
                break;
            case VhdAction.Expand:
                {
                    var (smallest, largest) = info.ExpandRangeGb();
                    Resize(form, info, sizeGb, smallest, largest);
                    break;
                }

            case VhdAction.Shrink:
                {
                    var (smallest, largest) = info.ShrinkRangeGb() ?? (1, 1);
                    Resize(form, info, sizeGb, smallest, largest);
                    break;
                }

            case VhdAction.Merge:
                {
                    var mergesToNew = form.Draft.MergesToNew;
                    form.Choices([(false, "To the parent disk"), (true, "To a new disk")], mergesToNew, (draft, value) => draft.MergesToNew = value);
                    if (mergesToNew)
                    {
                        NewDisk(form, info);
                        break;
                    }

                    form.Fact("Parent disk:", info.ParentPath);
                    form.Warning("The parent takes the changes, and this disk is deleted. Other disks with the same parent stop working.");
                    break;
                }

            case VhdAction.Reconnect:
                {
                    var (parent, ignoresMismatch) = (form.Draft.Parent, form.Draft.IgnoresMismatch);
                    form.Path("Parent disk:", parent, PathKind.VhdFiles, (draft, value) => draft.Parent = value);
                    form.Check(
                        "Accept a parent that does not match the one that the disk was made from",
                        ignoresMismatch,
                        (draft, value) => draft.IgnoresMismatch = value);
                    form.Warning(
                        "With another parent, or one that changed, the data on the disk can be damaged. Accept it only when you know that the content is the same.");
                    break;
                }
        }
    }

    private static void Resize(Form<EditVhdDraft> form, VirtualHardDiskInfo info, ulong sizeGb, ulong smallest, ulong largest)
    {
        form.Fact("Current size:", Format.FormatBytes(info.MaxInternalSizeBytes));
        form.Number("New size (GB):", sizeGb, smallest, largest, (draft, value) => draft.SizeGb = value);
        form.Note($"From {smallest} to {largest} GB.");
    }

    /// <summary>The format, the type and the file of a new disk.</summary>
    private static void NewDisk(Form<EditVhdDraft> form, VirtualHardDiskInfo info)
    {
        var draft = form.Draft;
        var (format, diskType, destination, parent, isMerge) =
            (draft.Format, draft.DiskType, draft.Destination, draft.Parent, draft.Action == VhdAction.Merge);
        form.Heading("Format");
        foreach (var option in (VhdFormat[])[VhdFormat.Vhd, VhdFormat.Vhdx])
        {
            form.Choices([(option, option.Label())], format, (draft, value) =>
            {
                draft.Format = value;
                draft.Destination = NewVhdWizard.WithExtension(draft.Destination, value);
            });
            form.Note(NewVhdWizard.FormatNote(option));
        }

        form.Heading("Type");
        List<VhdType> types = [VhdType.Fixed, VhdType.Dynamic];
        if (info.DiskType == VhdType.Differencing && !isMerge)
        {
            types.Add(VhdType.Differencing);
        }

        foreach (var option in types)
        {
            form.Choices([(option, option.Label())], diskType, (draft, value) => draft.DiskType = value);
            form.Note(NewVhdWizard.TypeNote(option));
        }

        form.Heading("File");
        form.Path("New disk:", destination, PathKind.Save(format.Extension()), (draft, value) => draft.Destination = value);
        if (diskType == VhdType.Differencing)
        {
            form.Path("Parent of the new disk:", parent, PathKind.VhdFiles, (draft, value) => draft.Parent = value);
            form.Note("It must have the same content as the parent of this disk, and the format of the new one.");
        }
    }

    internal static string? OptionsProblem(EditVhdDraft draft)
    {
        var needsParent = draft.Action == VhdAction.Reconnect || (draft.MakesDisk && draft.DiskType == VhdType.Differencing);
        if (needsParent && draft.Parent.Trim().Length == 0)
        {
            return "Enter the path of the parent disk.";
        }

        if (!draft.MakesDisk)
        {
            return null;
        }

        var destination = draft.Destination.Trim();
        if (destination.Length == 0)
        {
            return "Enter the path of the new disk.";
        }

        if (destination.Equals(draft.Path.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return "The new disk needs another file.";
        }

        return NewVhdWizard.ExtensionProblem(destination, draft.Format);
    }

    private static void SummaryPage(Form<EditVhdDraft> form)
    {
        if (form.Draft.Operation() is not { } operation || form.Draft.Action is not { } action)
        {
            return;
        }

        form.Note("The wizard will do this.");
        form.Fact("Action:", ActionLabel(action).Label);
        switch (operation)
        {
            case EditVhdOperation.Compact compact:
                form.Fact("Disk:", compact.Path);
                break;
            case EditVhdOperation.Resize resize:
                form.Fact("Disk:", resize.Path);
                form.Fact("New size:", Format.FormatBytes(resize.NewSizeBytes));
                break;
            case EditVhdOperation.Convert convert:
                form.Fact("Disk:", convert.SourcePath);
                form.Fact("New disk:", convert.DestinationPath);
                form.Fact("Format:", convert.Format.Label());
                form.Fact("Type:", convert.DiskType.Label());
                if (convert.DiskType == VhdType.Differencing)
                {
                    form.Fact("Parent of the new disk:", convert.ParentPath);
                }

                break;
            case EditVhdOperation.MergeToParent merge:
                form.Fact("Disk, which is deleted:", merge.Path);
                form.Fact("Parent, which takes the changes:", merge.ParentPath);
                break;
            case EditVhdOperation.Reconnect reconnect:
                form.Fact("Disk:", reconnect.Path);
                form.Fact("Parent:", reconnect.ParentPath);
                form.Fact("Accept a parent that does not match:", reconnect.IgnoresMismatch ? "Yes" : "No");
                break;
        }
    }

    private static void Edit(Form<EditVhdDraft> form)
    {
        if (form.Draft.Operation() is not { } operation)
        {
            form.ShowError("The disk was not read.");
            return;
        }

        var path = form.Draft.Path;
        form.Submit(
            Lane.Dedicated,
            $"Editing {path}\u2026",
            $"The virtual hard disk {path} was edited.",
            client => client.EditVhdAsync(operation));
    }
}
