using System.Globalization;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

// What a virtual hard disk is.

internal sealed class InspectDraft
{
    /// <summary>The disk to look at next.</summary>
    public string Path { get; set; } = "";

    public VirtualHardDiskInfo? Info { get; set; }
}

public static partial class DialogLauncher
{
    public static partial void OpenInspectVhd(AppState state, string serverKey, string path) =>
        state.ReportFailure(() => InspectVhd.Open(state, serverKey, path));
}

internal static class InspectVhd
{
    /// <summary>Show what <paramref name="path"/> is, or ask for a disk when it is empty.</summary>
    public static void Open(AppState state, string serverKey, string path)
    {
        if (path.Trim().Length == 0)
        {
            Browse.OpenHostBrowser(
                state,
                new HostPlace(serverKey),
                PathKind.VhdFiles,
                "",
                picked => state.ReportFailure(() => Open(state, serverKey, picked)));
            return;
        }

        var dialog = new Dialog<InspectDraft>
        {
            Title = "Inspect Virtual Hard Disk",
            Size = (640, 560),
            Accept = "Close",
            Pages = [new Page<InspectDraft>("Virtual Hard Disk", Render)],
            Submit = form => form.Close(),
        };
        Inspect(Forms.OpenDialog(state, serverKey, dialog, new InspectDraft { Path = path.Trim() }));
    }

    private static void Inspect(Form<InspectDraft> form)
    {
        var path = form.Draft.Path.Trim();
        form.Load(
            "Reading the virtual hard disk\u2026",
            client => client.InspectVhdAsync(path),
            (form, info) => form.Change(draft => draft.Info = info));
    }

    private static void Render(Form<InspectDraft> form)
    {
        var (path, info) = (form.Draft.Path, form.Draft.Info);
        form.Title(HostPaths.HostFileName(path));
        if (info is not null)
        {
            Describe(form, info);
            if (info.ParentPath.Length > 0)
            {
                var parent = info.ParentPath;
                form.Buttons(
                [
                    new FormCommand<InspectDraft>("Inspect Parent", form =>
                    {
                        form.Draft.Path = parent;
                        Inspect(form);
                    }),
                ]);
            }
        }

        form.Heading("Another disk");
        form.Path("File:", path, PathKind.VhdFiles, (draft, value) => draft.Path = value);
        form.Buttons([new FormCommand<InspectDraft>("Inspect", Inspect)]);
    }

    /// <summary>The facts about a disk, for this dialog and the Edit wizard.</summary>
    internal static void Describe<D>(Form<D> form, VirtualHardDiskInfo info)
        where D : class
    {
        form.Fact("Path:", info.Path);
        form.Fact("Format:", info.Format.Label());
        form.Fact("Type:", info.DiskType.Label());
        form.Fact("Current file size:", Format.FormatBytes(info.FileSizeBytes));
        form.Fact("Maximum disk size:", Format.FormatBytes(info.MaxInternalSizeBytes));
        if (info.MinInternalSizeBytes is { } smallest)
        {
            form.Fact("Smallest size to shrink to:", Format.FormatBytes(smallest));
        }

        if (info.BlockSizeBytes != 0)
        {
            form.Fact("Block size:", Format.FormatBytes(info.BlockSizeBytes));
        }

        form.Fact(
            "Logical and physical sectors:",
            string.Create(CultureInfo.InvariantCulture, $"{info.LogicalSectorSize} and {info.PhysicalSectorSize} bytes"));
        if (info.FragmentationPercent is { } percent)
        {
            form.Fact("Fragmentation:", string.Create(CultureInfo.InvariantCulture, $"{percent} %"));
        }

        if (info.ParentPath.Length > 0)
        {
            form.Fact("Parent:", info.ParentPath);
        }

        form.Fact("In use:", info.InUse ? "Yes" : "No");
        if (info.ChainProblem is { } problem)
        {
            form.Warning($"The disk cannot be read with its parents. {problem}");
        }
    }
}
