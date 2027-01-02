using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

// New Virtual Floppy Disk dialog.

internal sealed class FloppyDraft
{
    public string Path { get; set; } = "";
}

public static partial class DialogLauncher
{
    public static partial void OpenNewFloppy(AppState state, string serverKey) =>
        state.ReportFailure(() => NewFloppy.Open(state, serverKey));
}

internal static class NewFloppy
{
    /// <summary>Ask for a path, and create a blank diskette there.</summary>
    public static void Open(AppState state, string serverKey)
    {
        var dialog = new Dialog<FloppyDraft>
        {
            Title = "New Virtual Floppy Disk",
            Size = (600, 280),
            Accept = "Create",
            Pages = [new Page<FloppyDraft>("Virtual Floppy Disk", Render).Checked(Problem)],
            Submit = Create,
        };
        var form = Forms.OpenDialog(state, serverKey, dialog, new FloppyDraft());
        form.Load(
            "Reading the settings of the server\u2026",
            client => client.HostSettingsAsync(),
            (form, settings) => form.Change(draft =>
            {
                if (draft.Path.Length == 0)
                {
                    draft.Path = HostPaths.HostJoin(settings.DefaultVhdPath, "New Virtual Floppy Disk.vfd");
                }
            }));
    }

    private static void Render(Form<FloppyDraft> form)
    {
        form.Note("Creates a blank diskette of 1.44 MB on the server.");
        form.Path("File:", form.Draft.Path, PathKind.Save("vfd"), (draft, value) => draft.Path = value);
    }

    private static string? Problem(FloppyDraft draft)
    {
        var path = draft.Path.Trim();
        var dot = path.LastIndexOf('.');
        var hasExtension = dot >= 0 && path[(dot + 1)..].Equals("vfd", StringComparison.OrdinalIgnoreCase);
        return hasExtension ? null : "Enter a path that ends with .vfd.";
    }

    private static void Create(Form<FloppyDraft> form)
    {
        var path = form.Draft.Path.Trim();
        form.Submit(Lane.Shared, $"Creating {path}\u2026", $"Created {path}.", client => client.CreateVirtualFloppyDiskAsync(path));
    }
}
