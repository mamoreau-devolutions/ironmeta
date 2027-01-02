using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

// The dialog to export virtual machines and checkpoints, and the wizard to import them: dialogs/export_import.rs.

/// <summary>Something to export.</summary>
internal sealed record VmExportItem(string Name, string VmId, ExportContent Content);

internal sealed class VmExportDraft
{
    public required IReadOnlyList<VmExportItem> Exports { get; init; }

    public string Folder { get; set; } = "";
}

internal sealed class VmImportDraft
{
    /// <summary>A folder, or a definition file.</summary>
    public string Path { get; set; } = "";

    public IReadOnlyList<VmDefinition> Found { get; set; } = [];

    /// <summary>Path of the chosen one.</summary>
    public string Definition { get; set; } = "";

    public ImportKind Kind { get; set; }

    /// <summary>What the host prepares, until it is imported.</summary>
    public PlannedVm? Vm { get; set; }

    public string CheckpointsFolder { get; set; } = "";

    public bool RemovesCheckpoints { get; set; }

    public bool HasOwnFolders { get; set; }

    public VmFolders Folders { get; set; } = new();

    public string DisksFrom { get; set; } = "";

    public string DisksTo { get; set; } = "";

    public DiskPlan Disks { get; set; } = new();

    public List<PlannedProblem> Problems { get; set; } = [];

    public VmSettingsHost Host { get; set; } = new();

    /// <summary>Whether the user gave up the saved state.</summary>
    public bool DropsState { get; set; }

    public VmDefinition? Chosen() => Found.FirstOrDefault(found => found.Path == Definition);

    public bool Copies() => Kind != ImportKind.InPlace;

    public bool AsksCheckpoints() => Vm is { MissingCheckpoints.Count: > 0 };

    // A virtual machine that stays in place only needs them when they are not where it had them.
    public bool AsksDisks() => Vm is { HasDisks: true } && (Copies() || Disks.Missing.Count != 0);
}

public static partial class DialogLauncher
{
    public static partial void OpenExportVms(AppState state, string serverKey, IReadOnlyList<VmSummary> vms) =>
        ExportImport.OpenExport(state, serverKey, [.. vms.Select(vm => new VmExportItem(vm.Name, vm.Id, ExportContent.Everything))]);

    public static partial void OpenExportCheckpoint(AppState state, string serverKey, VmSummary vm, CheckpointNode checkpoint) =>
        ExportImport.OpenExport(state, serverKey, [new VmExportItem(checkpoint.Name, vm.Id, ExportContent.Checkpoint(checkpoint.Id))]);

    public static partial void OpenImportVmWizard(AppState state, string serverKey) => ExportImport.OpenImport(state, serverKey);
}

internal static class ExportImport
{
    private const string ProblemsPage = "Problems";

    // -----------------------------------------------------------------------
    // Export
    // -----------------------------------------------------------------------

    public static void OpenExport(AppState state, string serverKey, IReadOnlyList<VmExportItem> exports)
    {
        var title = exports is [var only] ? $"Export {only.Name}" : $"Export {exports.Count} Virtual Machines";
        var dialog = new Dialog<VmExportDraft>
        {
            Title = title,
            Size = (580, 270),
            Accept = "Export",
            Pages =
            [
                new Page<VmExportDraft>("Export", ExportPage).Checked(draft =>
                    draft.Folder.Trim().Length == 0 ? "Enter the folder of the export." : null),
            ],
            Submit = Export,
        };
        Forms.OpenDialog(state, serverKey, dialog, new VmExportDraft { Exports = exports, Folder = state.Preferences.ExportFolder });
    }

    private static void ExportPage(Form<VmExportDraft> form)
    {
        var draft = form.Draft;
        string note;
        if (draft.Exports is [var only])
        {
            var what = only.Content switch
            {
                ExportContent.MachineOnlyContent => "the virtual machine with its disks, without checkpoints",
                ExportContent.CheckpointContent => "the checkpoint, as a virtual machine without checkpoints",
                _ => "the virtual machine with its disks and checkpoints",
            };
            note = $"Copies {what} to a folder named {only.Name}, made in this one.";
        }
        else
        {
            note = "Copies each virtual machine with its disks and checkpoints to a folder with its name, made in this one.";
        }

        form.Path("Folder:", draft.Folder, PathKind.Folder, (draft, value) => draft.Folder = value);
        form.Note(note);
        form.Note("The export goes on after this dialog is closed. The list of virtual machines shows how far it is.");
    }

    private static void Export(Form<VmExportDraft> form)
    {
        var exports = form.Draft.Exports;
        var folder = form.Draft.Folder.Trim();
        form.State.ChangePreferences(preferences => preferences.ExportFolder = folder);
        foreach (var (name, vmId, content) in exports)
        {
            var spec = new ExportSpec(vmId, folder, content);
            form.State.RunOperation(
                form.ServerKey,
                Lane.Dedicated,
                $"Exporting {name}\u2026",
                $"Exported {name}.",
                client => client.ExportVmAsync(spec, new Follower()));
        }

        form.Close();
    }

    // -----------------------------------------------------------------------
    // Import
    // -----------------------------------------------------------------------

    public static void OpenImport(AppState state, string serverKey)
    {
        var dialog = new Dialog<VmImportDraft>
        {
            Title = "Import Virtual Machine",
            Size = (820, 600),
            Accept = "Import",
            Pages =
            [
                new Page<VmImportDraft>("Folder", FolderPage)
                    .Checked(draft => draft.Path.Trim().Length == 0 ? "Enter the folder of the virtual machine." : null)
                    .Then(Find),
                new Page<VmImportDraft>("Virtual Machine", VmPage)
                    .Checked(draft => draft.Chosen() is null ? "Choose a virtual machine." : null),
                new Page<VmImportDraft>("Import Type", KindPage).Then(Plan),
                new Page<VmImportDraft>("Checkpoints", CheckpointsPage)
                    .ShownIf(draft => draft.AsksCheckpoints())
                    .Checked(draft => !draft.RemovesCheckpoints && draft.CheckpointsFolder.Trim().Length == 0
                        ? "Enter the folder of the checkpoints, or remove them."
                        : null)
                    .Then(SolveCheckpoints),
                new Page<VmImportDraft>("Folders", FoldersPage)
                    .ShownIf(draft => draft.Vm is not null && draft.Copies())
                    .Checked(draft => draft.Folders.Problem())
                    .Then(SetFolders),
                new Page<VmImportDraft>("Virtual Hard Disks", DisksPage)
                    .ShownIf(draft => draft.AsksDisks())
                    .Checked(DisksProblem)
                    .Then(form => Check(form, false)),
                new Page<VmImportDraft>(ProblemsPage, ProblemsPageOf)
                    .ShownIf(draft => draft.Problems.Count != 0)
                    .Checked(draft => Planned.AnswersProblem(draft.Problems, draft.Host))
                    .Then(SolveProblems),
                new Page<VmImportDraft>("Summary", SummaryPage),
            ],
            Submit = Import,
        };
        var form = Forms.OpenDialog(state, serverKey, dialog, new VmImportDraft());
        form.WhenClosed(form =>
        {
            if (form.Draft.Vm is not { } vm)
            {
                return;
            }

            form.Draft.Vm = null;
            form.State.Run(
                form.ServerKey,
                Lane.Shared,
                "Cleaning up\u2026",
                client => client.DiscardPlannedVmAsync(vm.Id),
                (state, result) =>
                {
                    if (!result.IsOk)
                    {
                        state.ReportError($"The import left a planned virtual machine: {AppState.ErrorText(result.Error)}");
                    }
                });
        });
    }

    private static string? DisksProblem(VmImportDraft draft)
    {
        if (draft.DisksFrom.Trim().Length == 0)
        {
            return "Enter the folder of the virtual hard disks.";
        }

        return draft.Copies() && draft.DisksTo.Trim().Length == 0 ? "Enter the folder that the virtual hard disks are copied to." : null;
    }

    private static void FolderPage(Form<VmImportDraft> form)
    {
        form.Note("The folder of an exported virtual machine, on the server. A definition file is accepted too.");
        form.Path("Folder:", form.Draft.Path, PathKind.Folder, (draft, value) => draft.Path = value);
    }

    private static void Find(Form<VmImportDraft> form)
    {
        var path = form.Draft.Path.Trim();
        form.Prepare(
            "Looking for virtual machines\u2026",
            client => client.FindVmDefinitionsAsync(path),
            (form, found) =>
            {
                if (found.Count == 0)
                {
                    form.ShowError("There is no virtual machine in this folder.");
                    return;
                }

                var draft = form.Draft;
                draft.Found = found;
                if (draft.Chosen() is null)
                {
                    draft.Definition = found[0].Path;
                }

                form.GoOn();
            });
    }

    private static void VmPage(Form<VmImportDraft> form)
    {
        var (found, definition) = (form.Draft.Found, form.Draft.Definition);
        form.Choices(found.Select(found => (found.Path, found.Name)).ToList(), definition, (draft, value) => draft.Definition = value);
        if (found.FirstOrDefault(found => found.Path == definition) is { } chosen)
        {
            form.Heading(chosen.Name);
            form.Fact("Created", chosen.Created);
            form.Fact("File", chosen.Path);
        }
    }

    private static void KindPage(Form<VmImportDraft> form)
    {
        var current = form.Draft.Kind;
        foreach (var kind in ImportKinds.All)
        {
            form.Choices([(kind, kind.Label())], current, (draft, value) => draft.Kind = value);
            form.Note(kind.Note());
        }
    }

    /// <summary>Have the host prepare the virtual machine, which tells what has to be asked.</summary>
    private static void Plan(Form<VmImportDraft> form)
    {
        var draft = form.Draft;
        draft.Problems.Clear();
        draft.Disks = new DiskPlan();
        draft.DropsState = false;
        var (old, definition, kind) = (draft.Vm, draft.Definition, draft.Kind);
        draft.Vm = null;
        form.Prepare(
            "Reading the virtual machine\u2026",
            async client =>
            {
                if (old is not null)
                {
                    await client.DiscardPlannedVmAsync(old.Id).ConfigureAwait(false);
                }

                var disksTo = (await client.HostSettingsAsync().ConfigureAwait(false)).DefaultVhdPath;
                return (Vm: await client.PlanImportAsync(definition, kind).ConfigureAwait(false), DisksTo: disksTo);
            },
            (form, result) =>
            {
                var draft = form.Draft;
                draft.DisksFrom = HostPaths.HostJoin(VmDefinition.ExportFolder(draft.Definition), ImportConstants.DisksFolder);
                draft.DisksTo = result.DisksTo;
                draft.Folders = result.Vm.Folders;
                draft.HasOwnFolders = false;
                draft.Vm = result.Vm;
                GoOnOrCheck(form, draft => draft.AsksCheckpoints() || draft.Copies());
            });
    }

    /// <summary>Go to the next question, or check the virtual machine when there is none.</summary>
    private static void GoOnOrCheck(Form<VmImportDraft> form, Func<VmImportDraft, bool> hasQuestion)
    {
        if (hasQuestion(form.Draft))
        {
            form.GoOn();
        }
        else
        {
            Check(form, false);
        }
    }

    private static void CheckpointsPage(Form<VmImportDraft> form)
    {
        var draft = form.Draft;
        var (missing, folder, removes) = (draft.Vm?.MissingCheckpoints ?? [], draft.CheckpointsFolder, draft.RemovesCheckpoints);
        form.Note("The files of these checkpoints were not found:");
        foreach (var name in missing)
        {
            form.Paragraph($"\u2022 {name}");
        }

        form.Choices([(false, "Look for them in a folder"), (true, "Remove them")], removes, (draft, value) => draft.RemovesCheckpoints = value);
        if (removes)
        {
            form.Warning("What the checkpoints hold is lost. The disks that only they use stay in the folder.");
            return;
        }

        form.Path("Folder:", folder, PathKind.Folder, (draft, value) => draft.CheckpointsFolder = value);
    }

    private static void SolveCheckpoints(Form<VmImportDraft> form)
    {
        var draft = form.Draft;
        if (draft.Vm is not { } vm)
        {
            return;
        }

        var (id, folder, removes) = (vm.Id, draft.CheckpointsFolder.Trim(), draft.RemovesCheckpoints);
        form.Prepare(
            removes ? "Removing the checkpoints\u2026" : "Reading the checkpoints\u2026",
            async client =>
            {
                if (removes)
                {
                    await client.RemoveMissingCheckpointsAsync(id).ConfigureAwait(false);
                }
                else
                {
                    await client.ImportCheckpointsAsync(id, folder).ConfigureAwait(false);
                }

                return await client.PlannedVmAsync(id).ConfigureAwait(false);
            },
            (form, vm) =>
            {
                form.Draft.Vm = vm;
                if (vm.MissingCheckpoints.Count == 0)
                {
                    GoOnOrCheck(form, draft => draft.Copies());
                }
                else
                {
                    form.Redraw();
                    form.ShowError("Some checkpoints are not in this folder.");
                }
            });
    }

    private static void FoldersPage(Form<VmImportDraft> form)
    {
        var (hasOwn, folders) = (form.Draft.HasOwnFolders, form.Draft.Folders);
        form.Note("Where the server keeps the virtual machine. Its virtual hard disks are on another page.");
        form.Toggle("Keep it in other folders", hasOwn, (draft, value) =>
        {
            draft.HasOwnFolders = value;
            if (!value && draft.Vm is { } vm)
            {
                draft.Folders = vm.Folders;
            }
        });
        form.SetEditable(hasOwn);
        Planned.ShowFolders(form, folders, (draft, edit) => draft.Folders = edit(draft.Folders));
    }

    private static void SetFolders(Form<VmImportDraft> form)
    {
        if (form.Draft.Vm is not { } vm)
        {
            return;
        }

        var (id, folders) = (vm.Id, form.Draft.Folders);
        form.Prepare(
            "Setting the folders\u2026",
            async client =>
            {
                await client.SetPlannedFoldersAsync(id, folders).ConfigureAwait(false);
                return default(Unit);
            },
            (form, _) => GoOnOrCheck(form, draft => draft.AsksDisks()));
    }

    private static void DisksPage(Form<VmImportDraft> form)
    {
        var draft = form.Draft;
        var (from, to, copies, missing) = (draft.DisksFrom, draft.DisksTo, draft.Copies(), draft.Disks.Missing);
        if (missing.Count != 0)
        {
            form.Warning("These virtual hard disks were not found. Without them, choose what to do on the next page.");
            foreach (var name in missing)
            {
                form.Paragraph($"\u2022 {name}");
            }
        }

        form.Path("Folder that has them:", from, PathKind.Folder, (draft, value) => draft.DisksFrom = value);
        if (copies)
        {
            form.Path("Copy them to:", to, PathKind.Folder, (draft, value) => draft.DisksTo = value);
        }
    }

    /// <summary>
    /// Find the disks and have the host check the virtual machine. <paramref name="isAnswered"/> once the problems were solved,
    /// when the disks can be anywhere.
    /// </summary>
    private static void Check(Form<VmImportDraft> form, bool isAnswered)
    {
        var draft = form.Draft;
        if (draft.Vm is not { } vm)
        {
            return;
        }

        var id = vm.Id;
        var from = draft.DisksFrom.Trim();
        var to = draft.Copies() ? draft.DisksTo.Trim() : null;

        // The first time, a virtual machine that stays in place has its disks where it says.
        var fallsBack = isAnswered || to is null;
        form.Prepare(
            "Checking the virtual machine\u2026",
            async client =>
            {
                var plan = await client.PlanDisksAsync(id, from, to, fallsBack).ConfigureAwait(false);
                await client.LinkDisksAsync(plan, false).ConfigureAwait(false);
                var (problems, host) = await client.CheckPlannedVmAsync(id).ConfigureAwait(false);
                return (Disks: plan, Problems: problems, Host: host);
            },
            (form, result) =>
            {
                var draft = form.Draft;
                var wasAsking = draft.AsksDisks();
                var conflict = result.Disks.Conflict()?.Source;
                var isSolved = result.Problems.Count == 0;
                draft.Disks = result.Disks;
                draft.Problems = [.. result.Problems];
                draft.Host = result.Host;
                if (conflict is not null)
                {
                    form.ShowError($"Another disk would be copied to the same file as {conflict}.");
                }
                else if (isAnswered && !isSolved)
                {
                    form.Redraw();
                    form.ShowError("Some problems are left.");
                }
                else if (!wasAsking && draft.AsksDisks())
                {
                    // They were not expected to be missing.
                    form.GoTo("Virtual Hard Disks");
                }
                else
                {
                    form.GoOn();
                }
            });
    }

    private static void ProblemsPageOf(Form<VmImportDraft> form)
    {
        var (problems, host) = (form.Draft.Problems.ToList(), form.Draft.Host);
        Planned.ShowProblems(form, problems, host, draft => draft.Problems);
    }

    private static void SolveProblems(Form<VmImportDraft> form)
    {
        var draft = form.Draft;
        draft.DropsState |= draft.Problems.Any(problem => problem.Fix is Fix.DiscardSavedState { IsAccepted: true });
        if (draft.Vm is not { } vm)
        {
            return;
        }

        var (id, problems) = (vm.Id, draft.Problems.ToList());
        form.Prepare(
            "Solving the problems\u2026",
            async client =>
            {
                await client.FixPlannedVmAsync(id, problems).ConfigureAwait(false);
                return default(Unit);
            },
            (form, _) => Check(form, true));
    }

    private static void SummaryPage(Form<VmImportDraft> form)
    {
        var draft = form.Draft;
        if (draft.Vm is not { } vm)
        {
            return;
        }

        form.Fact("Virtual machine", vm.Name);
        form.Fact("Import", draft.Kind.Label());
        form.Fact("Definition", draft.Definition);
        var folders = draft.Copies() ? draft.Folders : vm.Folders;
        form.Fact("Configuration", folders.Configuration);
        form.Fact("Checkpoints", folders.Checkpoints);
        form.Fact("Smart paging file", folders.SmartPaging);
        if (draft.Disks.Copies.Count == 0)
        {
            form.Fact("Virtual hard disks", string.Join("\n", draft.Disks.Links.Select(link => link.Source)));
            return;
        }

        form.Heading("Files to copy");
        foreach (var copy in draft.Disks.Copies)
        {
            form.Paragraph($"{copy.Source}\n\u2192 {copy.Destination}");
        }
    }

    private static void Import(Form<VmImportDraft> form)
    {
        var draft = form.Draft;
        if (draft.Vm is not { } vm)
        {
            return;
        }

        var disks = draft.Disks;

        // The files of a state that was given up, when they are not in the folder of an export.
        var oldFiles = draft.DropsState && !draft.Copies() ? vm.Folders.Configuration : null;
        form.SubmitFollowed(
            $"Importing {vm.Name}\u2026",
            async (client, follower) =>
            {
                await client.RealizeImportAsync(vm.Id, disks, follower).ConfigureAwait(false);
                if (oldFiles is not null)
                {
                    await client.DeleteSavedStateFilesAsync(vm.Id, oldFiles).ConfigureAwait(false);
                }

                return vm;
            },
            (form, result) =>
            {
                if (result.IsOk)
                {
                    form.Draft.Vm = null;
                    form.State.StatusText.Set($"Imported {result.Value!.Name}.");
                    form.Close();
                }
                else if (!result.Error!.IsCancelled())
                {
                    ShowNewProblems(form, AppState.ErrorText(result.Error));
                }
            });
    }

    /// <summary>What was right when it was checked can have changed since: ask about it again, if it can be solved.</summary>
    private static void ShowNewProblems(Form<VmImportDraft> form, string error)
    {
        if (form.Draft.Vm is not { } vm)
        {
            return;
        }

        var id = vm.Id;
        form.Prepare(
            "Checking the virtual machine\u2026",
            client => client.CheckPlannedVmAsync(id),
            (form, result) =>
            {
                var draft = form.Draft;
                draft.Problems = [.. result.Problems];
                draft.Host = result.Host;
                if (result.Problems.Count != 0)
                {
                    form.GoTo(ProblemsPage);
                }

                form.ShowError(error);
            });
    }
}
