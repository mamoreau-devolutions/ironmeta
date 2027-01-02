using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

// Move Wizard: a virtual machine to another host, or its files to other folders. dialogs/move_wizard.rs.

/// <summary>Where the files go.</summary>
internal enum MovePlace
{
    OneFolder,

    /// <summary>Where the other host puts them.</summary>
    Host,

    /// <summary>A folder for each disk; the rest stays, or goes where the other host puts it.</summary>
    Disks,

    /// <summary>A folder for each part.</summary>
    Parts,

    /// <summary>They do not move.</summary>
    Stay,
}

internal static class MovePlaces
{
    private static readonly (MovePlace Place, string Label, string Note)[] ToHost =
    [
        (MovePlace.OneFolder, "One folder", "All the files go to a folder of the other server."),
        (MovePlace.Host, "The folders of the other server", "The other server puts the files in the folders of its Hyper-V settings."),
        (MovePlace.Disks, "A folder for each virtual hard disk", "The other files go to the folders of the other server."),
        (MovePlace.Parts, "A folder for each part", "Virtual hard disks, configuration, checkpoints and smart paging file each have their own folder."),
        (MovePlace.Stay, "Leave the files where they are", "Only the virtual machine moves. Its files are on shared storage that the other server reaches too."),
    ];

    private static readonly (MovePlace Place, string Label, string Note)[] OnHost =
    [
        (MovePlace.OneFolder, "One folder", "All the files go to one folder."),
        (MovePlace.Disks, "A folder for each virtual hard disk", "The other files stay where they are."),
        (MovePlace.Parts, "A folder for each part", "Virtual hard disks, configuration, checkpoints and smart paging file each have their own folder."),
    ];

    public static IReadOnlyList<(MovePlace Place, string Label, string Note)> Choices(bool toHost) => toHost ? ToHost : OnHost;

    public static bool AsksParts(this MovePlace place) => place is MovePlace.Disks or MovePlace.Parts;
}

internal sealed class VmMoveDraft
{
    public string VmId { get; init; } = "";

    public string VmName { get; init; } = "";

    /// <summary>Once it is read.</summary>
    public MoveSource? Source { get; set; }

    public IReadOnlyList<HostDrive> Drives { get; set; } = [];

    public bool ToHost { get; set; }

    public string Host { get; set; } = "";

    public MoveDestination? Destination { get; set; }

    public MovePlace Place { get; set; } = MovePlace.OneFolder;

    public string Folder { get; set; } = "";

    /// <summary>Whether each part of the source moves, and where.</summary>
    public List<(bool IsChosen, ItemMove Part)> Parts { get; set; } = [];

    /// <summary>Folders that the other server could not make, and why.</summary>
    public (VmFolders Folders, string Message)? Folders { get; set; }

    public List<PlannedProblem> Problems { get; set; } = [];

    public VmSettingsHost ProblemsHost { get; set; } = new();

    /// <summary>The server that keeps a planned virtual machine until the problems are solved.</summary>
    public MoveDestination? Prepared { get; set; }

    public MoveSpec Spec()
    {
        var files = Place switch
        {
            MovePlace.Host => MoveFiles.HostFolders,
            MovePlace.OneFolder => MoveFiles.OneFolder(Folder.Trim()),
            MovePlace.Stay => MoveFiles.Stay,
            _ => MoveFiles.Items([.. Parts.Where((part, index) => part.IsChosen && CanChoose(index)).Select(part => part.Part)]),
        };
        return new MoveSpec
        {
            Source = Source ?? new MoveSource(),
            Destination = ToHost ? Destination : null,
            Files = files,
            Folders = Folders?.Folders,
        };
    }

    public bool CanChoose(int index)
    {
        if (index < 0 || index >= Parts.Count)
        {
            return false;
        }

        var kind = Parts[index].Part.Item.Kind;

        // A paging file that is used stays on its host.
        var isUsed = kind == MoveItemKind.SmartPaging && !ToHost && Source is { IsPaging: true };
        return !isUsed && (Place == MovePlace.Parts || kind.IsDisk());
    }

    /// <summary>The pools and drives of the server that gets the files.</summary>
    public (IReadOnlyList<string> Pools, IReadOnlyList<HostDrive> Drives) Target() =>
        Destination is { } destination && ToHost
            ? (destination.DiskPools, destination.Drives)
            : (Source?.DiskPools ?? [], Drives);

    /// <summary>The server to browse, when it is not the one that has the virtual machine.</summary>
    public string? OtherHost() => ToHost ? Destination?.Host : null;

    public string? TypeProblem()
    {
        if (Source is not { } source)
        {
            return "The virtual machine is still being read.";
        }

        if (ToHost && !source.CanMigrate)
        {
            return "This edition of Windows cannot send virtual machines to other servers.";
        }

        return ToHost && !source.IsMigrationEnabled
            ? "Live migrations are off. Turn them on in the Hyper-V settings of this server."
            : null;
    }

    public string? PlaceProblem() =>
        Source is { } source && Place == MovePlace.OneFolder && source.UsesPools()
            ? "The virtual machine has disks in resource pools, which need a folder of their own. Choose folders for each part."
            : null;
}

public static partial class DialogLauncher
{
    public static partial void OpenMoveVmWizard(AppState state, string serverKey, string vmId, string vmName) =>
        MoveWizard.Open(state, serverKey, vmId, vmName);
}

internal static class MoveWizard
{
    private const string FoldersPage = "Folders";
    private const string ProblemsPage = "Problems";

    public static void Open(AppState state, string serverKey, string vmId, string vmName)
    {
        var dialog = new Dialog<VmMoveDraft>
        {
            Title = $"Move {vmName}",
            Size = (820, 620),
            Accept = "Move",
            Pages =
            [
                new Page<VmMoveDraft>("Move Type", TypePage).Checked(draft => draft.TypeProblem()),
                new Page<VmMoveDraft>("Server", ServerPage)
                    .ShownIf(draft => draft.ToHost)
                    .Checked(draft => draft.Host.Trim().Length == 0 ? "Enter the name of the other server." : null)
                    .Then(FindDestination),
                new Page<VmMoveDraft>("Files", PlacePage)
                    .Checked(draft => draft.PlaceProblem())
                    .Then(form =>
                    {
                        // What another choice led to does not apply any more.
                        form.Draft.Folders = null;
                        form.Draft.Problems.Clear();
                        form.GoOn();
                    }),
                new Page<VmMoveDraft>("Folder", FolderPage)
                    .ShownIf(draft => draft.Place == MovePlace.OneFolder)
                    .Checked(draft => draft.Spec().Problem()),
                new Page<VmMoveDraft>("Parts", PartsPage)
                    .ShownIf(draft => draft.Place.AsksParts())
                    .Checked(draft => draft.Spec().Files is MoveFiles.ItemFiles { Moves.Count: 0 } ? "Choose what to move." : null),
                new Page<VmMoveDraft>("Locations", LocationsPage)
                    .ShownIf(draft => draft.Place.AsksParts())
                    .Checked(draft => draft.Spec().Problem()),
                new Page<VmMoveDraft>(FoldersPage, FoldersPageOf)
                    .ShownIf(draft => draft.Folders is not null)
                    .Checked(draft => draft.Folders?.Folders.Problem()),
                new Page<VmMoveDraft>(ProblemsPage, ProblemsPageOf)
                    .ShownIf(draft => draft.Problems.Count != 0)
                    .Checked(draft => Planned.AnswersProblem(draft.Problems, draft.ProblemsHost)),
                new Page<VmMoveDraft>("Summary", SummaryPage),
            ],
            Submit = Start,
        };
        var form = Forms.OpenDialog(state, serverKey, dialog, new VmMoveDraft { VmId = vmId, VmName = vmName });
        form.WhenClosed(Discard);

        form.Load(
            "Reading the virtual machine\u2026",
            async client => (
                Source: await client.MoveSourceAsync(vmId).ConfigureAwait(false),
                Drives: await client.ListDrivesAsync().ConfigureAwait(false)),
            (form, result) => form.Change(draft =>
            {
                var source = result.Source;
                draft.Parts = [.. source.Items.Select(item => (true, new ItemMove(item, item.Folder(), item.Pool)))];
                if (source.UsesPools())
                {
                    draft.Place = MovePlace.Parts;
                }

                draft.Source = source;
                draft.Drives = result.Drives;
            }));
    }

    /// <summary>Drop what the other server prepared for a move that does not take place.</summary>
    private static void Discard(Form<VmMoveDraft> form)
    {
        var (prepared, vmId) = (form.Draft.Prepared, form.Draft.VmId);
        form.Draft.Prepared = null;
        if (prepared is null)
        {
            return;
        }

        form.State.Run(
            form.ServerKey,
            Lane.Dedicated,
            "Cleaning up\u2026",
            client => client.DiscardMoveAsync(prepared, vmId),
            (state, result) =>
            {
                if (!result.IsOk)
                {
                    state.ReportError($"The move left a planned virtual machine: {AppState.ErrorText(result.Error)}");
                }
            });
    }

    private static void TypePage(Form<VmMoveDraft> form)
    {
        var (toHost, source) = (form.Draft.ToHost, form.Draft.Source);
        form.Choices(
            [(false, "Move its files to other folders of this server"), (true, "Move the virtual machine to another server")],
            toHost,
            (draft, value) =>
            {
                draft.ToHost = value;
                if (!MovePlaces.Choices(value).Any(choice => choice.Place == draft.Place))
                {
                    draft.Place = MovePlace.OneFolder;
                }
            });
        if (source is null)
        {
            return;
        }

        if (!source.CanMigrate)
        {
            form.Note("This edition of Windows cannot send virtual machines to other servers.");
        }
        else if (!source.IsMigrationEnabled)
        {
            form.Note("To use another server, turn on live migrations in the Hyper-V settings of this one.");
        }

        form.Note("The virtual machine can go on running meanwhile.");
        ShowWarnings(form, source, toHost);
    }

    private static void ShowWarnings(Form<VmMoveDraft> form, MoveSource source, bool toHost)
    {
        if (source.HasSharedDisks)
        {
            form.Warning("The virtual machine shares disks with others. These disks do not move.");
        }

        if (source.HasProfileDisks)
        {
            form.Warning("The virtual machine has user profile disks of Remote Desktop Services. They do not move.");
        }

        if (source.IsPaging && !toHost)
        {
            form.Warning("The smart paging file is used at the moment and stays where it is.");
        }
    }

    private static void ServerPage(Form<VmMoveDraft> form)
    {
        form.Note("Both servers are in the same domain or in domains that trust each other, and accept live migrations.");
        form.Text("Name of the other server:", form.Draft.Host, (draft, value) => draft.Host = value);
    }

    private static void FindDestination(Form<VmMoveDraft> form)
    {
        // What another server prepared is of no use any more.
        Discard(form);
        var host = form.Draft.Host.Trim();
        form.Prepare(
            $"Connecting to {host}\u2026",
            client => client.MoveDestinationAsync(host),
            (form, destination) =>
            {
                form.Draft.Destination = destination;
                form.GoOn();
            });
    }

    private static void PlacePage(Form<VmMoveDraft> form)
    {
        var (toHost, place) = (form.Draft.ToHost, form.Draft.Place);
        foreach (var (option, label, note) in MovePlaces.Choices(toHost))
        {
            form.Choices([(option, label)], place, (draft, value) => draft.Place = value);
            form.Note(note);
        }
    }

    /// <summary>How much room there is, and how much is needed.</summary>
    private static void ShowSpace(Form<VmMoveDraft> form, ulong needed)
    {
        var drives = form.Draft.Target().Drives
            .Where(drive => drive.SizeBytes > 0)
            .Select(drive => $"{drive.Name} {Format.FormatBytes(drive.FreeBytes)}");
        form.Fact("Size of the files", Format.FormatBytes(needed));
        form.Fact("Free space", string.Join(", ", drives));
    }

    private static void FolderPage(Form<VmMoveDraft> form)
    {
        var draft = form.Draft;
        var needed = draft.Source?.SizeBytes() ?? 0;
        form.BrowseOn(draft.OtherHost());
        form.Path("New folder:", draft.Folder, PathKind.Folder, (draft, value) => draft.Folder = value);
        ShowSpace(form, needed);
    }

    private static void PartsPage(Form<VmMoveDraft> form)
    {
        var draft = form.Draft;
        var parts = draft.Parts
            .Select((part, index) => (Index: index, part.IsChosen, part.Part))
            .Where(part => draft.CanChoose(part.Index))
            .ToList();
        static FormCommand<VmMoveDraft> SetAll(string label, bool isChosen) =>
            new(label, form => form.Change(draft => draft.Parts = [.. draft.Parts.Select(part => (isChosen, part.Part))]));
        form.Buttons([SetAll("Select All", true), SetAll("Clear All", false)]);
        foreach (var (index, isChosen, part) in parts)
        {
            form.Check(part.Item.Label(), isChosen, (draft, value) =>
            {
                if (index < draft.Parts.Count)
                {
                    draft.Parts[index] = draft.Parts[index] with { IsChosen = value };
                }
            });
            var size = part.Item.SizeBytes == 0 ? "" : $" ({Format.FormatBytes(part.Item.SizeBytes)})";
            form.Note($"{part.Item.Path}{size}");
        }
    }

    private static void LocationsPage(Form<VmMoveDraft> form)
    {
        var draft = form.Draft;
        var parts = draft.Parts
            .Select((part, index) => (Index: index, part.IsChosen, part.Part))
            .Where(part => part.IsChosen && draft.CanChoose(part.Index))
            .ToList();
        var needed = parts.Aggregate(0UL, (sum, part) => sum + part.Part.Item.SizeBytes);
        var pools = draft.Target().Pools;
        ShowSpace(form, needed);
        form.BrowseOn(draft.OtherHost());
        foreach (var (index, _, part) in parts)
        {
            form.Heading(part.Item.Label());
            form.Fact("Current folder", part.Item.Folder());
            form.Path("New folder:", part.Folder, PathKind.Folder, (draft, value) =>
            {
                if (index < draft.Parts.Count)
                {
                    var (isChosen, old) = draft.Parts[index];
                    draft.Parts[index] = (isChosen, old with { Folder = value });
                }
            });
            if (part.Item.Kind.IsDisk())
            {
                Planned.PoolList(form, pools, part.Pool, (form, value) => form.Change(draft =>
                {
                    if (index < draft.Parts.Count)
                    {
                        var (isChosen, old) = draft.Parts[index];
                        draft.Parts[index] = (isChosen, old with { Pool = value });
                    }
                }));
            }
        }
    }

    private static void FoldersPageOf(Form<VmMoveDraft> form)
    {
        if (form.Draft.Folders is not { } folders)
        {
            return;
        }

        form.Warning(folders.Message);
        form.Note("The other server could not make the folders of the virtual machine. Choose others.");
        form.BrowseOn(form.Draft.OtherHost());
        Planned.ShowFolders(form, folders.Folders, (draft, edit) =>
        {
            if (draft.Folders is { } current)
            {
                draft.Folders = (edit(current.Folders), current.Message);
            }
        });
    }

    private static void ProblemsPageOf(Form<VmMoveDraft> form)
    {
        var draft = form.Draft;
        var (problems, host) = (draft.Problems.ToList(), draft.ProblemsHost);
        form.BrowseOn(draft.OtherHost());
        Planned.ShowProblems(form, problems, host, draft => draft.Problems);
    }

    private static void SummaryPage(Form<VmMoveDraft> form)
    {
        var draft = form.Draft;
        var (spec, name, place) = (draft.Spec(), draft.VmName, draft.Place);
        form.Fact("Virtual machine", name);
        if (spec.Destination is { } destination)
        {
            form.Fact("Server", destination.Name);
            form.Fact("Transfer", destination.Method());
        }

        var toHost = spec.Destination is not null;
        var label = MovePlaces.Choices(toHost).FirstOrDefault(choice => choice.Place == place).Label;
        form.Fact("Files", label ?? "");
        ShowWarnings(form, spec.Source, toHost);
        foreach (var moved in spec.Moves())
        {
            form.Heading(moved.Item.Label());
            form.Fact("From", moved.Item.Folder());
            form.Fact("To", moved.Folder);
            if (moved.Pool.Length != 0)
            {
                form.Fact("Resource pool", moved.Pool);
            }
        }
    }

    private static void Start(Form<VmMoveDraft> form)
    {
        var draft = form.Draft;
        var (spec, answers, name) = (draft.Spec(), draft.Problems.ToList(), draft.VmName);
        form.SubmitFollowed(
            $"Moving {name}\u2026",
            (client, follower) => client.MoveVmAsync(spec, answers, follower),
            (form, result) =>
            {
                // The error is already shown.
                if (!result.IsOk)
                {
                    return;
                }

                switch (result.Value)
                {
                    case MoveOutcome.MovedOutcome:
                        form.Draft.Prepared = null;
                        form.State.StatusText.Set($"Moved {name}.");
                        form.Close();
                        break;
                    case MoveOutcome.Folders folders:
                        form.Draft.Folders = (folders.Value, folders.Message);
                        form.GoTo(FoldersPage);
                        break;
                    case MoveOutcome.Problems problems:
                        {
                            var draft = form.Draft;
                            draft.Prepared = draft.Destination;
                            draft.Problems = [.. problems.List];
                            draft.ProblemsHost = problems.Host;
                            form.GoTo(ProblemsPage);
                            form.ShowError("The other server cannot run the virtual machine as it is.");
                            break;
                        }
                }
            });
    }
}
