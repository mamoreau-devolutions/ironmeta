using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.Ui;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Desktop.State;

public enum ServerAction
{
    Connect,
    Refresh,
    QuickCreate,
    NewMachine,
    NewDisk,
    NewFloppy,
    Import,
    Settings,
    Switches,
    Sans,
    EditDisk,
    InspectDisk,
    Jobs,
    Events,
    StartService,
    StopService,
    Remove,
}

/// <summary>A command: on the server, on virtual machines, on their replication or on a checkpoint.</summary>
public abstract record Act
{
    private Act()
    {
    }

    public sealed record Server(ServerAction Action) : Act;

    public sealed record Vm(VmAction Action) : Act;

    public sealed record Replication(ReplicationAction Action) : Act;

    public sealed record Checkpoint(CheckpointAction Action) : Act;
}

/// <summary>What commands act on.</summary>
public sealed record Target(string ServerKey, IReadOnlyList<string> VmIds, CheckpointNode? Checkpoint = null)
{
    public static Target OfServer(string serverKey) => new(serverKey, []);

    public static Target OfVm(string serverKey, string vmId) => new(serverKey, [vmId]);

    public bool Equals(Target? other) =>
        other is not null && ServerKey == other.ServerKey && VmIds.SequenceEqual(other.VmIds) && Checkpoint == other.Checkpoint;

    public override int GetHashCode() => HashCode.Combine(ServerKey, VmIds.Count, Checkpoint);
}

/// <param name="Group">Menus have a separator between commands of different groups.</param>
public sealed record Command(Act Act, string Label, string Icon, Avalonia.Media.Color? Tint, byte Group);

/// <summary>The commands for one thing, with its name.</summary>
public sealed record Section(string Title, Target Target, IReadOnlyList<Command> Commands)
{
    public bool Equals(Section? other) =>
        other is not null && Title == other.Title && Target == other.Target && Commands.SequenceEqual(other.Commands);

    public override int GetHashCode() => HashCode.Combine(Title, Target, Commands.Count);
}

/// <summary>
/// What can be done with the selection. The menu bar, the toolbar, the context menus and the Actions pane all show the commands
/// that this class lists, and run them here.
/// </summary>
public static class Commands
{
    /// <summary>The reason that guests log for a shutdown or a restart.</summary>
    private const string ShutdownReason = "Requested in Hyper-V Manager";

    private static readonly ServerAction[] AllServerActions = Enum.GetValues<ServerAction>();

    private static bool IsOffered(this ServerAction action, ServerEntry server)
    {
        var isConnected = server.Status.IsConnected;
        var isRunning = server.IsServiceRunning;
        return action switch
        {
            ServerAction.Connect => !isConnected,
            ServerAction.Refresh or ServerAction.Events => isConnected,
            ServerAction.StartService => isConnected && !isRunning,
            ServerAction.Remove => true,
            _ => isConnected && isRunning,
        };
    }

    private static Command ToCommand(this ServerAction action)
    {
        var (group, label, icon, tint) = action switch
        {
            ServerAction.Connect => (0, "Connect", Icons.Server, Theme.Accent),
            ServerAction.Refresh => (0, "Refresh", Icons.Refresh, (Avalonia.Media.Color?)null),
            ServerAction.QuickCreate => (1, "Quick Create\u2026", Icons.Plus, Theme.Accent),
            ServerAction.NewMachine => (1, "New Virtual Machine\u2026", Icons.Plus, Theme.Accent),
            ServerAction.NewDisk => (1, "New Hard Disk\u2026", Icons.Disk, null),
            ServerAction.NewFloppy => (1, "New Floppy Disk\u2026", Icons.Disk, null),
            ServerAction.Import => (1, "Import Virtual Machine\u2026", Icons.Import, null),
            ServerAction.Settings => (2, "Hyper-V Settings\u2026", Icons.Settings, null),
            ServerAction.Switches => (2, "Virtual Switch Manager\u2026", Icons.Switch, null),
            ServerAction.Sans => (2, "Virtual SAN Manager\u2026", Icons.San, null),
            ServerAction.EditDisk => (3, "Edit Disk\u2026", Icons.Disk, null),
            ServerAction.InspectDisk => (3, "Inspect Disk\u2026", Icons.Inspect, null),
            ServerAction.Jobs => (4, "Jobs\u2026", Icons.Refresh, null),
            ServerAction.Events => (4, "Event Logs\u2026", Icons.Inspect, null),
            ServerAction.StartService => (5, "Start Service", Icons.Play, Theme.Success),
            ServerAction.StopService => (5, "Stop Service", Icons.Stop, null),
            ServerAction.Remove => (5, "Remove Server", Icons.Delete, Theme.Danger),
            _ => throw new ArgumentOutOfRangeException(nameof(action)),
        };
        return new Command(new Act.Server(action), label, icon, tint, (byte)group);
    }

    private static Command VmCommand(VmAction action)
    {
        var (label, icon, tint) = action switch
        {
            VmAction.Connect => ("Connect\u2026", Icons.ConnectConsole, Theme.Accent),
            VmAction.EditSession => ("Edit Session Settings\u2026", Icons.Enhanced, (Avalonia.Media.Color?)null),
            VmAction.Settings => ("Settings\u2026", Icons.Settings, null),
            VmAction.Upgrade => ("Upgrade Configuration Version\u2026", Icons.Upgrade, null),
            VmAction.Start => ("Start", Icons.Play, Theme.Success),
            VmAction.TurnOff => ("Turn Off", Icons.Stop, Theme.Danger),
            VmAction.ShutDown => ("Shut Down", Icons.Power, null),
            VmAction.Restart => ("Restart", Icons.Refresh, null),
            VmAction.Save => ("Save", Icons.Save, null),
            VmAction.Pause => ("Pause", Icons.Pause, Theme.Warning),
            VmAction.Resume => ("Resume", Icons.Play, Theme.Success),
            VmAction.Reset => ("Reset", Icons.Reset, Theme.Danger),
            VmAction.Checkpoint => ("Checkpoint", Icons.Checkpoint, null),
            VmAction.Revert => ("Revert", Icons.Revert, Theme.Warning),
            VmAction.Move => ("Move\u2026", Icons.Switch, null),
            VmAction.Export => ("Export\u2026", Icons.Export, null),
            VmAction.Rename => ("Rename\u2026", Icons.Rename, null),
            VmAction.Delete => ("Delete\u2026", Icons.Delete, Theme.Danger),
            VmAction.DeleteSavedState => ("Delete Saved State", Icons.Delete, Theme.Danger),
            VmAction.CancelTask => ("Cancel Task", Icons.Stop, Theme.Danger),
            _ => throw new ArgumentOutOfRangeException(nameof(action)),
        };
        return new Command(new Act.Vm(action), label, icon, tint, action.Group());
    }

    private static Command CheckpointCommand(CheckpointAction action)
    {
        var (group, label, icon, tint) = action switch
        {
            CheckpointAction.Settings => (0, "Settings\u2026", Icons.Settings, (Avalonia.Media.Color?)null),
            CheckpointAction.Apply => (1, "Apply\u2026", Icons.Revert, Theme.Warning),
            CheckpointAction.Export => (2, "Export\u2026", Icons.Export, null),
            CheckpointAction.Rename => (2, "Rename\u2026", Icons.Rename, null),
            CheckpointAction.Delete => (3, "Delete Checkpoint\u2026", Icons.Delete, Theme.Danger),
            CheckpointAction.DeleteSubtree => (3, "Delete Checkpoint Subtree\u2026", Icons.Delete, Theme.Danger),
            _ => throw new ArgumentOutOfRangeException(nameof(action)),
        };
        return new Command(new Act.Checkpoint(action), label, icon, tint, (byte)group);
    }

    public static Section ServerSection(ServerEntry server)
    {
        ArgumentNullException.ThrowIfNull(server);
        var offered = AllServerActions.Where(action => action.IsOffered(server)).Select(ToCommand).ToList();
        return new Section(server.Config.Label, Target.OfServer(server.Key), offered);
    }

    /// <summary>The commands for the selected virtual machines of the list. Tracked.</summary>
    public static Section? VmSection(AppState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (state.SelectedServerKey.Get() is not { } serverKey)
        {
            return null;
        }

        var vms = state.SelectedVms();
        var isLeaving = state.ShuttingDown.Get();
        var title = vms switch
        {
            [] => null,
            [var vm] => vm.Name,
            _ => $"{vms.Count} virtual machines",
        };
        if (title is null)
        {
            return null;
        }

        var actions = VmActions.ForSelection(vms).ToList();

        // The settings that were not saved are asked for at each connection anyway.
        if (!vms.All(vm => state.Preferences.Sessions.ContainsKey(vm.Id)))
        {
            actions.Remove(VmAction.EditSession);
        }

        if (vms.All(vm => isLeaving.Contains(vm.Id)))
        {
            actions.Remove(VmAction.ShutDown);
        }

        var commands = actions.Select(VmCommand).ToList();
        if (vms is [var only])
        {
            commands.AddRange(ReplicationCommands(only));
        }

        return new Section(title, new Target(serverKey, [.. vms.Select(vm => vm.Id)]), commands);
    }

    private static IEnumerable<Command> ReplicationCommands(VmSummary vm)
    {
        if (!vm.IsHealthy())
        {
            return [];
        }

        return vm.Replication.AvailableActions(vm.State.IsPaused())
            .Select(action => new Command(new Act.Replication(action), action.Label, Icons.Server, null, byte.MaxValue));
    }

    /// <summary>The commands for the selected checkpoint. Tracked.</summary>
    public static Section? CheckpointSection(AppState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (state.SelectedServerKey.Get() is not { } serverKey || state.SelectedVm() is not { } vm
            || state.SelectedCheckpoint() is not { } checkpoint)
        {
            return null;
        }

        var commands = CheckpointActions.All.Where(action => vm.AllowsFor(checkpoint, action)).Select(CheckpointCommand).ToList();
        return new Section(checkpoint.Name, new Target(serverKey, [vm.Id], checkpoint), commands);
    }

    /// <summary>Do what a command says, after the questions that it needs.</summary>
    public static void Run(AppState state, Target target, Act act)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(target);
        if (state.Server(target.ServerKey) is not { } server)
        {
            return;
        }

        var vms = server.Machines(target.VmIds);
        switch (act)
        {
            case Act.Server(var action):
                RunOnServer(state, server, action);
                break;
            case Act.Vm(var action):
                RunOnMachines(state, server, action, vms);
                break;
            case Act.Replication(var action) when vms is [var vm]:
                state.ReportFailure(() => DialogLauncher.OpenReplicationAction(state, server.Key, vm, action));
                break;
            case Act.Checkpoint(var action) when vms is [var vm] && target.Checkpoint is { } checkpoint:
                RunOnCheckpoint(state, server.Key, vm, checkpoint, action);
                break;

            // It was deleted meanwhile.
            default:
                break;
        }
    }

    /// <summary>Run an action on one virtual machine, as the console does.</summary>
    public static void RunOnMachine(AppState state, string serverKey, string vmId, VmAction action) =>
        Run(state, Target.OfVm(serverKey, vmId), new Act.Vm(action));

    private static void RunOnServer(AppState state, ServerEntry server, ServerAction action)
    {
        var key = server.Key;
        switch (action)
        {
            case ServerAction.Connect:
                if (server.Config.UseCurrentUser || server.Config.Password.Length > 0)
                {
                    state.ConnectServer(key);
                }
                else
                {
                    // Passwords are not saved.
                    state.ReportFailure(() => ConnectServerDialog.Open(state, server.Config));
                }

                break;
            case ServerAction.Refresh:
                state.RefreshServer(key);
                break;
            case ServerAction.QuickCreate:
                state.ReportFailure(() => DialogLauncher.OpenQuickCreate(state, key));
                break;
            case ServerAction.NewMachine:
                state.ReportFailure(() => DialogLauncher.OpenNewVmWizard(state, key));
                break;
            case ServerAction.NewDisk:
                state.ReportFailure(() => DialogLauncher.OpenNewVhdWizard(state, key, NewDiskUse.Any, _ => { }));
                break;
            case ServerAction.NewFloppy:
                state.ReportFailure(() => DialogLauncher.OpenNewFloppy(state, key));
                break;
            case ServerAction.Import:
                state.ReportFailure(() => DialogLauncher.OpenImportVmWizard(state, key));
                break;
            case ServerAction.Settings:
                DialogLauncher.OpenHostSettings(state, key);
                break;
            case ServerAction.Switches:
                DialogLauncher.OpenSwitchManager(state, key);
                break;
            case ServerAction.Sans:
                DialogLauncher.OpenSanManager(state, key);
                break;
            case ServerAction.EditDisk:
                state.ReportFailure(() => DialogLauncher.OpenEditVhdWizard(state, key, ""));
                break;
            case ServerAction.InspectDisk:
                state.ReportFailure(() => DialogLauncher.OpenInspectVhd(state, key, ""));
                break;
            case ServerAction.Jobs:
                state.ReportFailure(() => JobsAndEvents.OpenJobs(state, key));
                break;
            case ServerAction.Events:
                state.ReportFailure(() => JobsAndEvents.OpenEvents(state, key));
                break;
            case ServerAction.StartService:
                SetServiceRunning(state, key, true);
                break;
            case ServerAction.StopService:
                var text =
                    $"Stop the Virtual Machine Management service of {server.Config.Label}? Its virtual machines go on, but nobody can manage them until the service runs again.";
                state.Confirm(Question.StopService, "Stop Service", text, state => SetServiceRunning(state, key, false));
                break;
            case ServerAction.Remove:
                state.RemoveServer(key);
                break;
        }
    }

    private static void SetServiceRunning(AppState state, string serverKey, bool runs)
    {
        var (label, done) = runs
            ? ("Starting the service\u2026", "The service runs.")
            : ("Stopping the service\u2026", "The service is stopped.");
        state.RunOperation(serverKey, Lane.Shared, label, done, client => client.SetVmmsServiceRunningAsync(runs));
    }

    // ---------------------------------------------------------------------
    // Virtual machines
    // ---------------------------------------------------------------------

    private static void RunOnMachines(AppState state, ServerEntry server, VmAction action, IReadOnlyList<VmSummary> selected)
    {
        // Of several, only those in the right state.
        var vms = selected.Where(vm => vm.Allows(action)).ToList();
        if (vms.Count == 0)
        {
            return;
        }

        var first = vms[0];
        var key = server.Key;
        var names = NamesOf(vms);
        switch (action)
        {
            case VmAction.Connect:
                foreach (var vm in vms)
                {
                    state.ReportFailure(() => DialogLauncher.OpenConsole(state, key, vm.Id, new ConsoleOpening()));
                }

                break;
            case VmAction.EditSession:
                state.ReportFailure(() => DialogLauncher.OpenConsole(state, key, first.Id, new ConsoleOpening { EditsOptions = true }));
                break;
            case VmAction.Settings:
                foreach (var vm in vms)
                {
                    DialogLauncher.OpenVmSettings(state, key, vm.Id);
                }

                break;
            case VmAction.Upgrade:
                var upgrade =
                    $"Upgrade the configuration of {names} from version {first.ConfigurationVersion} to the newest one of this host? It cannot be undone, and older hosts will not run the virtual machine anymore.";
                if (first.HasSavedState)
                {
                    upgrade +=
                        " Its saved state, and the memory that its checkpoints hold, are deleted: what programs had not written to the disks is lost.";
                }

                state.Confirm(Question.Upgrade, "Upgrade", upgrade,
                    state => OnEach(state, key, vms, "Upgrading", (client, id) => client.VmUpgradeVersionAsync(id)));
                break;
            case VmAction.Start:
                Start(state, key, vms);
                break;
            case VmAction.TurnOff:
                state.Confirm(
                    Question.TurnOff,
                    "Turn Off",
                    $"Turn off {names}? This is like pulling the power cord: what programs did not write to the disks is lost.",
                    state => OnEach(state, key, vms, "Turning off", (client, id) => client.VmTurnOffAsync(id)));
                break;
            case VmAction.ShutDown:
                state.Confirm(Question.ShutDown, "Shut Down", $"Shut down {names}?", state =>
                {
                    foreach (var vm in vms)
                    {
                        ShutDown(state, key, vm, false);
                    }
                });
                break;
            case VmAction.Restart:
                state.Confirm(Question.ShutDown, "Restart", $"Restart the operating system of {names}?", state =>
                {
                    foreach (var vm in vms)
                    {
                        Restart(state, key, vm, false);
                    }
                });
                break;
            case VmAction.Save:
                OnEach(state, key, vms, "Saving", (client, id) => client.VmPowerActionAsync(id, VirtualMachineAction.Save));
                break;
            case VmAction.Pause:
                OnEach(state, key, vms, "Pausing", (client, id) => client.VmPowerActionAsync(id, VirtualMachineAction.Pause));
                break;
            case VmAction.Resume:
                OnEach(state, key, vms, "Resuming", (client, id) => client.VmPowerActionAsync(id, VirtualMachineAction.Start));
                break;
            case VmAction.Reset:
                state.Confirm(
                    Question.Reset,
                    "Reset",
                    $"Reset {names}? This is like pressing the reset button: what programs did not write to the disks is lost.",
                    state => OnEach(state, key, vms, "Resetting", (client, id) => client.VmPowerActionAsync(id, VirtualMachineAction.Reset)));
                break;
            case VmAction.Checkpoint:
                foreach (var vm in vms)
                {
                    TakeCheckpoint(state, key, vm, null);
                }

                break;
            case VmAction.Revert:
                var revert = first.CurrentCheckpoint is { } current
                    ? $"Bring {names} back to the checkpoint \u201c{current.Name}\u201d? Everything that changed since is lost."
                    : $"Bring {names} back to its last checkpoint? Everything that changed since is lost.";
                state.Confirm(Question.Revert, "Revert", revert,
                    state => OnEach(state, key, vms, "Reverting", (client, id) => client.RevertToCurrentCheckpointAsync(id)));
                break;
            case VmAction.Move:
                state.ReportFailure(() => DialogLauncher.OpenMoveVmWizard(state, key, first.Id, first.Name));
                break;
            case VmAction.Export:
                state.ReportFailure(() => DialogLauncher.OpenExportVms(state, key, vms));
                break;
            case VmAction.Rename:
                Rename(state, key, first);
                break;
            case VmAction.Delete:
                state.Confirm(
                    Question.DeleteMachine,
                    "Delete",
                    $"Delete {names}, with its checkpoints? The virtual hard disks stay on the host.",
                    state => OnEach(state, key, vms, "Deleting", (client, id) => client.VmDeleteAsync(id)));
                break;
            case VmAction.DeleteSavedState:
                state.Confirm(
                    Question.DeleteSavedState,
                    "Delete Saved State",
                    $"Delete the saved state of {names}? It will start as after a power failure: what programs did not write to the disks is lost.",
                    state => OnEach(state, key, vms, "Deleting the saved state of", (client, id) => client.VmDeleteSavedStateAsync(id)));
                break;
            case VmAction.CancelTask:
                if (first.Task is { } task)
                {
                    state.RunOperation(
                        key,
                        Lane.Shared,
                        $"Cancelling: {first.Name}, {task.Name}\u2026",
                        "The task is being cancelled.",
                        client => client.CancelJobAsync(task.Path));
                }

                break;
        }
    }

    internal static string NamesOf(IReadOnlyList<VmSummary> vms)
    {
        const int Shown = 5;
        return vms switch
        {
            [] => "",
            [var only] => $"\u201c{only.Name}\u201d",
            _ when vms.Count > Shown => $"the {vms.Count} virtual machines",
            _ => string.Join(", ", vms.Select(vm => vm.Name)),
        };
    }

    /// <summary>Run an operation on each virtual machine, all at the same time.</summary>
    private static void OnEach(
        AppState state, string serverKey, IReadOnlyList<VmSummary> vms, string doing, Func<HyperVClient, string, Task> work)
    {
        foreach (var vm in vms)
        {
            var id = vm.Id;
            state.RunOperation(serverKey, Lane.Dedicated, $"{doing} {vm.Name}\u2026", $"{doing} {vm.Name}: done.", client => work(client, id));
        }
    }

    private static void Start(AppState state, string serverKey, IReadOnlyList<VmSummary> vms)
    {
        static Task Continue(HyperVClient client, string id) => client.VmStartAsync(id, false);
        static Task Revert(HyperVClient client, string id) => client.VmStartAsync(id, true);

        if (vms is [var vm] && vm.CurrentCheckpoint is { IsAutomatic: true } checkpoint && vm.State == VmState.Off)
        {
            // The checkpoint of its last start is still there: it did not stop in the normal way.
            var text =
                $"{vm.Name} still has the checkpoint of its last start, \u201c{checkpoint.Name}\u201d. Start it as it is now, or as it was at that time? In the second case, everything that changed since is lost.";
            Answer Answer(string label, Func<HyperVClient, string, Task> work) =>
                new(label, state => OnEach(state, serverKey, vms, "Starting", work));
            state.ReportFailure(() => Questions.OpenQuestion(
                state, "Start", text, null, [Answer("Start As It Is", Continue), Answer("Revert and Start", Revert)]));
            return;
        }

        OnEach(state, serverKey, vms, "Starting", Continue);
    }

    private static void ShutDown(AppState state, string serverKey, VmSummary vm, bool isForced)
    {
        state.ShuttingDown.Update(ids => ids.Add(vm.Id));
        state.FollowOperation(
            serverKey,
            Lane.Dedicated,
            $"Shutting down {vm.Name}\u2026",
            client => client.VmShutDownAsync(vm.Id, isForced, ShutdownReason),
            (state, result, what) =>
            {
                state.ShuttingDown.Update(ids => ids.Remove(vm.Id));
                if (result.IsOk)
                {
                    state.StatusText.Set($"{vm.Name} is shut down.");
                }
                else
                {
                    ForceIfLocked(state, what, result.Error!, vm.Name, state => ShutDown(state, serverKey, vm, true));
                }
            });
    }

    private static void Restart(AppState state, string serverKey, VmSummary vm, bool isForced) =>
        state.FollowOperation(
            serverKey,
            Lane.Dedicated,
            $"Restarting {vm.Name}\u2026",
            client => client.VmRestartGuestAsync(vm.Id, isForced, ShutdownReason),
            (state, result, what) =>
            {
                if (result.IsOk)
                {
                    state.StatusText.Set($"{vm.Name} restarts.");
                }
                else
                {
                    ForceIfLocked(state, what, result.Error!, vm.Name, state => Restart(state, serverKey, vm, true));
                }
            });

    /// <summary>A guest does not stop by itself while someone is signed in with a locked screen: offer to force it.</summary>
    private static void ForceIfLocked(AppState state, string what, Exception error, string name, Action<AppState> then)
    {
        if (error.IsGuestLocked())
        {
            var text = $"Someone is signed in to {name}, with the screen locked. Stop it anyway? What programs did not save is lost.";
            state.Confirm(Question.ForceShutDown, "Stop Anyway", text, then);
        }
        else
        {
            state.ReportError($"{what}: {AppState.ErrorText(error)}");
        }
    }

    /// <summary>Take a checkpoint, with the name that the host gives when there is none.</summary>
    public static void TakeCheckpoint(AppState state, string serverKey, VmSummary vm, string? name)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(vm);
        var (id, vmName) = (vm.Id, vm.Name);
        state.FollowOperation(
            serverKey,
            Lane.Dedicated,
            $"Taking a checkpoint of {vmName}\u2026",
            client => client.CreateCheckpointAsync(id, name),
            (state, result, what) =>
            {
                if (!result.IsOk)
                {
                    state.ReportError($"{what}: {AppState.ErrorText(result.Error)}");
                    return;
                }

                var (checkpoint, taken) = result.Value;
                state.StatusText.Set($"Checkpoint taken: {checkpoint.Name}.");
                switch (taken)
                {
                    case CheckpointTaken.Production:
                        state.Inform(
                            Question.ProductionCheckpoint,
                            "Checkpoint",
                            $"The checkpoint of {vmName} is a production one: its disks are as in a backup, without what was running in the memory.");
                        break;
                    case CheckpointTaken.StandardInstead:
                        state.Inform(
                            Question.StandardCheckpoint,
                            "Checkpoint",
                            $"The guest of {vmName} could not prepare its disks for a production checkpoint, so a standard one was taken, with the memory.");
                        break;
                }
            });
    }

    private static void Rename(AppState state, string key, VmSummary vm) =>
        state.ReportFailure(() => Questions.OpenPrompt(state, "Rename Virtual Machine", "New name:", vm.Name, "Rename", newName =>
            state.RunOperation(
                key,
                Lane.Shared,
                $"Renaming {vm.Name}\u2026",
                $"{vm.Name} is now {newName}.",
                client => client.VmRenameAsync(vm.Id, newName))));

    // ---------------------------------------------------------------------
    // Checkpoints
    // ---------------------------------------------------------------------

    private static void RunOnCheckpoint(
        AppState state, string serverKey, VmSummary vm, CheckpointNode checkpoint, CheckpointAction action)
    {
        if (!vm.AllowsFor(checkpoint, action))
        {
            return;
        }

        var (vmId, id, name) = (vm.Id, checkpoint.Id, checkpoint.Name);
        switch (action)
        {
            case CheckpointAction.Settings:
                DialogLauncher.OpenCheckpointSettings(state, serverKey, vmId, id);
                break;
            case CheckpointAction.Apply:
                Apply(state, serverKey, vm, checkpoint);
                break;
            case CheckpointAction.Export:
                state.ReportFailure(() => DialogLauncher.OpenExportCheckpoint(state, serverKey, vm, checkpoint));
                break;
            case CheckpointAction.Rename:
                state.ReportFailure(() => Questions.OpenPrompt(state, "Rename Checkpoint", "New name:", name, "Rename", newName =>
                    state.RunOperation(
                        serverKey,
                        Lane.Shared,
                        $"Renaming {name}\u2026",
                        $"{name} is now {newName}.",
                        client => client.RenameCheckpointAsync(vmId, id, newName))));
                break;
            case CheckpointAction.Delete:
            case CheckpointAction.DeleteSubtree:
                var withChildren = action == CheckpointAction.DeleteSubtree;
                var (question, text) = withChildren
                    ? (Question.DeleteCheckpointSubtree, $"Delete the checkpoint \u201c{name}\u201d and all those below it?")
                    : (Question.DeleteCheckpoint, $"Delete the checkpoint \u201c{name}\u201d?");
                state.Confirm(question, "Delete", text, state => state.RunOperation(
                    serverKey,
                    Lane.Dedicated,
                    $"Deleting {name}\u2026",
                    $"{name} is deleted.",
                    client => client.DeleteCheckpointAsync(vmId, id, withChildren)));
                break;
        }
    }

    /// <summary>Apply a checkpoint, and take another one before when told so.</summary>
    private static void Apply(AppState state, string serverKey, VmSummary vm, CheckpointNode checkpoint)
    {
        var canTake = vm.CanTakeCheckpoint();
        var (vmId, id, name) = (vm.Id, checkpoint.Id, checkpoint.Name);
        void Run(AppState state, bool takesCheckpoint) => state.RunOperation(
            serverKey,
            Lane.Dedicated,
            $"Applying {name}\u2026",
            $"{name} is applied.",
            client => client.ApplyCheckpointAsync(vmId, id, takesCheckpoint));

        if (!state.Asks(Question.ApplyCheckpoint))
        {
            Run(state, state.Preferences.TakesCheckpointBeforeApply && canTake);
            return;
        }

        var text =
            $"Bring {vm.Name} back to the checkpoint \u201c{checkpoint.Name}\u201d? What it is now is lost, unless another checkpoint is taken first.";
        Answer Answer(string label, bool takesCheckpoint) => new(label, state =>
        {
            // For when the question is hidden.
            state.ChangePreferences(preferences => preferences.TakesCheckpointBeforeApply = takesCheckpoint);
            Run(state, takesCheckpoint);
        });
        var answers = new List<Answer>();
        if (canTake)
        {
            answers.Add(Answer("Take Checkpoint and Apply", true));
        }

        answers.Add(Answer("Apply", false));
        state.ReportFailure(() => Questions.OpenQuestion(state, "Apply Checkpoint", text, Question.ApplyCheckpoint, answers));
    }
}
