namespace Devolutions.HvManager.Core;

/// <summary>An action on virtual machines, in the order of menus. Those of replication are in <c>ReplicationAction</c>.</summary>
public enum VmAction
{
    Connect,

    /// <summary>Connects after the user has changed the options of the enhanced session.</summary>
    EditSession,
    Settings,
    Upgrade,
    Start,
    TurnOff,
    ShutDown,

    /// <summary>Asks the guest to restart.</summary>
    Restart,
    Save,
    Pause,
    Resume,
    Reset,
    Checkpoint,
    Revert,
    Move,
    Export,
    Rename,
    Delete,
    DeleteSavedState,
    CancelTask,
}

/// <summary>An action on a checkpoint, in the order of menus.</summary>
public enum CheckpointAction
{
    Settings,
    Apply,
    Export,
    Rename,
    Delete,
    DeleteSubtree,
}

public static class VmActions
{
    public static IReadOnlyList<VmAction> All { get; } = Enum.GetValues<VmAction>();

    /// <summary>Whether it makes sense for several virtual machines at once.</summary>
    public static bool IsForSeveral(this VmAction action) => action is not (VmAction.EditSession or VmAction.Upgrade
        or VmAction.Revert or VmAction.Move or VmAction.Rename or VmAction.CancelTask);

    /// <summary>Actions with the same number belong together: a menu has a separator between two numbers.</summary>
    public static byte Group(this VmAction action) => action switch
    {
        VmAction.Connect or VmAction.EditSession => 0,
        VmAction.Settings or VmAction.Upgrade => 1,
        VmAction.Start or VmAction.TurnOff or VmAction.ShutDown or VmAction.Restart or VmAction.Save => 2,
        VmAction.Pause or VmAction.Resume or VmAction.Reset => 3,
        VmAction.Checkpoint or VmAction.Revert => 4,
        VmAction.Move or VmAction.Export or VmAction.Rename or VmAction.Delete or VmAction.DeleteSavedState => 5,
        _ => 6,
    };

    /// <summary>The actions for a selection: with several virtual machines, those that at least one of them allows.</summary>
    public static IReadOnlyList<VmAction> ForSelection(IReadOnlyList<VmSummary> selection)
    {
        ArgumentNullException.ThrowIfNull(selection);
        return [.. All.Where(action => (selection.Count == 1 || action.IsForSeveral()) && selection.Any(vm => vm.Allows(action)))];
    }
}

public static class CheckpointActions
{
    public static IReadOnlyList<CheckpointAction> All { get; } = Enum.GetValues<CheckpointAction>();
}

/// <summary>What can be done with virtual machines and checkpoints in the state they are in.</summary>
public static class VmSummaryActions
{
    /// <summary>The second value of <c>OperationalStatus</c> while the disks of a virtual machine are copied to another place.</summary>
    internal const ushort MovesStorage = 32778;

    /// <summary>The same, at the end of the move, when it can no longer be undone.</summary>
    internal const ushort EndsStorageMove = 32779;

    /// <summary>In <c>OperationalStatus</c> when the host lost the storage of a virtual machine.</summary>
    internal const ushort LostStorage = 32795;

    /// <summary>How the host sees a virtual machine, which limits what can be done with it.</summary>
    private enum Condition
    {
        Normal,

        /// <summary>Its disks are being moved.</summary>
        StorageMove,

        /// <summary>The same, when it cannot be undone anymore.</summary>
        EndOfStorageMove,

        /// <summary>Its configuration cannot be read.</summary>
        Degraded,

        /// <summary>The host lost a part of it, such as its storage.</summary>
        Failing,

        /// <summary>An operation runs on it, or its condition is not known.</summary>
        Busy,
    }

    private static Condition ConditionOf(VmSummary vm)
    {
        var status = vm.OperationalStatus;
        if (!vm.IsHealthy())
        {
            return status.Count > 0 ? status[0] switch
            {
                3 => Condition.Degraded,
                5 or 16 => Condition.Failing,
                _ => Condition.Busy,
            } : Condition.Busy;
        }

        return status.Count > 1 ? status[1] switch
        {
            MovesStorage => Condition.StorageMove,
            EndsStorageMove => Condition.EndOfStorageMove,
            _ => Condition.Normal,
        } : Condition.Normal;
    }

    /// <summary>Whether the host has nothing to complain about: it is fine, stopped or dormant.</summary>
    public static bool IsHealthy(this VmSummary vm)
    {
        ArgumentNullException.ThrowIfNull(vm);
        return vm.OperationalStatus.Count == 0 || vm.OperationalStatus[0] is 2 or 10 or 15;
    }

    /// <summary>Whether the host lost its storage.</summary>
    public static bool IsCritical(this VmSummary vm)
    {
        ArgumentNullException.ThrowIfNull(vm);
        return vm.OperationalStatus.Contains(LostStorage);
    }

    /// <summary>The state as people read it.</summary>
    public static string StateLabel(this VmSummary vm)
    {
        var label = vm.State.Label();
        return vm.IsCritical() ? $"{label} (critical)" : label;
    }

    /// <summary>Whether a new checkpoint can be taken.</summary>
    public static bool CanTakeCheckpoint(this VmSummary vm) => vm.Allows(VmAction.Checkpoint);

    /// <summary>Whether it has a state in which it stays.</summary>
    private static bool IsSettled(VmSummary vm) => vm.State.IsRunning() || vm.State.IsPaused() || HasStopped(vm);

    /// <summary>Whether it is off, with or without a saved state.</summary>
    private static bool HasStopped(VmSummary vm) => vm.State.IsOff() || vm.State.IsSaved() || vm.State == VmState.Hibernated;

    public static bool Allows(this VmSummary vm, VmAction action)
    {
        ArgumentNullException.ThrowIfNull(vm);
        var isRunning = vm.State.IsRunning();
        var isPaused = vm.State.IsPaused();
        var isOn = isRunning || isPaused;
        if (action == VmAction.CancelTask)
        {
            return vm.Task is { IsCancellable: true };
        }

        var condition = ConditionOf(vm);
        switch (condition)
        {
            case Condition.Busy:
                return action is VmAction.Connect or VmAction.Settings;
            case Condition.Degraded or Condition.Failing:
                return action switch
                {
                    VmAction.Connect => true,
                    VmAction.Settings => condition == Condition.Failing,
                    VmAction.TurnOff => !vm.State.IsOff() && !vm.State.IsSaved(),
                    VmAction.Delete => !isOn,
                    _ => false,
                };
            case Condition.EndOfStorageMove:
                return action switch
                {
                    VmAction.Connect or VmAction.Settings => true,
                    VmAction.TurnOff or VmAction.Reset => isOn,
                    VmAction.ShutDown or VmAction.Restart or VmAction.Pause => isRunning,
                    VmAction.Resume => isPaused,
                    _ => false,
                };
        }

        switch (action)
        {
            case VmAction.Connect or VmAction.Settings:
                return true;
            case VmAction.EditSession:
                return isRunning && vm.EnhancedSession == EnhancedSession.Ready;
            case VmAction.Start:
                return HasStopped(vm);
            case VmAction.TurnOff or VmAction.Save or VmAction.Reset:
                return isOn;
            case VmAction.ShutDown or VmAction.Restart or VmAction.Pause:
                return isRunning;
            case VmAction.Resume:
                return isPaused;
            case VmAction.DeleteSavedState:
                return vm.State.IsSaved();
        }

        if (condition == Condition.StorageMove)
        {
            return false;
        }

        switch (action)
        {
            case VmAction.Export or VmAction.Rename:
                return IsSettled(vm);
            case VmAction.Delete:
                return HasStopped(vm);
        }

        // A fast saved machine cannot do the rest.
        if (vm.State == VmState.FastSaved)
        {
            return false;
        }

        return action switch
        {
            VmAction.Upgrade => vm.IsUpgradable && HasStopped(vm),
            VmAction.Checkpoint => vm.CheckpointPolicy switch
            {
                CheckpointPolicy.Disabled => false,
                CheckpointPolicy.ProductionOnly => vm.CanMakeProductionCheckpoint,
                _ => IsSettled(vm),
            },
            VmAction.Revert => vm.CheckpointCount > 0
                && IsSettled(vm)
                && vm.Replication.Relationship.State is not (ReplicationState.FailedOver or ReplicationState.FailoverCommitted),
            VmAction.Move => IsSettled(vm),
            _ => false,
        };
    }

    public static bool AllowsFor(this VmSummary vm, CheckpointNode checkpoint, CheckpointAction action)
    {
        ArgumentNullException.ThrowIfNull(vm);
        ArgumentNullException.ThrowIfNull(checkpoint);

        // The host makes and deletes those of replicas itself.
        if (checkpoint.IsOfReplica)
        {
            return false;
        }

        if (action is CheckpointAction.Settings or CheckpointAction.Rename)
        {
            return true;
        }

        if (!vm.IsHealthy())
        {
            return false;
        }

        return action switch
        {
            CheckpointAction.Export => IsSettled(vm),
            CheckpointAction.Apply or CheckpointAction.Delete => !checkpoint.IsOfRecovery,
            CheckpointAction.DeleteSubtree => !checkpoint.IsOfRecovery && checkpoint.HasChildren,
            _ => false,
        };
    }
}
