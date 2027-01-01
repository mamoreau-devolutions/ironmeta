using Devolutions.HvManager.Core;
using Xunit;
using A = Devolutions.HvManager.Core.VmAction;

namespace Devolutions.HvManager.Tests;

public sealed class ActionsTests
{
    private static VmSummary Vm(VmState state) => new() { State = state, OperationalStatus = [2] };

    private static IReadOnlyList<VmAction> Actions(VmSummary vm) => VmActions.ForSelection([vm]);

    [Fact]
    public void ARunningMachineIsNotDeletedOrStarted() =>
        Assert.Equal(
            [A.Connect, A.Settings, A.TurnOff, A.ShutDown, A.Restart, A.Save, A.Pause, A.Reset, A.Checkpoint, A.Move, A.Export, A.Rename],
            Actions(Vm(VmState.Running)));

    [Fact]
    public void ASavedMachineCanLoseItsStateButAMachineThatIsOffHasNone()
    {
        Assert.True(Vm(VmState.Saved).Allows(A.DeleteSavedState));
        Assert.False(Vm(VmState.Off).Allows(A.DeleteSavedState));
        Assert.False(Vm(VmState.FastSaved).Allows(A.Move));
        Assert.True(Vm(VmState.FastSaved).Allows(A.Delete));
    }

    [Fact]
    public void ATransitionLeavesOnlyWhatAlwaysWorks()
    {
        foreach (var state in (VmState[])[VmState.Starting, VmState.Saving, VmState.Stopping])
        {
            Assert.Equal([A.Connect, A.Settings], Actions(Vm(state)));
        }
    }

    [Fact]
    public void AStorageMoveKeepsThePowerActions()
    {
        var moving = Vm(VmState.Running) with { OperationalStatus = [2, VmSummaryActions.MovesStorage] };
        Assert.True(moving.Allows(A.Save));
        Assert.False(moving.Allows(A.Checkpoint));
        moving = moving with { OperationalStatus = [2, VmSummaryActions.EndsStorageMove] };
        Assert.False(moving.Allows(A.Save));
        Assert.True(moving.Allows(A.TurnOff));
    }

    [Fact]
    public void AMachineWithoutStorageCanBeTurnedOffOrDeleted()
    {
        var lost = Vm(VmState.Running) with { OperationalStatus = [16, VmSummaryActions.LostStorage] };
        Assert.Equal("Running (critical)", lost.StateLabel());
        Assert.Equal([A.Connect, A.Settings, A.TurnOff], Actions(lost));
        lost = lost with { State = VmState.Off };
        Assert.Equal([A.Connect, A.Settings, A.Delete], Actions(lost));
    }

    [Fact]
    public void SeveralMachinesOfferWhatOneOfThemAllows()
    {
        var off = Vm(VmState.Off) with { CheckpointCount = 1, IsUpgradable = true };
        Assert.Contains(A.Revert, Actions(off));
        var running = Vm(VmState.Running) with { Task = new VmTask { IsCancellable = true } };
        Assert.Equal(A.CancelTask, Actions(running)[^1]);

        var together = VmActions.ForSelection([off, running]);
        foreach (var action in (A[])[A.Start, A.TurnOff, A.Delete])
        {
            Assert.Contains(action, together);
        }

        foreach (var action in (A[])[A.Revert, A.Upgrade, A.Rename, A.CancelTask])
        {
            Assert.DoesNotContain(action, together);
        }
    }

    [Fact]
    public void CheckpointsOfTheHostAreLeftAlone()
    {
        var machine = Vm(VmState.Off);
        IReadOnlyList<CheckpointAction> Allowed(string kind)
        {
            var checkpoint = new CheckpointNode { Kind = kind };
            return [.. CheckpointActions.All.Where(action => machine.AllowsFor(checkpoint, action))];
        }

        Assert.Equal(
            [CheckpointAction.Settings, CheckpointAction.Apply, CheckpointAction.Export, CheckpointAction.Rename, CheckpointAction.Delete],
            Allowed("Realized"));
        Assert.Equal([CheckpointAction.Settings, CheckpointAction.Export, CheckpointAction.Rename], Allowed("Recovery"));
        Assert.Empty(Allowed("Replica:Standard"));
    }
}
