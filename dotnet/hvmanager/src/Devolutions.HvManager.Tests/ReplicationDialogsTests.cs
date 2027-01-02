using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Xunit;
using static Devolutions.HvManager.Desktop.Dialogs.ReplicationDialogs;

namespace Devolutions.HvManager.Tests;

/// <summary>The tests of hvmanager-ui dialogs/replication.rs.</summary>
public sealed class ReplicationDialogsTests
{
    private static HostTime At(ushort year, byte month, byte day, byte hour) => new(year, month, day, hour, 0, 0);

    [Fact]
    public void SchedulesAreInTheNextSevenDays()
    {
        static Schedule ScheduleAt(HostTime start) => new() { IsLater = true, Now = At(2026, 12, 31, 12), Start = start };

        Assert.NotNull(ScheduleAt(At(2026, 12, 31, 11)).Problem());
        Assert.Null(ScheduleAt(At(2027, 1, 1, 0)).Problem());
        Assert.Null(ScheduleAt(At(2027, 1, 7, 12)).Problem());
        Assert.NotNull(ScheduleAt(At(2027, 1, 8, 12)).Problem());
        Assert.Null(new Schedule(At(2026, 12, 31, 12)).Problem());
    }

    [Fact]
    public void ReversingSwapsTheServersAndAPlannedFailoverNeedsNoCopy()
    {
        var details = new VmReplicationDetails
        {
            Settings = new() { PrimaryServer = "a", ReplicaServer = "b" },
            Info = new() { Relationship = new() { FailedOverKind = ReplicationKind.Planned } },
        };
        var draft = new WizardDraft(ReplicationWizardKind.Reverse, details, [], At(2027, 1, 1, 0));
        Assert.Equal("a", draft.Settings.ReplicaServer);
        Assert.Null(draft.Spec().Initial);
    }

    [Fact]
    public void OptionsThatAreOffAreNotSent()
    {
        var details = new VmReplicationDetails { Settings = new() { RecoveryHistory = 5, AppConsistentIntervalHours = 2 } };
        var draft = new WizardDraft(ReplicationWizardKind.Enable, details, [], At(2027, 1, 1, 0));
        Assert.Equal(2, draft.Spec().Settings.AppConsistentIntervalHours);
        draft.KeepsRecoveryPoints = false;
        var settings = draft.Spec().Settings;
        Assert.Equal((0, 0), ((int)settings.RecoveryHistory, (int)settings.AppConsistentIntervalHours));
    }
}
