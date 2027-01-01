using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class ImportTests
{
    [Fact]
    public void ExportsAreFoundFromTheirDefinition()
    {
        var path = @"D:\Exports\web\Virtual Machines\0F.vmcx";
        Assert.Equal(@"D:\Exports\web", VmDefinition.ExportFolder(path));
        Assert.Equal(@"D:\Exports\web\Snapshots", VmDefinition.CheckpointsFolder(path));
        Assert.Equal("0F", VmDefinition.OriginalId(path));
        path = @"D:\web\0F.vmcx";
        Assert.Equal(@"D:\web", VmDefinition.ExportFolder(path));
        Assert.Null(VmDefinition.CheckpointsFolder(path));
    }

    [Fact]
    public void TwoDisksCannotEndInTheSameFile()
    {
        static DiskCopy Copy(string source, string destination) => new(source, destination, null);
        var plan = new DiskPlan { Copies = [Copy(@"C:\a\x.vhdx", @"D:\x.vhdx"), Copy(@"C:\b\y.vhdx", @"D:\y.vhdx")] };
        Assert.Null(plan.Conflict());
        plan = plan with { Copies = [.. plan.Copies, Copy(@"C:\b\X.vhdx", @"D:\X.vhdx")] };
        Assert.Equal(@"C:\b\X.vhdx", plan.Conflict()?.Source);
    }

    [Fact]
    public void AnswersAreCheckedAgainstTheHost()
    {
        var host = new VmSettingsHost { LogicalProcessors = 4, MemoryRangeMb = (32, 1000) };
        bool HasProblem(Fix fix) => new PlannedProblem { Fix = fix }.Problem(host) is not null;

        static Fix Processors(uint count) => new Fix.Processors(count, "");
        Assert.True(HasProblem(Processors(0)) && HasProblem(Processors(5)) && !HasProblem(Processors(4)));

        static Fix Memory(bool isDynamic) => new Fix.Memory(
            new MemorySettings { IsDynamic = isDynamic, StartupMb = 512, MinimumMb = 600, MaximumMb = 1000 }, "");
        Assert.True(HasProblem(Memory(true)) && !HasProblem(Memory(false)));
        Assert.True(HasProblem(new Fix.None()));

        static Fix Disk(string file, bool removes) => new Fix.Disk(file, "", removes);
        Assert.True(HasProblem(Disk("", false)) && !HasProblem(Disk("", true)) && !HasProblem(Disk("a", false)));
    }

    [Fact]
    public void MessagesTellWhatHasToBeSolved()
    {
        Assert.Equal(ProblemKind.Network, ProblemKinds.FromMessage(33012));
        Assert.Equal(ProblemKind.Disk, ProblemKinds.FromMessage(40010));
        Assert.Equal(ProblemKind.Other, ProblemKinds.FromMessage(32928));
    }
}
