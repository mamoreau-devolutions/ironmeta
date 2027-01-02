using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.VmConsole;
using Devolutions.HvManager.Desktop.Windows;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class DesktopTests
{
    private const string Id = "417bf483-e5ff-4a05-91a0-4fe61e0866f3";

    private static Start StartOf(string line) => Launch.Parse(line.Split(' ', StringSplitOptions.RemoveEmptyEntries));

    private static ConsoleTarget TargetOf(string line) =>
        Assert.IsType<Start.ConsoleStart>(StartOf(line)).Target;

    [Fact]
    public void ACommandLineNamesAMachine()
    {
        Assert.Same(Start.Manager, StartOf(""));
        Assert.Equal(new ConsoleTarget(), TargetOf("connect"));
        var byName = TargetOf("connect host vm /EDIT -C 3 /user me /password secret");
        Assert.Equal(("host", "vm"), (byName.Server, byName.Machine));
        Assert.Equal(((ushort?)3, true), (byName.Number, byName.EditsOptions));
        Assert.Equal(("me", "secret"), (byName.User, byName.Password));
        Assert.Equal(Id.ToUpperInvariant(), TargetOf($"connect host -G {{{Id}}}").Id);
    }

    [Theory]
    [InlineData("other")]
    [InlineData("connect host vm more")]
    [InlineData("connect host vm /unknown")]
    [InlineData("connect host vm -C")]
    [InlineData("connect host vm -C many")]
    [InlineData("connect host -G 1234")]
    [InlineData("connect host vm /credential name /user me")]
    [InlineData("connect host vm /password secret")]
    [InlineData("connect /edit")]
    [InlineData("connect /?")]
    public void AWrongCommandLineIsExplained(string line) => Assert.IsType<Start.ExplainStart>(StartOf(line));

    [Fact]
    public void ColumnsStayInTheListWhenTheyMove()
    {
        List<VmColumn> columns = [VmColumn.Name, VmColumn.State];
        ColumnsDialog.MoveColumn(columns, VmColumn.State, -1);
        Assert.Equal([VmColumn.State, VmColumn.Name], columns);
        ColumnsDialog.MoveColumn(columns, VmColumn.State, -1);
        ColumnsDialog.MoveColumn(columns, VmColumn.Name, 1);
        Assert.Equal([VmColumn.State, VmColumn.Name], columns);
    }

    [Fact]
    public void ColumnsComeFromThePreferencesInTheirOrder()
    {
        Assert.Equal(VmColumns.Default, VmColumns.FromKeys([]));
        Assert.Equal([VmColumn.State, VmColumn.Name], VmColumns.FromKeys(["State", "Name", "Gone", "State"]));
        Assert.Equal([VmColumn.Name, VmColumn.Uptime], VmColumns.FromKeys(["Uptime"]));
        foreach (var column in VmColumns.All)
        {
            Assert.Equal(column, VmColumns.FromKey(column.Key()));
        }
    }

    [Fact]
    public void AMachineThatIsOffUsesNothing()
    {
        var vm = new VmSummary { State = VmState.Running, CpuUsage = 3, Uptime = TimeSpan.FromSeconds(61) };
        Assert.Equal("3%", VmColumn.CpuUsage.Text(vm));
        Assert.Equal("00:01:01", VmColumn.Uptime.Text(vm));
        vm = vm with { State = VmState.Off };
        Assert.Equal("", VmColumn.CpuUsage.Text(vm));
        Assert.Equal("", VmColumn.Uptime.Text(vm));
    }

    [Fact]
    public void VersionsAreComparedAsNumbers() =>
        Assert.True(VmColumn.ConfigurationVersion.Compare(
            new VmSummary { ConfigurationVersion = "9.0" }, new VmSummary { ConfigurationVersion = "10.0" }) < 0);

    [Fact]
    public void ResizedColumnsKeepTheWidthOfTheWhole()
    {
        var layout = new Layout([(VmColumn.Name, 2000u), (VmColumn.State, 1000u)]);
        var widths = layout.Resized([150, 450]);
        Assert.Equal(750u, widths["Name"]);
        Assert.Equal(2250u, widths["State"]);
        Assert.Equal("2250*,1000*", Layout.New([VmColumn.State, VmColumn.Uptime], widths).Tracks());
    }

    [Fact]
    public void WhatIsMissingIsAsked()
    {
        var draft = new ConnectDraft(null) { IsLocal = false };
        draft.Config = draft.Config with { UseCurrentUser = false };
        Assert.NotNull(draft.Problem());
        draft.Config = draft.Config with { Host = " host " };
        Assert.NotNull(draft.Problem());
        draft.Config = draft.Config with { Username = "user" };
        Assert.Null(draft.Problem());
        draft.Port = "70000";
        Assert.NotNull(draft.Problem());
        draft.Port = "5985";
        var config = draft.ToConfig();
        Assert.Equal(("host", (ushort?)5985), (config.Host, config.Port));
        Assert.Equal("host", config.Label);
    }

    [Fact]
    public void TheCurrentUserNeedsNoPassword()
    {
        var draft = new ConnectDraft(ServerConnectionConfig.Remote("host", "user", "secret"));
        Assert.False(draft.IsLocal);
        draft.Config = draft.Config with { UseCurrentUser = true, KdcUrl = "  " };
        var config = draft.ToConfig();
        Assert.Equal(("", ""), (config.Username, config.Password));
        Assert.Null(config.KdcUrl);
    }

    [Fact]
    public void ReplicationHasItsOwnMenuWhenItOffersSeveralCommands()
    {
        static Command Of(Act act, byte group) => new(act, "", "", null, group);
        var start = Of(new Act.Vm(VmAction.Start), 1);
        var enable = Of(new Act.Replication(ReplicationAction.Enable), 9);
        var health = Of(new Act.Replication(ReplicationAction.ViewHealth), 9);
        Assert.Collection(
            Menus.Entries([start, enable]),
            entry => Assert.IsType<Menus.Entry.CommandEntry>(entry),
            entry => Assert.IsType<Menus.Entry.SeparatorEntry>(entry),
            entry => Assert.IsType<Menus.Entry.CommandEntry>(entry));
        Assert.Collection(
            Menus.Entries([start, enable, health]),
            entry => Assert.IsType<Menus.Entry.CommandEntry>(entry),
            entry => Assert.IsType<Menus.Entry.SeparatorEntry>(entry),
            entry => Assert.Equal(2, Assert.IsType<Menus.Entry.SubmenuEntry>(entry).Commands.Count));
    }

    [Fact]
    public void TheStatusBarTellsWhatRunsFirst()
    {
        Assert.Equal("Ready", MainWindow.StatusLine([], "Ready"));
        Assert.Equal("Starting a\u2026", MainWindow.StatusLine(["Starting a\u2026"], "Ready"));
        Assert.Equal("Starting b\u2026 (2 operations run)", MainWindow.StatusLine(["Starting a\u2026", "Starting b\u2026"], "Ready"));
    }

    [Fact]
    public void AServerTellsHowItIs()
    {
        var server = new ServerEntry(ServerConnectionConfig.Local());
        var row = MainWindow.ServerRow.New(server, server.Key);
        Assert.True(row.IsSelected);
        Assert.Equal("Not connected", row.Summary);
        row = MainWindow.ServerRow.New(server with { Status = new ServerStatus.ConnectedStatus("") }, null);
        Assert.False(row.IsSelected);
        Assert.Equal("0 virtual machines, 0 running", row.Summary);
    }

    [Fact]
    public void NowIsUnderTheCheckpointThatTheMachineContinuesFrom()
    {
        static CheckpointNode Node(string id, int depth, bool isCurrent) => new() { Id = id, Depth = depth, IsCurrent = isCurrent };
        var rows = CheckpointTree.Row.All([Node("a", 0, false), Node("b", 1, true), Node("c", 1, false)]);
        Assert.Equal(4, rows.Count);
        Assert.Equal(new CheckpointTree.Row.NowRow(2), rows[2]);
        Assert.Equal("c", rows[3].Id);
    }

    [Fact]
    public void MemoryInUseIsOnlyShownForAMachineThatUsesSome()
    {
        var memory = new MemoryDetails { StartupMb = 2048, DemandMb = 900, Status = MemoryStatus.TooLow };
        var demand = DetailsPane.Fact("Memory demand:", "900 MB");
        var lines = DetailsPane.MemoryLines(memory, 2048);
        Assert.Contains(demand, lines);
        Assert.IsType<DetailsPane.Line.WarningLine>(lines[^1]);
        Assert.DoesNotContain(demand, DetailsPane.MemoryLines(memory, null));
    }

    [Fact]
    public void AnAdapterWithoutAnAddressGetsOneLater() =>
        Assert.Contains(DetailsPane.Fact("MAC address:", "Chosen at the first start"), DetailsPane.AdapterLines(new AdapterDetails()));
}
