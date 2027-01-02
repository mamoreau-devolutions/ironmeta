using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.VmConsole;
using Devolutions.HvManager.Rdp;
using Xunit;
using Close = Devolutions.HvManager.Rdp.Close;

namespace Devolutions.HvManager.Tests;

public sealed class VmConsoleTests
{
    private static Machine MachineOf(VmState state, string caption = "Microsoft Windows 11 Pro")
    {
        var server = new ServerEntry(ServerConnectionConfig.Local()) { HostInfo = new HostInfo { OsCaption = caption } };
        return Machine.Of(server, new VmSummary { State = state, EnhancedSession = EnhancedSession.Ready });
    }

    [Fact]
    public void AMachineHasAScreenWhileItRuns()
    {
        foreach (var state in new[] { VmState.Running, VmState.Paused, VmState.Saving })
        {
            Assert.True(MachineOf(state).HasScreen, state.ToString());
        }

        foreach (var state in new[] { VmState.Off, VmState.Saved, VmState.Starting })
        {
            Assert.False(MachineOf(state).HasScreen, state.ToString());
        }
    }

    [Fact]
    public void APausedGuestTakesNoEnhancedSession()
    {
        Assert.True(MachineOf(VmState.Running).CanBeEnhanced);
        Assert.False(MachineOf(VmState.Paused).CanBeEnhanced);
    }

    [Fact]
    public void OnlyAClientOfThisComputerShares()
    {
        Assert.True(MachineOf(VmState.Running).CanShare);
        Assert.False(MachineOf(VmState.Running, "Microsoft Windows Server 2025 Datacenter").CanShare);
    }

    [Fact]
    public void AWrongPasswordIsNotSentAgain()
    {
        var refused = new End.NotConnected("refused");
        Assert.IsType<Next.Stop>(Next.After(refused, false, false));
        Assert.IsType<Next.Retry>(Next.After(refused, false, true));
        Assert.NotNull(Assert.IsType<Next.Basic>(Next.After(refused, true, false)).Text);
    }

    [Fact]
    public void WhatTheUserOfTheGuestDoesDecides()
    {
        Assert.Equal(Next.CloseWindow, Next.After(new End.Closed(new Close.Disconnected()), true, true));
        Assert.Equal(new Next.Basic(null), Next.After(new End.Closed(new Close.LoggedOff()), true, true));
        Assert.IsType<Next.Stop>(Next.After(new End.Closed(new Close.TakenOver()), false, true));
        Assert.IsType<Next.Retry>(Next.After(new End.Closed(new Close.GuestStops()), true, true));
        Assert.Equal(Next.Nothing, Next.After(new End.Closed(new Close.Here()), true, true));
    }

    [Fact]
    public void ASmallDesktopIsInTheMiddleAndALargeOneShrinks()
    {
        Assert.Equal(new Geometry(100, 200, 1), Geometry.Centered((800, 600), (1000, 1000), 1));
        Assert.Equal(new Geometry(0, 250, 0.5), Geometry.Centered((2000, 1000), (1000, 1000), 1));
    }

    [Fact]
    public void PointsOfTheSurfaceArePixelsOfTheGuest()
    {
        var geometry = new Geometry(10, 0, 0.5);
        Assert.Equal(((ushort)20, (ushort)10), geometry.ToGuest((800, 600), 20, 5));
        Assert.Equal(((ushort)0, (ushort)599), geometry.ToGuest((800, 600), 0, 9999));
    }

    [Fact]
    public void SessionsHaveSizesThatAreAllowed()
    {
        Assert.Equal(((ushort)1366, (ushort)768), ConsoleWindow.SessionSize(1367, 768, 1));
        Assert.Equal(((ushort)200, (ushort)200), ConsoleWindow.SessionSize(10, 10, 1));
    }

    [Fact]
    public void CombinationsFollowThePreference()
    {
        Assert.Equal(Combination.Release, Keys.CombinationOf(Keys.Left, "Ctrl+Alt+Left"));
        Assert.Null(Keys.CombinationOf(Keys.Left, "Ctrl+Alt+Right"));
        Assert.Equal(Combination.Release, Keys.CombinationOf(Keys.Space, "Ctrl+Alt+Space"));
        Assert.Equal(Combination.Release, Keys.CombinationOf(Keys.Shift[1], "Ctrl+Alt+Shift"));
        Assert.Equal(Combination.CtrlAltDelete, Keys.CombinationOf(Keys.End, "Ctrl+Alt+Left"));
    }

    [Fact]
    public void MovementsAddUpToTheWay()
    {
        double[] way = [0.2, 0.9, 1.4, 2.6];
        var steps = way.Zip(way.Skip(1), Keys.Distance).Sum();
        Assert.Equal(Keys.Distance(0.2, 2.6), steps);
    }

    [Fact]
    public void SeveralScreensAreCoveredByOneRectangle()
    {
        static ScreenArea Screen(int left, int top) => new(left, top, 1920, 1080, left == 0, false);
        Assert.Null(Platform.Covering([]));
        Assert.Equal((-1920, 0, 3840, 1280), Platform.Covering([Screen(0, 0), Screen(-1920, 200)]));
    }

    [Fact]
    public void ASizeThatIsNotUsualStaysInTheList()
    {
        var screen = new ScreenArea(0, 0, 1920, 1080, true, true);
        var sizes = OptionsDialog.Sizes(new SessionOptions { Width = 1111, Height = 777 }, [screen]);
        Assert.Equal(((ushort)1111, (ushort)777), sizes[^1].Size);

        // The size of the screen is the full screen.
        Assert.DoesNotContain(sizes, size => size.Size == (1920, 1080));
    }

    [Fact]
    public void MembersAreThereOnce()
    {
        List<string> list = ["C:"];
        OptionsDialog.SetMember(list, "D:", true);
        OptionsDialog.SetMember(list, "D:", true);
        OptionsDialog.SetMember(list, "C:", false);
        Assert.Equal(["D:"], list);
    }

    private static Machine Named(VmState state) => new()
    {
        Name = "vm",
        Server = "host",
        State = state,
        StateLabel = state.ToString(),
        Generation = 2,
        Actions = [VmAction.Start],
    };

    [Fact]
    public void WhatIsWrongComesWithARemedy()
    {
        var off = Notice.Of(Phase.Waiting, Named(VmState.Off));
        Assert.NotNull(off);
        Assert.Equal("vm is off", off.Title);
        Assert.Equal(("Start", Remedy.Start), off.Offer);
        Assert.Equal(("Connect", Remedy.Connect), Notice.Of(new Phase.StoppedPhase("reason"), null)?.Offer);
        Assert.Null(Notice.Of(Phase.Connected, null));
    }

    [Fact]
    public void AMoveIsTheStateToShow()
    {
        var machine = Named(VmState.Running) with { StateLabel = "Running" };
        Assert.Equal("Status: Running", Notice.StateLine(machine));
        Assert.Equal("Status: Moving to another host", Notice.StateLine(machine with { Task = new VmTask { IsMove = true } }));
    }

    private static Offer OfferOf() => new()
    {
        Machine = new Machine
        {
            Name = "vm",
            Server = "host",
            State = VmState.Running,
            StateLabel = "Running",
            Generation = 1,
            Enhanced = EnhancedSession.Ready,
            Actions = [VmAction.TurnOff, VmAction.Pause, VmAction.Settings],
        },
        Phase = Phase.Connected,
        ShowsToolbar = true,
        NamesCheckpoints = true,
    };

    [Fact]
    public void WhatNeedsASessionIsOffWithoutOne()
    {
        var offer = OfferOf();
        Pick[] picks = [Pick.CtrlAltDelete, Pick.TypeClipboard, Pick.CopyScreen, Pick.FullScreen];
        Assert.All(picks, pick => Assert.True(offer.IsEnabled(pick)));
        Assert.True(offer.IsEnabled(new Pick.Zoom(null)));
        offer = offer with { Phase = Phase.Connecting };
        Assert.All(picks, pick => Assert.False(offer.IsEnabled(pick)));
    }

    [Fact]
    public void AnEnhancedSessionHasNoZoom()
    {
        var offer = OfferOf() with { IsEnhanced = true };
        Assert.False(offer.IsEnabled(Pick.CustomZoom));
        Assert.True(offer.IsEnabled(Pick.Enhanced));
        offer = offer with { Machine = offer.Machine! with { IsShielded = true } };
        Assert.False(offer.IsEnabled(Pick.Enhanced));
    }

    [Fact]
    public void OneItemStartsAndTurnsOff()
    {
        var offer = OfferOf();
        Assert.Equal(VmAction.TurnOff, offer.Toggled(VmAction.Start, VmAction.TurnOff));
        offer = offer with { Machine = offer.Machine! with { Actions = [VmAction.Start] } };
        Assert.Equal(VmAction.Start, offer.Toggled(VmAction.Start, VmAction.TurnOff));
    }

    [Fact]
    public void ADriveOffersToReleaseWhatItUses()
    {
        var offer = OfferOf() with
        {
            Media = new ConsoleMedia
            {
                DvdDrives =
                [
                    new VmDriveAttachment
                    {
                        Kind = DriveKind.DvdDrive,
                        ControllerKind = ControllerKind.Ide,
                        ControllerNumber = 1,
                        HostResourcePath = "device",
                    },
                ],
                Floppy = "",
                HostDvdDrives = [new HostDevice { Id = "device", Name = "D:" }],
            },
        };
        var bar = new Bar();
        Assert.Equal(2, offer.MediaItems(bar).Count);

        // Eject, insert, the drive of the host, and the floppy drive.
        Assert.Equal([new Pick.EjectDisc(0), new Pick.InsertDisc(0), new Pick.EjectDisc(0), Pick.InsertFloppy], bar.Picks);
    }

    private static VmSummary Vm(string name, string id) => new() { Name = name, Id = id };

    [Fact]
    public void AnIdentifierHasPrecedenceOverAName()
    {
        VmSummary[] machines = [Vm("one", "A"), Vm("two", "B"), Vm("two", "C")];
        int? Find(string? name, string? id, out string? problem) =>
            Launch.FindMachine(new ConsoleTarget { Machine = name, Id = id }, machines, out problem);
        Assert.Null(Find(null, null, out var problem));
        Assert.Null(problem);
        Assert.Equal(0, Find("ONE", null, out _));
        Assert.Equal(2, Find("two", "c", out _));

        // It was imported again, for example.
        Assert.Equal(0, Find("one", "D", out _));
        foreach (var (name, id) in new[] { ("two", (string?)null), ("three", null), (null, "D") })
        {
            Assert.Null(Find(name, id, out problem));
            Assert.NotNull(problem);
        }
    }

    [Fact]
    public void AServerIsInTheListOnce()
    {
        ServerConnectionConfig[] saved = [ServerConnectionConfig.Local(), ServerConnectionConfig.Remote("hv01", "user", "")];
        var servers = Launch.KnownServers(saved, ["HV01", "hv02", "localhost"]);
        Assert.Equal(["localhost", "hv01", "hv02"], servers.Select(server => server.Host));
        Assert.Equal(0, Launch.FindServer(servers, "."));
        Assert.Equal(2, Launch.FindServer(servers, "hv02"));
        Assert.Null(Launch.FindServer(servers, "hv03"));
    }
}
