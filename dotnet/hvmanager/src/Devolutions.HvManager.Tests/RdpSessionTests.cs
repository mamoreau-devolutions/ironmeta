using Devolutions.HvManager.Core;
using Devolutions.HvManager.Rdp;
using Devolutions.IronRdp;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class RdpSessionTests
{
    private static SessionRequest Request(Mode mode) => new()
    {
        Server = ServerConnectionConfig.Remote("host.example.com", "LAB\\admin", "secret"),
        VmId = "8d4b1f4e-0000-4000-8000-000000000001",
        Mode = mode,
    };

    private static Rdp.Desktop OddDesktop() => new() { Width = 1367, Height = 768, Scale = 150 };

    [Fact]
    public void ADomainIsApartFromTheUser()
    {
        Assert.Equal(("LAB", "admin"), ClientSettings.SplitUser("LAB\\admin"));
        Assert.Equal(((string?)null, "admin@lab.example.com"), ClientSettings.SplitUser("admin@lab.example.com"));
    }

    [Fact]
    public void BothModesCanBeAskedFor()
    {
        var basic = ClientSettings.Of(Request(new Mode.Basic()));
        Assert.Equal(ClientVmConnectMode.Basic, basic.Mode);
        Assert.Equal(("LAB", "admin"), (basic.Domain, basic.Username));
        Assert.Null(basic.DesktopSize);
        Assert.Equal(0u, basic.AutoReconnect);
        Assert.Equal(ConsoleDefaults.DefaultConsolePort, basic.Port);

        var enhanced = ClientSettings.Of(Request(new Mode.Enhanced(new SessionOptions(), OddDesktop())));
        Assert.Equal(ClientVmConnectMode.Enhanced, enhanced.Mode);
        Assert.Equal(((ushort)1366, (ushort)768), enhanced.DesktopSize);
        Assert.Equal(150u, enhanced.Scale);
        Assert.Equal(ClientSettings.Reconnections, enhanced.AutoReconnect);

        // The engine takes both.
        using var session = Session.Create(Request(new Mode.Enhanced(new SessionOptions(), OddDesktop())));
    }

    [Fact]
    public void TheLocalHostIsLocalhost()
    {
        var request = Request(new Mode.Basic()) with { Server = ServerConnectionConfig.Remote(" . ", "admin", "secret") };
        Assert.Equal("localhost", ClientSettings.Of(request).Host);
    }

    [Fact]
    public void ADesktopCanCoverSeveralMonitors()
    {
        static MonitorArea Monitor(int left, bool isPrimary) => new(left, 0, 1920, 1080, isPrimary);

        var desktop = new Rdp.Desktop { Width = 3840, Height = 1080, Monitors = [Monitor(0, true), Monitor(1920, false)] };
        var settings = ClientSettings.Of(Request(new Mode.Enhanced(new SessionOptions(), desktop)));
        Assert.Equal(2, settings.Monitors.Count);
        Assert.Equal(3839, settings.Monitors[1].Left + settings.Monitors[1].Width - 1);

        var single = ClientSettings.Of(Request(new Mode.Enhanced(new SessionOptions(), desktop with { Monitors = [Monitor(0, true)] })));
        Assert.Empty(single.Monitors);
    }

    [Fact]
    public void TheReasonOfTheServerTellsWhoClosedTheSession()
    {
        Assert.Equal(new Close.TakenOver(), Session.CloseOf(ClientCloseReason.TakenOver, "taken"));
        Assert.Equal(new Close.Here(), Session.CloseOf(ClientCloseReason.Local, "local"));
        Assert.Equal(new Close.LoggedOff(), Session.CloseOf(ClientCloseReason.LoggedOff, "logoff"));
        Assert.Equal(new Close.GuestStops(), Session.CloseOf(ClientCloseReason.ServerStops, "shutdown"));
        Assert.Equal(new Close.Other("why"), Session.CloseOf(ClientCloseReason.Other, "why"));
        Assert.Equal(new End.Closed(new Close.Disconnected()), Session.EndOf(ClientSessionEnd.Closed, ClientCloseReason.Disconnected, "x"));
        Assert.Equal(new End.NotConnected("no"), Session.EndOf(ClientSessionEnd.NotConnected, ClientCloseReason.Other, "no"));
        Assert.Equal(new End.Lost("gone"), Session.EndOf(ClientSessionEnd.Lost, ClientCloseReason.Other, "gone"));
    }

    [Fact]
    public void AFrameGoesToItsPlaceInTheDesktop()
    {
        byte[] pixels = [1, 2, 3, 255, 4, 5, 6, 255];
        var frame = new Frame((3, 2), 1, 1, 2, 1, pixels);
        var desktop = new byte[3 * 4 * 2];
        frame.CopyTo(desktop, 3 * 4);
        Assert.Equal(new byte[12], desktop[..12]);
        Assert.Equal(new byte[4], desktop[12..16]);
        Assert.Equal(pixels, desktop[16..]);
        Assert.Throws<ArgumentException>(() => frame.CopyTo(new byte[20], 3 * 4));
    }

    [Fact]
    public void ABasicSessionHasNoRedirection()
    {
        var settings = ClientSettings.Of(Request(new Mode.Basic())).Redirection;
        Assert.Equal(ClientAudioMode.Disabled, settings.Audio);
        Assert.False(settings.Clipboard || settings.Rdpdr || settings.Printers || settings.SmartCards || settings.WebAuthn);
        Assert.Empty(settings.UsbDevices);
        Assert.Empty(settings.PnpDevices);
    }

    [Fact]
    public void AnEnhancedSessionHasWhatItsOptionsAllow()
    {
        var options = new SessionOptions
        {
            Sound = SoundPlace.Guest,
            Microphone = true,
            Clipboard = false,
            Printers = true,
            Drives = OperatingSystem.IsWindows() ? ["C:", "", "D"] : ["/home/user/shared/"],
            UsbDevices = ["USB\\VID_1234&PID_5678\\1"],
            LaterUsbDevices = true,
            PnpDevices = ["PNP\\1"],
        };
        var settings = Redirection.Configure(options);
        Assert.Equal(ClientAudioMode.PlayOnServer, settings.Audio);
        Assert.True(settings.Microphone);
        Assert.False(settings.Clipboard);
        Assert.True(settings.Rdpdr && settings.Printers && settings.EasyPrint);
        Assert.False(settings.SmartCards);
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(["C", "D"], settings.DriveLetters);
            Assert.Null(settings.SharedFolder);
        }
        else
        {
            Assert.Equal(("/home/user/shared/", "shared"), settings.SharedFolder);
        }

        Assert.Equal(options.UsbDevices, settings.UsbDevices);
        Assert.True(settings.LaterUsbDevices);
        Assert.Equal(options.PnpDevices, settings.PnpDevices);

        Assert.Equal(ClientAudioMode.RedirectToClient, Redirection.Configure(new SessionOptions()).Audio);
        Assert.False(Redirection.Configure(new SessionOptions()).Rdpdr);
        Assert.True(Redirection.Configure(new SessionOptions { LaterDrives = true }).Rdpdr);
    }

    [Fact]
    public void ARootFolderIsNamedFiles()
    {
        Assert.Equal("Files", Redirection.FolderName(Path.GetPathRoot(Environment.CurrentDirectory)!));
    }

    /// <summary>
    /// Connects to a real virtual machine (<c>HVMANAGER_LIVE_LOCAL=1</c>): <c>HVMANAGER_LIVE_VM_ID</c>, on
    /// <c>HVMANAGER_LIVE_HOST</c> as the user of <c>RDP_USERNAME</c>, or on this computer as the current user.
    /// <c>HVMANAGER_LIVE_MODE=enhanced</c> chooses the mode.
    /// </summary>
    [Fact]
    public async Task LiveConsole()
    {
        var vmId = Environment.GetEnvironmentVariable("HVMANAGER_LIVE_VM_ID");
        if (Environment.GetEnvironmentVariable("HVMANAGER_LIVE_LOCAL") != "1" || string.IsNullOrEmpty(vmId))
        {
            return;
        }

        var host = Environment.GetEnvironmentVariable("HVMANAGER_LIVE_HOST");
        var server = host is null
            ? ServerConnectionConfig.Local()
            : ServerConnectionConfig.Remote(
                host,
                Environment.GetEnvironmentVariable("RDP_USERNAME") ?? throw new InvalidOperationException("RDP_USERNAME"),
                Environment.GetEnvironmentVariable("RDP_PASSWORD") ?? throw new InvalidOperationException("RDP_PASSWORD"));
        var isEnhanced = Environment.GetEnvironmentVariable("HVMANAGER_LIVE_MODE") == "enhanced";
        Mode mode = isEnhanced ? new Mode.Enhanced(new SessionOptions(), OddDesktop()) : new Mode.Basic();
        using var session = Session.Open(new SessionRequest { Server = server, VmId = vmId, Mode = mode });

        var (frames, wasConnected, wasResized) = (0, false, false);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        try
        {
            await foreach (var sessionEvent in session.ReadEventsAsync(deadline.Token))
            {
                switch (sessionEvent)
                {
                    case SessionEvent.FrameChanged(var frame):
                        frames++;
                        if (frames == 1)
                        {
                            session.Input.MoveTo(10, 10);

                            // A basic session has the size that the guest chose.
                            if (isEnhanced)
                            {
                                session.Input.Resize(1440, 900, 100);
                            }
                        }

                        wasResized |= frame.Desktop == (1440, 900);
                        break;
                    case SessionEvent.Connected:
                        wasConnected = true;
                        break;
                    case SessionEvent.Ended(var end):
                        Assert.Fail($"ended: {end}");
                        break;
                }

                if (frames > 3 && (wasResized || !isEnhanced))
                {
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }

        Assert.True(wasConnected && frames > 0);
        Assert.Equal(isEnhanced, wasResized);
    }
}
