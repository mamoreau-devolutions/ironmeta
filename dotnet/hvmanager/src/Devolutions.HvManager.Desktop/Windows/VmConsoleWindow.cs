using System.Runtime.InteropServices;
using System.Threading.Channels;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Threading;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;
using Devolutions.HvManager.Rdp;
using Devolutions.IronRdp;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Desktop.Windows;

/// <summary>Embedded Hyper-V VMConnect console window backed by IronRDP C# FFI and Avalonia WriteableBitmap.</summary>
internal sealed class VmConsoleWindow : Window
{
    private static readonly (ushort W, ushort H, string Label)[] Resolutions =
    [
        (800, 600, "800 x 600"),
        (1024, 768, "1024 x 768"),
        (1280, 800, "1280 x 800 (Default)"),
        (1366, 768, "1366 x 768"),
        (1600, 900, "1600 x 900"),
        (1920, 1080, "1920 x 1080 (Full HD)"),
    ];

    private const int ResizeDebounceMs = 220;

    private readonly HvManagerController _controller;
    private readonly string _serverKey;
    private readonly ServerConnectionConfig _server;
    private readonly VmSummary _vm;

    private readonly Image _surfaceImage;
    private readonly Border _surfaceHost;
    private readonly Border _overlayPanel;
    private readonly TextBlock _overlayText;
    private readonly TextBlock _statusText;
    private readonly TextBlock _resolutionText;
    private readonly TextBlock _zoomText;

    private WriteableBitmap? _bitmap;
    private ushort _remoteWidth = 1280;
    private ushort _remoteHeight = 800;
    private ushort _desiredWidth = 1280;
    private ushort _desiredHeight = 800;
    private SessionMode _mode;
    private bool _dynamicResize = true;
    private double? _zoomFactor;
    private long _resizeGeneration;

    private Channel<ConsoleInput>? _inputChannel;
    private CancellationTokenSource? _sessionCts;

    public VmConsoleWindow(
        HvManagerController controller,
        string serverKey,
        ServerConnectionConfig server,
        VmSummary vm)
    {
        _controller = controller;
        _serverKey = serverKey;
        _server = server;
        _vm = vm;
        _mode = controller.Preferences.PreferEnhancedSession ? SessionMode.Enhanced : SessionMode.Basic;

        Title = $"{vm.Name} on {server.Label} - Virtual Machine Connection";
        Width = 1380;
        Height = 780;
        Icons.ApplyAppIcon(this);

        _statusText = new TextBlock
        {
            Text = vm.State.IsRunning()
                ? $"Connecting to {vm.Name}..."
                : $"Virtual machine '{vm.Name}' is {vm.State.Label()}.",
            VerticalAlignment = VerticalAlignment.Center,
        };
        _resolutionText = new TextBlock { Text = "1280 x 800", VerticalAlignment = VerticalAlignment.Center };
        _resolutionText.Classes.Add("muted");
        _zoomText = new TextBlock { Text = "Zoom: Auto", VerticalAlignment = VerticalAlignment.Center };
        _zoomText.Classes.Add("muted");

        _surfaceImage = new Image
        {
            Stretch = Stretch.Fill,
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch,
        };
        RenderOptions.SetBitmapInterpolationMode(_surfaceImage, BitmapInterpolationMode.HighQuality);

        _surfaceHost = new Border
        {
            Background = new SolidColorBrush(Color.Parse("#FF141418")),
            Focusable = true,
            Child = _surfaceImage,
        };
        WireSurfaceInput();

        _overlayText = new TextBlock
        {
            Text = $"'{vm.Name}' is currently {vm.State.Label()}.\nClick Start to power on the virtual machine and connect automatically.",
            TextAlignment = TextAlignment.Center,
            TextWrapping = TextWrapping.Wrap,
            Foreground = Brushes.White,
            FontSize = 14,
        };
        var startBtn = new Button
        {
            Content = "Start Virtual Machine",
            HorizontalAlignment = HorizontalAlignment.Center,
        };
        startBtn.Classes.Add("primary");
        startBtn.Click += (_, _) => TriggerStartAndConnect();

        _overlayPanel = new Border
        {
            Background = new SolidColorBrush(Color.Parse("#CC121218")),
            IsVisible = !vm.State.IsRunning(),
            Child = new StackPanel
            {
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Spacing = 14,
                Children = { _overlayText, startBtn },
            },
        };

        var canvasGrid = new Grid();
        canvasGrid.Children.Add(_surfaceHost);
        canvasGrid.Children.Add(_overlayPanel);

        var menu = BuildMenuBar();
        DockPanel.SetDock(menu, Dock.Top);

        var toolbar = BuildToolbar();
        DockPanel.SetDock(toolbar, Dock.Top);

        var statusBar = BuildStatusBar();
        DockPanel.SetDock(statusBar, Dock.Bottom);

        var root = new DockPanel();
        root.Children.Add(menu);
        root.Children.Add(toolbar);
        root.Children.Add(statusBar);
        root.Children.Add(canvasGrid);
        Content = root;

        Opened += (_, _) =>
        {
            _surfaceHost.Focus();
            if (_vm.State.IsRunning())
            {
                StartSession(_mode, _desiredWidth, _desiredHeight);
            }
        };
        Closed += (_, _) => StopSession();
    }

    private Menu BuildMenuBar()
    {
        var file = new MenuItem { Header = "_File" };
        file.Items.Add(UiKit.MakeMenuItem("_Settings...", () => _ = VmSettingsWindow.OpenAsync(this, _controller, _serverKey, _vm.Id)));
        file.Items.Add(UiKit.MakeMenuItem("_Display Options...", OpenDisplayOptionsDialog));
        file.Items.Add(new Separator());
        file.Items.Add(UiKit.MakeMenuItem("E_xit", Close, "Ctrl+W"));

        var action = new MenuItem { Header = "_Action" };
        action.Items.Add(UiKit.MakeMenuItem("Ctrl+Alt+_Delete", () => SendInput(new ConsoleInput.SendCtrlAltDel())));
        action.Items.Add(new Separator());
        action.Items.Add(UiKit.MakeMenuItem("_Start / Resume", TriggerStartAndConnect));
        action.Items.Add(UiKit.MakeMenuItem("Turn _Off", () => _ = _controller.VmPowerAsync(_serverKey, _vm.Id, _vm.Name, VirtualMachineAction.TurnOff)));
        action.Items.Add(UiKit.MakeMenuItem("Shut _Down", () => _ = _controller.VmShutDownAsync(_serverKey, _vm.Id, _vm.Name)));
        action.Items.Add(UiKit.MakeMenuItem("Sa_ve", () => _ = _controller.VmPowerAsync(_serverKey, _vm.Id, _vm.Name, VirtualMachineAction.Save)));
        action.Items.Add(UiKit.MakeMenuItem("_Pause", () => _ = _controller.VmPowerAsync(_serverKey, _vm.Id, _vm.Name, VirtualMachineAction.Pause)));
        action.Items.Add(UiKit.MakeMenuItem("_Reset", () => _ = _controller.VmPowerAsync(_serverKey, _vm.Id, _vm.Name, VirtualMachineAction.Reset)));
        action.Items.Add(new Separator());
        action.Items.Add(UiKit.MakeMenuItem("_Checkpoint", () => _ = _controller.RunOnClientAsync(_serverKey, $"Creating checkpoint for '{_vm.Name}'...", c => c.CreateCheckpointAsync(_vm.Id, null), "Checkpoint created.")));
        action.Items.Add(UiKit.MakeMenuItem("R_evert", () => _ = _controller.RunOnClientAsync(_serverKey, $"Reverting '{_vm.Name}'...", c => c.RevertToCurrentCheckpointAsync(_vm.Id), "Reverted to checkpoint.")));

        var media = new MenuItem { Header = "_Media" };
        media.Items.Add(UiKit.MakeMenuItem("DVD Drive — _Insert / Eject Disk (.iso)...", () => _ = OpenDvdMediaDialogAsync()));
        media.Items.Add(new Separator());
        media.Items.Add(UiKit.MakeMenuItem("Diskette Drive — Insert _Floppy (.vfd)...", () =>
            CommonDialogs.OpenPrompt(this, "Insert Virtual Floppy Disk", "Virtual floppy disk path (.vfd) on Hyper-V host:", "", "Insert", path =>
                _ = _controller.RunOnClientAsync(_serverKey, "Inserting floppy media...", c => c.SetFloppyMediaAsync(_vm.Id, path), "Inserted floppy media."))));
        media.Items.Add(UiKit.MakeMenuItem("Diskette Drive — _Eject Floppy", () =>
            _ = _controller.RunOnClientAsync(_serverKey, "Ejecting floppy media...", c => c.SetFloppyMediaAsync(_vm.Id, null), "Ejected floppy media.")));

        var clip = new MenuItem { Header = "_Clipboard" };
        clip.Items.Add(UiKit.MakeMenuItem("_Type Clipboard Text", () => _ = TypeOsClipboardTextAsync()));
        clip.Items.Add(UiKit.MakeMenuItem("Type _Custom Text...", () =>
            CommonDialogs.OpenPrompt(this, "Type Text into VM Console", "Text to type as virtual keyboard scancodes:", "", "Type Text", text =>
                SendInput(new ConsoleInput.TypeText(text)))));
        clip.Items.Add(new Separator());
        clip.Items.Add(UiKit.MakeMenuItem("Capture _Screen (Save PNG)...", CaptureScreenPng));

        var view = new MenuItem { Header = "_View" };
        view.Items.Add(UiKit.MakeMenuItem("_Toggle Enhanced / Basic Session", ToggleSessionMode));
        view.Items.Add(UiKit.MakeMenuItem("Toggle _Dynamic Resize (Fit Window)", ToggleDynamicResize));
        view.Items.Add(UiKit.MakeMenuItem("_Full Screen", ToggleFullScreen, "Ctrl+F"));
        view.Items.Add(new Separator());
        view.Items.Add(UiKit.MakeMenuItem("Zoom: _Auto (Fit Window)", () => ApplyZoom(null, "Auto")));
        view.Items.Add(UiKit.MakeMenuItem("Zoom: 50%", () => ApplyZoom(0.5, "50%")));
        view.Items.Add(UiKit.MakeMenuItem("Zoom: 75%", () => ApplyZoom(0.75, "75%")));
        view.Items.Add(UiKit.MakeMenuItem("Zoom: 100%", () => ApplyZoom(1.0, "100%")));
        view.Items.Add(UiKit.MakeMenuItem("Zoom: 125%", () => ApplyZoom(1.25, "125%")));
        view.Items.Add(UiKit.MakeMenuItem("Zoom: 150%", () => ApplyZoom(1.5, "150%")));
        view.Items.Add(UiKit.MakeMenuItem("Zoom: 200%", () => ApplyZoom(2.0, "200%")));

        var help = new MenuItem { Header = "_Help" };
        help.Items.Add(UiKit.MakeMenuItem("_About Virtual Machine Connection...", () => CommonDialogs.OpenAbout(this)));

        var menu = new Menu();
        menu.Items.Add(file);
        menu.Items.Add(action);
        menu.Items.Add(media);
        menu.Items.Add(clip);
        menu.Items.Add(view);
        menu.Items.Add(help);
        return menu;
    }

    private Border BuildToolbar()
    {
        var strip = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 2 };
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Shield, "Ctrl+Alt+Del", UiKit.Accent, () => SendInput(new ConsoleInput.SendCtrlAltDel())));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Play, "Start", UiKit.Success, TriggerStartAndConnect));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Stop, "Turn Off", UiKit.Danger, () => _ = _controller.VmPowerAsync(_serverKey, _vm.Id, _vm.Name, VirtualMachineAction.TurnOff)));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Power, "Shut Down", null, () => _ = _controller.VmShutDownAsync(_serverKey, _vm.Id, _vm.Name)));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Save, "Save", null, () => _ = _controller.VmPowerAsync(_serverKey, _vm.Id, _vm.Name, VirtualMachineAction.Save)));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Pause, "Pause", UiKit.Warning, () => _ = _controller.VmPowerAsync(_serverKey, _vm.Id, _vm.Name, VirtualMachineAction.Pause)));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Reset, "Reset", null, () => _ = _controller.VmPowerAsync(_serverKey, _vm.Id, _vm.Name, VirtualMachineAction.Reset)));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Checkpoint, "Checkpoint", null, () => _ = _controller.RunOnClientAsync(_serverKey, $"Creating checkpoint...", c => c.CreateCheckpointAsync(_vm.Id, null), "Checkpoint created.")));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Revert, "Revert", UiKit.Warning, () => _ = _controller.RunOnClientAsync(_serverKey, $"Reverting '{_vm.Name}'...", c => c.RevertToCurrentCheckpointAsync(_vm.Id), "Reverted to checkpoint.")));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.ConnectConsole, "Enhanced/Basic", UiKit.Accent, ToggleSessionMode));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Settings, "Display", null, OpenDisplayOptionsDialog));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Refresh, "Reconnect", null, () => StartSession(_mode, _desiredWidth, _desiredHeight)));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.ConnectConsole, "Full Screen", null, ToggleFullScreen));
        strip.Children.Add(UiKit.MakeIconButton("toolbar", Icons.Settings, "Settings", null, () => _ = VmSettingsWindow.OpenAsync(this, _controller, _serverKey, _vm.Id)));

        var border = new Border { Child = strip };
        border.Classes.Add("toolbar-strip");
        return border;
    }

    private Border BuildStatusBar()
    {
        var right = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 14 };
        right.Children.Add(_zoomText);
        right.Children.Add(_resolutionText);
        DockPanel.SetDock(right, Dock.Right);

        var dock = new DockPanel();
        dock.Children.Add(right);
        dock.Children.Add(_statusText);

        var border = new Border { Child = dock };
        border.Classes.Add("status-bar");
        return border;
    }

    private void WireSurfaceInput()
    {
        _surfaceHost.SizeChanged += (_, e) =>
        {
            var scale = RenderScaling > 0 ? RenderScaling : 1.0;
            var pw = (uint)Math.Round(e.NewSize.Width * scale);
            var ph = (uint)Math.Round(e.NewSize.Height * scale);
            var scalePct = (uint)Math.Clamp(Math.Round(scale * 100.0), 100.0, 500.0);
            if (pw >= 200 && ph >= 200)
            {
                ScheduleDynamicResize(pw, ph, scalePct, immediate: false);
            }
        };

        _surfaceHost.PointerMoved += (_, e) =>
        {
            var (rx, ry) = MapPointerToRemote(e.GetPosition(_surfaceImage));
            SendInput(new ConsoleInput.MouseMove(rx, ry));
        };

        _surfaceHost.PointerPressed += (_, e) =>
        {
            _surfaceHost.Focus();
            var (rx, ry) = MapPointerToRemote(e.GetPosition(_surfaceImage));
            SendInput(new ConsoleInput.MouseMove(rx, ry));
            var btn = MapPointerButton(e.GetCurrentPoint(_surfaceImage).Properties.PointerUpdateKind);
            if (btn is { } b)
            {
                SendInput(new ConsoleInput.MouseButtonInput(b, true));
            }
        };

        _surfaceHost.PointerReleased += (_, e) =>
        {
            var (rx, ry) = MapPointerToRemote(e.GetPosition(_surfaceImage));
            SendInput(new ConsoleInput.MouseMove(rx, ry));
            var btn = MapPointerButton(e.GetCurrentPoint(_surfaceImage).Properties.PointerUpdateKind);
            if (btn is { } b)
            {
                SendInput(new ConsoleInput.MouseButtonInput(b, false));
            }
        };

        _surfaceHost.PointerWheelChanged += (_, e) =>
        {
            if (Math.Abs(e.Delta.Y) > double.Epsilon)
            {
                var delta = (short)Math.Clamp(e.Delta.Y * 120.0, -1200.0, 1200.0);
                SendInput(new ConsoleInput.MouseWheel(true, delta));
            }

            if (Math.Abs(e.Delta.X) > double.Epsilon)
            {
                var delta = (short)Math.Clamp(e.Delta.X * 120.0, -1200.0, 1200.0);
                SendInput(new ConsoleInput.MouseWheel(false, delta));
            }
        };

        _surfaceHost.KeyDown += (_, e) =>
        {
            if (KeyMap.KeyNameToScancode(e.Key.ToString()) is { } sc)
            {
                SendInput(new ConsoleInput.Key(sc.Extended, sc.Code, true));
                e.Handled = true;
            }
        };

        _surfaceHost.KeyUp += (_, e) =>
        {
            if (KeyMap.KeyNameToScancode(e.Key.ToString()) is { } sc)
            {
                SendInput(new ConsoleInput.Key(sc.Extended, sc.Code, false));
                e.Handled = true;
            }
        };
    }

    private (ushort X, ushort Y) MapPointerToRemote(Point p)
    {
        var sw = Math.Max(1.0, _surfaceImage.Bounds.Width);
        var sh = Math.Max(1.0, _surfaceImage.Bounds.Height);
        var rx = (ushort)Math.Clamp(p.X / sw * Math.Max(1, _remoteWidth - 1), 0, Math.Max(0, _remoteWidth - 1));
        var ry = (ushort)Math.Clamp(p.Y / sh * Math.Max(1, _remoteHeight - 1), 0, Math.Max(0, _remoteHeight - 1));
        return (rx, ry);
    }

    private static MouseButtonType? MapPointerButton(PointerUpdateKind kind) => kind switch
    {
        PointerUpdateKind.LeftButtonPressed or PointerUpdateKind.LeftButtonReleased => MouseButtonType.Left,
        PointerUpdateKind.RightButtonPressed or PointerUpdateKind.RightButtonReleased => MouseButtonType.Right,
        PointerUpdateKind.MiddleButtonPressed or PointerUpdateKind.MiddleButtonReleased => MouseButtonType.Middle,
        PointerUpdateKind.XButton1Pressed or PointerUpdateKind.XButton1Released => MouseButtonType.X1,
        PointerUpdateKind.XButton2Pressed or PointerUpdateKind.XButton2Released => MouseButtonType.X2,
        _ => null,
    };

    private void StartSession(SessionMode mode, ushort width, ushort height)
    {
        StopSession();

        var reqW = width;
        var reqH = height;
        var scale = RenderScaling > 0 ? RenderScaling : 1.0;
        var reqScale = (uint)Math.Clamp(Math.Round(scale * 100.0), 100.0, 500.0);

        if (_dynamicResize && _zoomFactor is null && _surfaceHost.Bounds.Width >= 320 && _surfaceHost.Bounds.Height >= 240)
        {
            var pw = (uint)Math.Round(_surfaceHost.Bounds.Width * scale);
            var ph = (uint)Math.Round(_surfaceHost.Bounds.Height * scale);
            reqW = (ushort)(Math.Clamp(pw, 200U, 8192U) & ~1U);
            reqH = (ushort)Math.Clamp(ph, 200U, 8192U);
        }

        var inChan = Channel.CreateUnbounded<ConsoleInput>();
        var evChan = Channel.CreateUnbounded<ConsoleEvent>();
        var cts = new CancellationTokenSource();
        _inputChannel = inChan;
        _sessionCts = cts;

        var request = new VmConnectRequest
        {
            Server = _server,
            VmId = _vm.Id,
            VmName = _vm.Name,
            Mode = mode,
            Width = reqW,
            Height = reqH,
            ScaleFactor = reqScale,
        };

        _ = VmConnectSession.RunAsync(request, inChan.Reader, evChan.Writer, cts.Token);
        _ = PumpEventsAsync(evChan.Reader, cts.Token);
    }

    private void StopSession()
    {
        _inputChannel?.Writer.TryWrite(new ConsoleInput.Disconnect());
        _inputChannel?.Writer.TryComplete();
        _inputChannel = null;

        if (_sessionCts is not null)
        {
            _sessionCts.Cancel();
            _sessionCts.Dispose();
            _sessionCts = null;
        }
    }

    private void SendInput(ConsoleInput input) => _inputChannel?.Writer.TryWrite(input);

    private async Task PumpEventsAsync(ChannelReader<ConsoleEvent> reader, CancellationToken ct)
    {
        try
        {
            await foreach (var ev in reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                await Dispatcher.UIThread.InvokeAsync(() => HandleConsoleEvent(ev));
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void HandleConsoleEvent(ConsoleEvent ev)
    {
        switch (ev)
        {
            case ConsoleEvent.Connecting c:
                _statusText.Text = c.Message;
                break;

            case ConsoleEvent.Connected conn:
                _overlayPanel.IsVisible = false;
                _mode = conn.Mode;
                _remoteWidth = conn.Width;
                _remoteHeight = conn.Height;
                _resolutionText.Text = $"{conn.Width} x {conn.Height}";
                _statusText.Text = $"Connected ({(conn.Mode == SessionMode.Enhanced ? "Enhanced Session" : "Basic Session")})";
                break;

            case ConsoleEvent.DisplayControlReady dc:
                if (dc.Ready)
                {
                    _statusText.Text = $"Connected ({(_mode == SessionMode.Enhanced ? "Enhanced Session" : "Basic Session")} • Dynamic Resize)";
                    var scale = RenderScaling > 0 ? RenderScaling : 1.0;
                    var pw = (uint)Math.Round(_surfaceHost.Bounds.Width * scale);
                    var ph = (uint)Math.Round(_surfaceHost.Bounds.Height * scale);
                    var scalePct = (uint)Math.Clamp(Math.Round(scale * 100.0), 100.0, 500.0);
                    if (pw >= 200 && ph >= 200)
                    {
                        ScheduleDynamicResize(pw, ph, scalePct, immediate: true);
                    }
                }

                break;

            case ConsoleEvent.DesktopResized rz:
                _remoteWidth = rz.Width;
                _remoteHeight = rz.Height;
                _resolutionText.Text = $"{rz.Width} x {rz.Height}";
                UpdateImageLayout();
                break;

            case ConsoleEvent.FrameRegion frame:
                _overlayPanel.IsVisible = false;
                ApplyFrameRegion(frame);
                break;

            case ConsoleEvent.Disconnected d:
                _statusText.Text = $"Disconnected: {d.Reason}";
                break;

            case ConsoleEvent.Error err:
                _statusText.Text = $"Console error: {err.Message}";
                break;
        }
    }

    private void ApplyFrameRegion(ConsoleEvent.FrameRegion frame)
    {
        if (frame.DesktopWidth == 0 || frame.DesktopHeight == 0)
        {
            return;
        }

        if (_bitmap is null
            || _bitmap.PixelSize.Width != frame.DesktopWidth
            || _bitmap.PixelSize.Height != frame.DesktopHeight)
        {
            _bitmap?.Dispose();
            _bitmap = new WriteableBitmap(
                new PixelSize(frame.DesktopWidth, frame.DesktopHeight),
                new Vector(96, 96),
                Avalonia.Platform.PixelFormat.Bgra8888,
                AlphaFormat.Opaque);
            _remoteWidth = frame.DesktopWidth;
            _remoteHeight = frame.DesktopHeight;
            _resolutionText.Text = $"{frame.DesktopWidth} x {frame.DesktopHeight}";
            _surfaceImage.Source = _bitmap;
            UpdateImageLayout();
        }

        using (var fb = _bitmap.Lock())
        {
            var srcStride = frame.Width * 4;
            for (var row = 0; row < frame.Height; row++)
            {
                var dstY = frame.Y + row;
                if (dstY >= frame.DesktopHeight)
                {
                    break;
                }

                var dstPtr = fb.Address + (dstY * fb.RowBytes) + (frame.X * 4);
                Marshal.Copy(frame.Bgra, row * srcStride, dstPtr, srcStride);
            }
        }

        _surfaceImage.InvalidateVisual();
    }

    private void ScheduleDynamicResize(uint widthPx, uint heightPx, uint scalePct, bool immediate)
    {
        if (!_dynamicResize || _zoomFactor is not null)
        {
            return;
        }

        var targetW = Math.Clamp(widthPx, 200U, 8192U) & ~1U;
        var targetH = Math.Clamp(heightPx, 200U, 8192U);
        if (Math.Abs((int)targetW - _remoteWidth) <= 2 && Math.Abs((int)targetH - _remoteHeight) <= 2)
        {
            return;
        }

        var myGen = Interlocked.Increment(ref _resizeGeneration);
        if (immediate)
        {
            SendInput(new ConsoleInput.Resize(targetW, targetH, scalePct));
            return;
        }

        _ = Task.Run(async () =>
        {
            await Task.Delay(ResizeDebounceMs).ConfigureAwait(false);
            if (Volatile.Read(ref _resizeGeneration) != myGen || !_dynamicResize || _zoomFactor is not null)
            {
                return;
            }

            SendInput(new ConsoleInput.Resize(targetW, targetH, scalePct));
        });
    }

    private void ToggleSessionMode()
    {
        _mode = _mode == SessionMode.Enhanced ? SessionMode.Basic : SessionMode.Enhanced;
        StartSession(_mode, _desiredWidth, _desiredHeight);
    }

    private void ToggleDynamicResize()
    {
        _dynamicResize = !_dynamicResize;
        if (_dynamicResize)
        {
            var scale = RenderScaling > 0 ? RenderScaling : 1.0;
            var pw = (uint)Math.Round(_surfaceHost.Bounds.Width * scale);
            var ph = (uint)Math.Round(_surfaceHost.Bounds.Height * scale);
            var scalePct = (uint)Math.Clamp(Math.Round(scale * 100.0), 100.0, 500.0);
            if (pw >= 200 && ph >= 200)
            {
                ScheduleDynamicResize(pw, ph, scalePct, immediate: true);
            }
        }
    }

    private void ToggleFullScreen() =>
        WindowState = WindowState == WindowState.FullScreen ? WindowState.Normal : WindowState.FullScreen;

    private void ApplyZoom(double? factor, string label)
    {
        _zoomFactor = factor;
        _zoomText.Text = $"Zoom: {label}";
        UpdateImageLayout();
        if (factor is null && _dynamicResize)
        {
            var scale = RenderScaling > 0 ? RenderScaling : 1.0;
            var pw = (uint)Math.Round(_surfaceHost.Bounds.Width * scale);
            var ph = (uint)Math.Round(_surfaceHost.Bounds.Height * scale);
            var scalePct = (uint)Math.Clamp(Math.Round(scale * 100.0), 100.0, 500.0);
            if (pw >= 200 && ph >= 200)
            {
                ScheduleDynamicResize(pw, ph, scalePct, immediate: true);
            }
        }
    }

    private void UpdateImageLayout()
    {
        if (_zoomFactor is { } z)
        {
            _surfaceImage.Stretch = Stretch.Fill;
            _surfaceImage.Width = _remoteWidth * z;
            _surfaceImage.Height = _remoteHeight * z;
            _surfaceImage.HorizontalAlignment = HorizontalAlignment.Center;
            _surfaceImage.VerticalAlignment = VerticalAlignment.Center;
        }
        else
        {
            _surfaceImage.Stretch = Stretch.Fill;
            _surfaceImage.Width = double.NaN;
            _surfaceImage.Height = double.NaN;
            _surfaceImage.HorizontalAlignment = HorizontalAlignment.Stretch;
            _surfaceImage.VerticalAlignment = VerticalAlignment.Stretch;
        }
    }

    private void TriggerStartAndConnect()
    {
        _overlayText.Text = $"Starting '{_vm.Name}' and connecting VMConnect console...";
        _statusText.Text = $"Starting {_vm.Name}...";
        _ = Task.Run(async () =>
        {
            await _controller.VmPowerAsync(_serverKey, _vm.Id, _vm.Name, VirtualMachineAction.Start).ConfigureAwait(false);
            await Task.Delay(2000).ConfigureAwait(false);
            await Dispatcher.UIThread.InvokeAsync(() => StartSession(_mode, _desiredWidth, _desiredHeight));
        });
    }

    private void OpenDisplayOptionsDialog()
    {
        var win = new Window
        {
            Title = "Display Configuration - VMConnect",
            Width = 440,
            Height = 310,
        };
        Icons.ApplyAppIcon(win);

        var resCombo = new ComboBox();
        var selectedIdx = 2;
        for (var i = 0; i < Resolutions.Length; i++)
        {
            resCombo.Items.Add(Resolutions[i].Label);
            if (Resolutions[i].W == _desiredWidth && Resolutions[i].H == _desiredHeight)
            {
                selectedIdx = i;
            }
        }

        resCombo.SelectedIndex = selectedIdx;

        var enhCheck = new CheckBox
        {
            Content = "Use Enhanced Session Mode (RDP guest integration)",
            IsChecked = _mode == SessionMode.Enhanced,
        };
        var dynCheck = new CheckBox
        {
            Content = "Dynamically resize guest desktop to fit window",
            IsChecked = _dynamicResize,
        };

        var applyBtn = new Button { Content = "Connect" };
        applyBtn.Classes.Add("primary");
        applyBtn.Click += (_, _) =>
        {
            var idx = Math.Clamp(resCombo.SelectedIndex, 0, Resolutions.Length - 1);
            _desiredWidth = Resolutions[idx].W;
            _desiredHeight = Resolutions[idx].H;
            _mode = enhCheck.IsChecked == true ? SessionMode.Enhanced : SessionMode.Basic;
            _dynamicResize = dynCheck.IsChecked == true;
            StartSession(_mode, _desiredWidth, _desiredHeight);
            win.Close();
        };

        var cancelBtn = new Button { Content = "Cancel" };
        cancelBtn.Click += (_, _) => win.Close();

        win.Content = new StackPanel
        {
            Margin = new Thickness(18),
            Spacing = 12,
            Children =
            {
                UiKit.MakeDialogTitle("Display Configuration"),
                new TextBlock { Text = "Initial desktop resolution:" },
                resCombo,
                enhCheck,
                dynCheck,
                new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Spacing = 8,
                    Children = { applyBtn, cancelBtn },
                },
            },
        };
        win.Show(this);
    }

    private async Task TypeOsClipboardTextAsync()
    {
        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard is null)
        {
            _statusText.Text = "Clipboard is unavailable.";
            return;
        }

        var text = await clipboard.TryGetTextAsync();
        if (!string.IsNullOrEmpty(text))
        {
            SendInput(new ConsoleInput.TypeText(text));
            _statusText.Text = "Typed OS clipboard text into virtual machine.";
        }
        else
        {
            _statusText.Text = "Clipboard does not contain text.";
        }
    }

    private void CaptureScreenPng()
    {
        if (_bitmap is null)
        {
            _statusText.Text = "No rendered frame available to capture yet.";
            return;
        }

        try
        {
            var pictures = Environment.GetFolderPath(Environment.SpecialFolder.MyPictures);
            if (string.IsNullOrWhiteSpace(pictures) || !Directory.Exists(pictures))
            {
                pictures = Path.GetTempPath();
            }

            var safeName = string.Concat(_vm.Name.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' ? c : '_'));
            var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var path = Path.Combine(pictures, $"VMConnect-{safeName}-{ts}.png");
            _bitmap.Save(path);
            _statusText.Text = $"Screenshot saved to {path}";
        }
        catch (Exception ex)
        {
            _statusText.Text = $"Failed to save screenshot: {ex.Message}";
        }
    }

    private async Task OpenDvdMediaDialogAsync()
    {
        var drives = await _controller.QueryClientAsync(
            _serverKey, "Loading DVD drives...", c => c.ListVmDvdDrivesAsync(_vm.Id)) ?? [];

        var win = new Window
        {
            Title = $"DVD Drive Media — {_vm.Name}",
            Width = 560,
            Height = 360,
        };
        Icons.ApplyAppIcon(win);

        var body = new StackPanel
        {
            Margin = new Thickness(18),
            Spacing = 10,
            Children = { UiKit.MakeDialogTitle("DVD Drive Media") },
        };

        if (drives.Count == 0)
        {
            body.Children.Add(UiKit.MakeMuted(
                "No DVD drives are attached to this virtual machine. Add a DVD drive in VM Settings first."));
        }
        else
        {
            foreach (var drv in drives)
            {
                var isoBox = new TextBox
                {
                    Text = drv.HostResourcePath,
                    Watermark = @"C:\ISOs\image.iso on Hyper-V host",
                };
                var dp = drv.DrivePath;
                var insertBtn = new Button { Content = "Insert Disk (.iso)" };
                insertBtn.Classes.Add("primary");
                insertBtn.Click += (_, _) =>
                {
                    var path = (isoBox.Text ?? "").Trim();
                    if (path.Length > 0)
                    {
                        _ = _controller.RunOnClientAsync(
                            _serverKey, "Mounting ISO image...", c => c.SetDvdMediaAsync(_vm.Id, dp, path), "Mounted ISO image.", false);
                    }
                };

                var ejectBtn = new Button { Content = "Eject" };
                ejectBtn.Click += (_, _) =>
                {
                    isoBox.Text = "";
                    _ = _controller.RunOnClientAsync(
                        _serverKey, "Ejecting DVD media...", c => c.SetDvdMediaAsync(_vm.Id, dp, null), "Ejected DVD media.", false);
                };

                var card = new Border
                {
                    Child = new StackPanel
                    {
                        Spacing = 6,
                        Children =
                        {
                            new TextBlock
                            {
                                Text = $"{drv.ControllerKind.Label()} {drv.ControllerNumber} Location {drv.ControllerLocation} (DVD Drive)",
                                FontWeight = FontWeight.DemiBold,
                            },
                            isoBox,
                            new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { insertBtn, ejectBtn } },
                        },
                    },
                };
                card.Classes.Add("card");
                body.Children.Add(card);
            }
        }

        var closeBtn = new Button { Content = "Close", HorizontalAlignment = HorizontalAlignment.Right };
        closeBtn.Click += (_, _) => win.Close();
        var footer = new Border { Child = closeBtn, Padding = new Thickness(10) };
        footer.Classes.Add("status-bar");
        DockPanel.SetDock(footer, Dock.Bottom);

        var root = new DockPanel();
        root.Children.Add(footer);
        root.Children.Add(new ScrollViewer { Content = body });
        win.Content = root;
        win.Show(this);
    }
}
