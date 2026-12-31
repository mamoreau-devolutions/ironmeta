using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

internal static class CommonDialogs
{
    public static void OpenConfirm(
        Window owner, string title, string message, string confirmLabel, bool danger, Action onConfirm)
    {
        var win = new Window { Title = title, Width = 440, Height = 195 };
        Icons.ApplyAppIcon(win);

        var okBtn = new Button { Content = confirmLabel };
        okBtn.Classes.Add(danger ? "danger" : "primary");
        okBtn.Click += (_, _) =>
        {
            onConfirm();
            win.Close();
        };

        var cancelBtn = new Button { Content = "Cancel" };
        cancelBtn.Click += (_, _) => win.Close();

        win.Content = new StackPanel
        {
            Margin = new Thickness(20),
            Spacing = 16,
            Children =
            {
                new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap },
                new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Spacing = 8,
                    Children = { okBtn, cancelBtn },
                },
            },
        };
        win.Show(owner);
    }

    public static void OpenPrompt(
        Window owner, string title, string label, string initialValue, string okLabel, Action<string> onSubmit)
    {
        var win = new Window { Title = title, Width = 460, Height = 205 };
        Icons.ApplyAppIcon(win);

        var input = new TextBox { Text = initialValue };
        var okBtn = new Button { Content = okLabel };
        okBtn.Classes.Add("primary");
        okBtn.Click += (_, _) =>
        {
            var txt = (input.Text ?? "").Trim();
            if (txt.Length > 0)
            {
                onSubmit(txt);
                win.Close();
            }
        };

        var cancelBtn = new Button { Content = "Cancel" };
        cancelBtn.Click += (_, _) => win.Close();

        win.Content = new StackPanel
        {
            Margin = new Thickness(20),
            Spacing = 12,
            Children =
            {
                new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap },
                input,
                new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Spacing = 8,
                    Children = { okBtn, cancelBtn },
                },
            },
        };
        win.Show(owner);
    }

    public static void OpenConnectServer(Window owner, HvManagerController controller)
    {
        var win = new Window
        {
            Title = "Select Computer - Connect to Hyper-V Server",
            Width = 510,
            Height = 560,
        };
        Icons.ApplyAppIcon(win);

        var localCheck = new CheckBox { Content = "Local computer (localhost)", IsChecked = OperatingSystem.IsWindows() };
        var hostBox = new TextBox
        {
            Watermark = "e.g. hv01.corp.local or 10.10.0.5",
            Text = OperatingSystem.IsWindows() ? "localhost" : "",
        };
        localCheck.IsCheckedChanged += (_, _) =>
        {
            if (localCheck.IsChecked == true)
            {
                hostBox.Text = "localhost";
            }
        };

        var transportCombo = new ComboBox();
        foreach (var t in TransportKindExtensions.All)
        {
            transportCombo.Items.Add(t.Label());
        }

        transportCombo.SelectedIndex = 0;

        var authCombo = new ComboBox();
        foreach (var a in AuthMethodExtensions.All)
        {
            authCombo.Items.Add(a.Label());
        }

        authCombo.SelectedIndex = 0;

        var currentUserCheck = new CheckBox
        {
            Content = "Connect as current Windows user (SSPI)",
            IsChecked = OperatingSystem.IsWindows(),
        };
        var userBox = new TextBox { Watermark = @"DOMAIN\Administrator" };
        var passBox = new TextBox { PasswordChar = '●' };
        var kdcBox = new TextBox { Watermark = "e.g. tcp://dc.corp.local:88 or https://gw.corp.local/KdcProxy" };
        var insecureCheck = new CheckBox { Content = "Accept self-signed HTTPS certificate (WinRM HTTPS)", IsChecked = false };

        var connectBtn = new Button { Content = "Connect" };
        connectBtn.Classes.Add("primary");
        connectBtn.Click += (_, _) =>
        {
            var isLocal = localCheck.IsChecked == true;
            var host = isLocal ? "localhost" : (hostBox.Text ?? "").Trim();
            if (host.Length == 0)
            {
                return;
            }

            var tIdx = Math.Clamp(transportCombo.SelectedIndex, 0, TransportKindExtensions.All.Count - 1);
            var aIdx = Math.Clamp(authCombo.SelectedIndex, 0, AuthMethodExtensions.All.Count - 1);
            var displayName = isLocal
                ? (Environment.GetEnvironmentVariable("COMPUTERNAME") ?? Environment.MachineName)
                : host;

            var kdcRaw = (kdcBox.Text ?? "").Trim();
            controller.AddAndConnectServer(new ServerConnectionConfig
            {
                Host = host,
                DisplayName = displayName,
                Transport = TransportKindExtensions.All[tIdx],
                AuthMethod = AuthMethodExtensions.All[aIdx],
                UseCurrentUser = currentUserCheck.IsChecked == true,
                Username = userBox.Text ?? "",
                Password = passBox.Text ?? "",
                KdcUrl = kdcRaw.Length > 0 ? kdcRaw : null,
                AcceptInvalidCerts = insecureCheck.IsChecked == true,
            });
            win.Close();
        };

        var cancelBtn = new Button { Content = "Cancel" };
        cancelBtn.Click += (_, _) => win.Close();

        var form = new StackPanel
        {
            Spacing = 8,
            Children =
            {
                UiKit.MakeDialogTitle("Connect to Hyper-V Server"),
                UiKit.MakeMuted("Connect to a local or remote Hyper-V host using WMI over WinRM or DCOM."),
                localCheck,
                new TextBlock { Text = "Computer name, FQDN, or IP address:" },
                hostBox,
                new TextBlock { Text = "WMI Transport:" },
                transportCombo,
                new TextBlock { Text = "Authentication Package:" },
                authCombo,
                currentUserCheck,
                new TextBlock { Text = @"User name (DOMAIN\user or user@realm):" },
                userBox,
                new TextBlock { Text = "Password (kept in memory only):" },
                passBox,
                new TextBlock { Text = "Optional KDC / KDC Proxy URL (for cross-platform Kerberos):" },
                kdcBox,
                insecureCheck,
            },
        };

        var footer = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8,
            Margin = new Thickness(0, 12, 0, 0),
            Children = { connectBtn, cancelBtn },
        };
        DockPanel.SetDock(footer, Dock.Bottom);

        var root = new DockPanel { Margin = new Thickness(18) };
        root.Children.Add(footer);
        root.Children.Add(new ScrollViewer { Content = form });
        win.Content = root;
        win.Show(owner);
    }

    public static void OpenColumns(Window owner, HvManagerController controller)
    {
        var win = new Window { Title = "Add/Remove Columns", Width = 400, Height = 440 };
        Icons.ApplyAppIcon(win);

        (string Key, string Label)[] optionalCols =
        [
            ("State", "State"),
            ("CpuUsage", "CPU Usage"),
            ("AssignedMemory", "Assigned Memory"),
            ("Uptime", "Uptime"),
            ("Status", "Status"),
            ("ConfigurationVersion", "Configuration Version"),
            ("Generation", "Generation"),
            ("ReplicationHealth", "Replication Health"),
            ("GuestOs", "Guest Operating System"),
            ("IpAddresses", "IP Addresses"),
        ];

        var list = new StackPanel { Spacing = 6 };
        var checks = new List<(string Key, CheckBox Box)>();
        foreach (var (key, label) in optionalCols)
        {
            var cb = new CheckBox
            {
                Content = label,
                IsChecked = controller.Preferences.VisibleColumns.Contains(key),
            };
            checks.Add((key, cb));
            list.Children.Add(cb);
        }

        var okBtn = new Button { Content = "OK" };
        okBtn.Classes.Add("primary");
        okBtn.Click += (_, _) =>
        {
            var next = new List<string> { "Name" };
            foreach (var (key, cb) in checks)
            {
                if (cb.IsChecked == true)
                {
                    next.Add(key);
                }
            }

            controller.SetVisibleColumns(next);
            win.Close();
        };

        var cancelBtn = new Button { Content = "Cancel" };
        cancelBtn.Click += (_, _) => win.Close();

        var footer = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8,
            Margin = new Thickness(0, 12, 0, 0),
            Children = { okBtn, cancelBtn },
        };
        DockPanel.SetDock(footer, Dock.Bottom);

        var root = new DockPanel { Margin = new Thickness(18) };
        root.Children.Add(footer);
        root.Children.Add(new ScrollViewer
        {
            Content = new StackPanel
            {
                Spacing = 10,
                Children =
                {
                    UiKit.MakeDialogTitle("Visible Columns"),
                    UiKit.MakeMuted("Choose which columns to display in the Virtual Machines table (Name is always shown)."),
                    list,
                },
            },
        });
        win.Content = root;
        win.Show(owner);
    }

    public static void OpenAbout(Window owner)
    {
        var win = new Window { Title = "About Hyper-V Manager (.NET)", Width = 470, Height = 250 };
        Icons.ApplyAppIcon(win);

        var okBtn = new Button { Content = "OK", HorizontalAlignment = HorizontalAlignment.Right };
        okBtn.Classes.Add("primary");
        okBtn.Click += (_, _) => win.Close();

        win.Content = new StackPanel
        {
            Margin = new Thickness(22),
            Spacing = 10,
            Children =
            {
                UiKit.MakeDialogTitle("Hyper-V Manager (Devolutions.HvManager)"),
                new TextBlock
                {
                    Text = "Cross-platform clean-room C# / .NET 10 port of Hyper-V Manager.\n"
                        + "• UI: Avalonia UI 11 (NativeAOT-safe, zero MMC dependency)\n"
                        + "• Management: Devolutions.IronWmi (Hyper-V WMI v2 over WinRM & DCOM)\n"
                        + "• VM Console: Devolutions.IronRdp C# FFI (VMConnect PCB V2 Enhanced & Basic modes)",
                    TextWrapping = TextWrapping.Wrap,
                },
                okBtn,
            },
        };
        win.Show(owner);
    }
}
