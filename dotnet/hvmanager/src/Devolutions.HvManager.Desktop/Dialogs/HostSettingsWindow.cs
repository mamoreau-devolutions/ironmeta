using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>2-pane Hyper-V Host Settings dialog (Server + User sections).</summary>
internal sealed class HostSettingsWindow : Window
{
    private enum Section
    {
        VirtualHardDisks,
        VirtualMachines,
        PhysicalGpus,
        NumaSpanning,
        LiveMigrations,
        StorageMigrations,
        EnhancedSessionPolicy,
        ReplicationConfig,
        UserKeyboard,
        UserMouseRelease,
        UserEnhancedSession,
        UserResetCheckboxes,
    }

    private readonly HvManagerController _controller;
    private readonly string _serverKey;
    private readonly StackPanel _navPanel = new() { Spacing = 2, Margin = new Thickness(8) };
    private readonly StackPanel _pagePanel = new() { Spacing = 10, Margin = new Thickness(18) };
    private HostSettings _settings;
    private Section _active = Section.VirtualHardDisks;

    public static async Task OpenAsync(Window owner, HvManagerController controller, string serverKey)
    {
        var settings = await controller.QueryClientAsync(
            serverKey, "Loading Hyper-V Host Settings...", c => c.GetHostSettingsAsync());
        if (settings is null)
        {
            return;
        }

        var win = new HostSettingsWindow(controller, serverKey, settings);
        win.Show(owner);
    }

    private HostSettingsWindow(HvManagerController controller, string serverKey, HostSettings settings)
    {
        _controller = controller;
        _serverKey = serverKey;
        _settings = settings;

        Title = $"Hyper-V Settings for {settings.HostName}";
        Width = 840;
        Height = 590;
        Icons.ApplyAppIcon(this);

        var okBtn = new Button { Content = "OK" };
        okBtn.Classes.Add("primary");
        okBtn.Click += async (_, _) =>
        {
            await SaveAsync();
            Close();
        };

        var applyBtn = new Button { Content = "Apply" };
        applyBtn.Click += async (_, _) => await SaveAsync();

        var cancelBtn = new Button { Content = "Cancel" };
        cancelBtn.Click += (_, _) => Close();

        var footer = new Border
        {
            Child = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Spacing = 8,
                Margin = new Thickness(10),
                Children = { okBtn, applyBtn, cancelBtn },
            },
        };
        footer.Classes.Add("status-bar");
        DockPanel.SetDock(footer, Dock.Bottom);

        var navBorder = new Border { Child = new ScrollViewer { Content = _navPanel } };
        navBorder.Classes.Add("pane");
        var pageScroll = new ScrollViewer { Content = _pagePanel };

        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("240,*") };
        Grid.SetColumn(navBorder, 0);
        Grid.SetColumn(pageScroll, 1);
        grid.Children.Add(navBorder);
        grid.Children.Add(pageScroll);

        var root = new DockPanel();
        root.Children.Add(footer);
        root.Children.Add(grid);
        Content = root;

        RenderNav();
        RenderPage();
    }

    private Task SaveAsync()
    {
        _controller.SavePreferencesSafe();
        return _controller.RunOnClientAsync(
            _serverKey,
            $"Saving Hyper-V Settings for '{_settings.HostName}'...",
            c => c.SaveHostSettingsAsync(_settings),
            $"Saved Hyper-V Settings for '{_settings.HostName}'.");
    }

    private async Task ReloadAsync()
    {
        var updated = await _controller.QueryClientAsync(_serverKey, "Reloading host settings...", c => c.GetHostSettingsAsync());
        if (updated is not null)
        {
            _settings = updated;
            RenderPage();
        }
    }

    private void RenderNav()
    {
        _navPanel.Children.Clear();
        (string Group, (string Label, string Icon, Section Sec)[] Items)[] groups =
        [
            (
                "Server",
                [
                    ("Virtual Hard Disks", Icons.Disk, Section.VirtualHardDisks),
                    ("Virtual Machines", Icons.Vm, Section.VirtualMachines),
                    ("Physical GPUs", Icons.Cpu, Section.PhysicalGpus),
                    ("NUMA Spanning", Icons.Memory, Section.NumaSpanning),
                    ("Live Migrations", Icons.Switch, Section.LiveMigrations),
                    ("Storage Migrations", Icons.Disk, Section.StorageMigrations),
                    ("Enhanced Session Policy", Icons.ConnectConsole, Section.EnhancedSessionPolicy),
                    ("Replication Configuration", Icons.Shield, Section.ReplicationConfig),
                ]
            ),
            (
                "User",
                [
                    ("Keyboard", Icons.Settings, Section.UserKeyboard),
                    ("Mouse Release Key", Icons.Settings, Section.UserMouseRelease),
                    ("Enhanced Session Mode", Icons.ConnectConsole, Section.UserEnhancedSession),
                    ("Reset Check Boxes", Icons.Refresh, Section.UserResetCheckboxes),
                ]
            ),
        ];

        foreach (var (group, items) in groups)
        {
            _navPanel.Children.Add(UiKit.MakeSectionHeading(group));
            foreach (var (label, icon, sec) in items)
            {
                var isSel = sec == _active;
                _navPanel.Children.Add(UiKit.MakeIconButton(
                    isSel ? "nav-item-selected" : "nav-item",
                    icon,
                    label,
                    isSel ? UiKit.Accent : null,
                    () =>
                    {
                        _active = sec;
                        RenderNav();
                        RenderPage();
                    },
                    13));
            }
        }
    }

    private void RenderPage()
    {
        _pagePanel.Children.Clear();
        switch (_active)
        {
            case Section.VirtualHardDisks:
                AddTitle("Virtual Hard Disks", "Default folder on this server to store virtual hard disk files (.vhdx / .vhd).");
                AddTextField("Default folder:", _settings.DefaultVhdPath, v => _settings = _settings with { DefaultVhdPath = v });
                break;

            case Section.VirtualMachines:
                AddTitle("Virtual Machines", "Default folder on this server to store virtual machine configuration files.");
                AddTextField("Default folder:", _settings.DefaultVmPath, v => _settings = _settings with { DefaultVmPath = v });
                break;

            case Section.PhysicalGpus:
                AddTitle("Physical GPUs", "Graphics processors detected on this Hyper-V host (GPU Partitioning / RemoteFX).");
                if (_settings.PhysicalGpus.Count == 0)
                {
                    _pagePanel.Children.Add(UiKit.MakeMuted("No physical GPUs were reported by this host."));
                }
                else
                {
                    foreach (var gpu in _settings.PhysicalGpus)
                    {
                        var card = new Border
                        {
                            Child = new StackPanel
                            {
                                Spacing = 3,
                                Children =
                                {
                                    new TextBlock { Text = gpu.Name, FontWeight = FontWeight.DemiBold },
                                    UiKit.MakeMuted($"Partitionable: {(gpu.Partitionable ? "Yes" : "No")}  •  VRAM: {gpu.AvailableVramMb} MB  •  Max Partitions: {gpu.MaxPartitions}"),
                                    UiKit.MakeMuted($"Device: {gpu.DevicePath}"),
                                },
                            },
                        };
                        card.Classes.Add("card");
                        _pagePanel.Children.Add(card);
                    }
                }

                break;

            case Section.NumaSpanning:
                AddTitle("NUMA Spanning", "Allow virtual machines to span physical NUMA nodes.");
                var numaCb = new CheckBox { Content = "Allow virtual machines to span physical NUMA nodes", IsChecked = _settings.NumaSpanningEnabled };
                numaCb.IsCheckedChanged += (_, _) => _settings = _settings with { NumaSpanningEnabled = numaCb.IsChecked == true };
                _pagePanel.Children.Add(numaCb);
                break;

            case Section.LiveMigrations:
                AddTitle("Live Migrations", "Configure incoming/outgoing live migrations, authentication, and transport.");
                var lmCb = new CheckBox { Content = "Enable incoming and outgoing live migrations", IsChecked = _settings.LiveMigrationEnabled };
                lmCb.IsCheckedChanged += (_, _) => _settings = _settings with { LiveMigrationEnabled = lmCb.IsChecked == true };
                _pagePanel.Children.Add(lmCb);

                var authCombo = new ComboBox();
                authCombo.Items.Add("Use Credential Security Support Provider (CredSSP)");
                authCombo.Items.Add("Use Kerberos");
                authCombo.SelectedIndex = _settings.LiveMigrationAuthType == 1 ? 1 : 0;
                authCombo.SelectionChanged += (_, _) =>
                    _settings = _settings with { LiveMigrationAuthType = authCombo.SelectedIndex == 1 ? (ushort)1 : (ushort)0 };
                _pagePanel.Children.Add(new TextBlock { Text = "Authentication protocol:" });
                _pagePanel.Children.Add(authCombo);

                AddU32Field("Simultaneous live migrations:", _settings.MaxLiveMigrations, v => _settings = _settings with { MaxLiveMigrations = v });
                var compCb = new CheckBox { Content = "Use Compression during live migration", IsChecked = _settings.LiveMigrationCompression };
                compCb.IsCheckedChanged += (_, _) => _settings = _settings with { LiveMigrationCompression = compCb.IsChecked == true };
                var smbCb = new CheckBox { Content = "Use SMB as transport for live migration", IsChecked = _settings.LiveMigrationSmb };
                smbCb.IsCheckedChanged += (_, _) => _settings = _settings with { LiveMigrationSmb = smbCb.IsChecked == true };
                _pagePanel.Children.Add(compCb);
                _pagePanel.Children.Add(smbCb);

                _pagePanel.Children.Add(UiKit.MakeSectionHeading("Allowed Live Migration Networks"));
                if (_settings.MigrationNetworks.Count == 0)
                {
                    _pagePanel.Children.Add(UiKit.MakeMuted("All available networks are used for live migration (no subnet restriction)."));
                }
                else
                {
                    foreach (var net in _settings.MigrationNetworks)
                    {
                        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
                        row.Children.Add(new TextBlock
                        {
                            Text = $"• {net.SubnetNumber}/{net.PrefixLength}  (Metric {net.Metric})",
                            VerticalAlignment = VerticalAlignment.Center,
                        });
                        if (net.Path.Length > 0)
                        {
                            var rmBtn = new Button { Content = "Remove" };
                            rmBtn.Classes.Add("danger");
                            var np = net.Path;
                            rmBtn.Click += async (_, _) =>
                            {
                                await _controller.RunOnClientAsync(
                                    _serverKey, "Removing live migration network...", c => c.RemoveMigrationNetworkAsync(np), "Live migration network removed.", false);
                                var updated = await _controller.QueryClientAsync(_serverKey, "Reloading host settings...", c => c.GetHostSettingsAsync());
                                if (updated is not null)
                                {
                                    _settings = updated;
                                    RenderPage();
                                }
                            };
                            row.Children.Add(rmBtn);
                        }

                        _pagePanel.Children.Add(row);
                    }
                }

                var subBox = new TextBox { Width = 160, Watermark = "Subnet (e.g. 10.0.10.0)" };
                var pfxBox = new TextBox { Width = 60, Text = "24" };
                var metBox = new TextBox { Width = 70, Text = "100" };
                var addNetBtn = new Button { Content = "Add Subnet" };
                addNetBtn.Classes.Add("primary");
                addNetBtn.Click += async (_, _) =>
                {
                    var subnet = (subBox.Text ?? "").Trim();
                    if (subnet.Length == 0)
                    {
                        return;
                    }

                    _ = byte.TryParse((pfxBox.Text ?? "24").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var pfx);
                    _ = uint.TryParse((metBox.Text ?? "100").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var met);
                    await _controller.RunOnClientAsync(
                        _serverKey, "Adding live migration network...", c => c.AddMigrationNetworkAsync(subnet, pfx, met), "Live migration network added.", false);
                    var updated = await _controller.QueryClientAsync(_serverKey, "Reloading host settings...", c => c.GetHostSettingsAsync());
                    if (updated is not null)
                    {
                        _settings = updated;
                        RenderPage();
                    }
                };
                _pagePanel.Children.Add(new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    Spacing = 6,
                    Children = { subBox, pfxBox, metBox, addNetBtn },
                });
                break;

            case Section.StorageMigrations:
                AddTitle("Storage Migrations", "Configure simultaneous storage migrations on this Hyper-V host.");
                AddU32Field("Simultaneous storage migrations:", _settings.MaxStorageMigrations, v => _settings = _settings with { MaxStorageMigrations = v });
                break;

            case Section.EnhancedSessionPolicy:
                AddTitle("Enhanced Session Mode Policy", "Allow enhanced session mode connections to virtual machines on this server.");
                var esmCb = new CheckBox { Content = "Allow enhanced session mode", IsChecked = _settings.EnhancedSessionModeEnabled };
                esmCb.IsCheckedChanged += (_, _) => _settings = _settings with { EnhancedSessionModeEnabled = esmCb.IsChecked == true };
                _pagePanel.Children.Add(esmCb);
                break;

            case Section.ReplicationConfig:
                RenderReplicationConfig();
                break;

            case Section.UserKeyboard:
                AddTitle("Keyboard", "Choose where Windows key combinations are applied when using VMConnect.");
                (string Key, string Label)[] kbOpts =
                [
                    ("host", "Use on the physical computer"),
                    ("vm", "Use on the virtual machine"),
                    ("fullscreen_only", "Use on the virtual machine, only when running full screen"),
                ];
                var kbCombo = new ComboBox();
                var kbSel = 2;
                for (var i = 0; i < kbOpts.Length; i++)
                {
                    kbCombo.Items.Add(kbOpts[i].Label);
                    if (kbOpts[i].Key == _controller.Preferences.VmConnectKeyboardMode)
                    {
                        kbSel = i;
                    }
                }

                kbCombo.SelectedIndex = kbSel;
                kbCombo.SelectionChanged += (_, _) =>
                    _controller.Preferences.VmConnectKeyboardMode = kbOpts[Math.Clamp(kbCombo.SelectedIndex, 0, 2)].Key;
                _pagePanel.Children.Add(kbCombo);
                break;

            case Section.UserMouseRelease:
                AddTitle("Mouse Release Key", "Key combination used to release pointer focus from VMConnect.");
                string[] keys = ["Ctrl+Alt+Left", "Ctrl+Alt+Right", "Ctrl+Alt+Space", "Ctrl+Alt+Shift"];
                var relCombo = new ComboBox();
                var relSel = 0;
                for (var i = 0; i < keys.Length; i++)
                {
                    relCombo.Items.Add(keys[i]);
                    if (keys[i] == _controller.Preferences.VmConnectReleaseKey)
                    {
                        relSel = i;
                    }
                }

                relCombo.SelectedIndex = relSel;
                relCombo.SelectionChanged += (_, _) =>
                    _controller.Preferences.VmConnectReleaseKey = keys[Math.Clamp(relCombo.SelectedIndex, 0, keys.Length - 1)];
                _pagePanel.Children.Add(relCombo);
                break;

            case Section.UserEnhancedSession:
                AddTitle("Enhanced Session Mode (User)", "Client preference for opening VMConnect sessions.");
                var userEsm = new CheckBox
                {
                    Content = "Use enhanced session mode by default when connecting to a VM",
                    IsChecked = _controller.Preferences.PreferEnhancedSession,
                };
                userEsm.IsCheckedChanged += (_, _) => _controller.Preferences.PreferEnhancedSession = userEsm.IsChecked == true;
                _pagePanel.Children.Add(userEsm);
                break;

            case Section.UserResetCheckboxes:
                AddTitle("Reset Check Boxes", "Restore confirmation prompts for destructive operations.");
                var confirmCb = new CheckBox
                {
                    Content = "Ask for confirmation before Turn Off, Reset, Delete VM, and Delete Checkpoint",
                    IsChecked = _controller.Preferences.ConfirmDestructiveActions,
                };
                confirmCb.IsCheckedChanged += (_, _) => _controller.Preferences.ConfirmDestructiveActions = confirmCb.IsChecked == true;
                _pagePanel.Children.Add(confirmCb);
                break;
        }
    }

    private void RenderReplicationConfig()
    {
        AddTitle("Replication Configuration", "Enable this computer as a Replica server and manage authorized primary servers.");
        var r = _settings.Replication;

        var enableCb = new CheckBox { Content = "Enable this computer as a Replica server", IsChecked = r.RecoveryServerEnabled };
        enableCb.IsCheckedChanged += (_, _) =>
            _settings = _settings with { Replication = _settings.Replication with { RecoveryServerEnabled = enableCb.IsChecked == true } };
        _pagePanel.Children.Add(enableCb);

        var httpCb = new CheckBox { Content = "Use Kerberos (HTTP)", IsChecked = r.KerberosHttpEnabled };
        httpCb.IsCheckedChanged += (_, _) =>
            _settings = _settings with { Replication = _settings.Replication with { KerberosHttpEnabled = httpCb.IsChecked == true } };
        _pagePanel.Children.Add(httpCb);
        AddU16Field("HTTP Port:", r.HttpPort, v => _settings = _settings with { Replication = _settings.Replication with { HttpPort = v } });

        var httpsCb = new CheckBox { Content = "Use certificate-based Authentication (HTTPS)", IsChecked = r.CertHttpsEnabled };
        httpsCb.IsCheckedChanged += (_, _) =>
            _settings = _settings with { Replication = _settings.Replication with { CertHttpsEnabled = httpsCb.IsChecked == true } };
        _pagePanel.Children.Add(httpsCb);
        AddU16Field("HTTPS Port:", r.HttpsPort, v => _settings = _settings with { Replication = _settings.Replication with { HttpsPort = v } });
        AddTextField("Certificate Thumbprint:", r.CertThumbprint, v => _settings = _settings with { Replication = _settings.Replication with { CertThumbprint = v } });

        var anyCb = new CheckBox { Content = "Allow replication from any authenticated server", IsChecked = r.AllowAnyAuthenticatedServer };
        anyCb.IsCheckedChanged += (_, _) =>
            _settings = _settings with { Replication = _settings.Replication with { AllowAnyAuthenticatedServer = anyCb.IsChecked == true } };
        _pagePanel.Children.Add(anyCb);
        AddTextField("Default storage location for Replica files:", r.DefaultStorageLocation, v =>
            _settings = _settings with { Replication = _settings.Replication with { DefaultStorageLocation = v } });

        _pagePanel.Children.Add(UiKit.MakeSectionHeading("Authorized Primary Servers"));
        foreach (var entry in _settings.ReplicationAuthEntries)
        {
            var rem = new Button { Content = "Remove" };
            rem.Classes.Add("danger");
            rem.Click += async (_, _) =>
            {
                await _controller.RunOnClientAsync(
                    _serverKey, "Removing authorization entry...", c => c.RemoveReplicationAuthEntryAsync(entry.AllowedPrimaryServer), "Removed entry.", false);
                await ReloadAsync();
            };
            var card = new Border
            {
                Child = new StackPanel
                {
                    Spacing = 3,
                    Children =
                    {
                        new TextBlock { Text = entry.AllowedPrimaryServer, FontWeight = FontWeight.DemiBold },
                        UiKit.MakeMuted($"Storage: {entry.StorageLocation}  •  Trust Group: {entry.TrustGroup}"),
                        rem,
                    },
                },
            };
            card.Classes.Add("card");
            _pagePanel.Children.Add(card);
        }

        var primBox = new TextBox { Watermark = "Primary server FQDN (e.g. hv01.corp.local)" };
        var storBox = new TextBox { Text = r.DefaultStorageLocation, Watermark = @"Replica storage path (e.g. C:\HyperV-Replica)" };
        var tgBox = new TextBox { Text = "DEFAULT", Watermark = "Trust group" };
        var addBtn = new Button { Content = "Add Authorized Server" };
        addBtn.Classes.Add("primary");
        addBtn.Click += async (_, _) =>
        {
            await _controller.RunOnClientAsync(
                _serverKey,
                "Adding authorization entry...",
                c => c.AddReplicationAuthEntryAsync(primBox.Text ?? "", storBox.Text ?? "", tgBox.Text ?? "DEFAULT"),
                "Added authorized primary server.",
                false);
            await ReloadAsync();
        };
        _pagePanel.Children.Add(primBox);
        _pagePanel.Children.Add(storBox);
        _pagePanel.Children.Add(tgBox);
        _pagePanel.Children.Add(addBtn);
    }

    private void AddTitle(string title, string subtitle)
    {
        _pagePanel.Children.Add(UiKit.MakeDialogTitle(title));
        _pagePanel.Children.Add(UiKit.MakeMuted(subtitle));
    }

    private void AddTextField(string label, string initial, Action<string> onChange)
    {
        _pagePanel.Children.Add(new TextBlock { Text = label });
        var tb = new TextBox { Text = initial };
        tb.TextChanged += (_, _) => onChange(tb.Text ?? "");
        _pagePanel.Children.Add(tb);
    }

    private void AddU32Field(string label, uint initial, Action<uint> onChange) =>
        AddTextField(label, initial.ToString(CultureInfo.InvariantCulture), text =>
        {
            if (uint.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var v))
            {
                onChange(v);
            }
        });

    private void AddU16Field(string label, ushort initial, Action<ushort> onChange) =>
        AddTextField(label, initial.ToString(CultureInfo.InvariantCulture), text =>
        {
            if (ushort.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var v))
            {
                onChange(v);
            }
        });
}
