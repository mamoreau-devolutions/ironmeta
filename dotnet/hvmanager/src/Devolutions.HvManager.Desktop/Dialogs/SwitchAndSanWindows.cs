using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>Virtual Switch Manager dialog (New/Existing/Modify/Delete + Extensions + MAC Address Range).</summary>
internal sealed class SwitchManagerWindow : Window
{
    private readonly HvManagerController _controller;
    private readonly string _serverKey;
    private readonly StackPanel _leftPanel = new() { Spacing = 3, Margin = new Thickness(8) };
    private readonly StackPanel _rightPanel = new() { Spacing = 10, Margin = new Thickness(18) };

    private List<VirtualSwitchInfo> _switches;
    private readonly List<PhysicalNetworkAdapter> _physical;
    private string _minMac;
    private string _maxMac;
    private string _selectedMode = "__new__";
    private List<VirtualSwitchExtensionInfo> _extensions = [];

    public static async Task OpenAsync(Window owner, HvManagerController controller, string serverKey)
    {
        var data = await controller.QueryClientAsync(
            serverKey,
            "Loading Virtual Switches...",
            async client =>
            {
                var sw = (await client.ListSwitchesAsync().ConfigureAwait(false)).ToList();
                var phys = (await client.ListPhysicalAdaptersAsync().ConfigureAwait(false)).ToList();
                var hs = await client.GetHostSettingsAsync().ConfigureAwait(false);
                return (sw, phys, hs.MinMacAddress, hs.MaxMacAddress);
            });
        if (data.sw is null)
        {
            return;
        }

        var win = new SwitchManagerWindow(controller, serverKey, data.sw, data.phys ?? [], data.MinMacAddress ?? "", data.MaxMacAddress ?? "");
        win.Show(owner);
    }

    private SwitchManagerWindow(
        HvManagerController controller,
        string serverKey,
        List<VirtualSwitchInfo> switches,
        List<PhysicalNetworkAdapter> physical,
        string minMac,
        string maxMac)
    {
        _controller = controller;
        _serverKey = serverKey;
        _switches = switches;
        _physical = physical;
        _minMac = minMac;
        _maxMac = maxMac;

        Title = $"Virtual Switch Manager for {serverKey}";
        Width = 830;
        Height = 570;
        Icons.ApplyAppIcon(this);

        var closeBtn = new Button { Content = "Close" };
        closeBtn.Classes.Add("primary");
        closeBtn.Click += (_, _) => Close();
        var footer = new Border
        {
            Child = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Thickness(10),
                Children = { closeBtn },
            },
        };
        footer.Classes.Add("status-bar");
        DockPanel.SetDock(footer, Dock.Bottom);

        var leftBorder = new Border { Child = new ScrollViewer { Content = _leftPanel } };
        leftBorder.Classes.Add("pane");
        var rightScroll = new ScrollViewer { Content = _rightPanel };

        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("255,*") };
        Grid.SetColumn(leftBorder, 0);
        Grid.SetColumn(rightScroll, 1);
        grid.Children.Add(leftBorder);
        grid.Children.Add(rightScroll);

        var root = new DockPanel();
        root.Children.Add(footer);
        root.Children.Add(grid);
        Content = root;

        RenderLeft();
        RenderRight();
    }

    private async Task ReloadAsync()
    {
        var data = await _controller.QueryClientAsync(
            _serverKey,
            "Reloading Virtual Switches...",
            async client =>
            {
                var sw = (await client.ListSwitchesAsync().ConfigureAwait(false)).ToList();
                var hs = await client.GetHostSettingsAsync().ConfigureAwait(false);
                return (sw, hs.MinMacAddress, hs.MaxMacAddress);
            });
        if (data.sw is not null)
        {
            _switches = data.sw;
            _minMac = data.MinMacAddress ?? _minMac;
            _maxMac = data.MaxMacAddress ?? _maxMac;
            RenderLeft();
            RenderRight();
        }
    }

    private void RenderLeft()
    {
        _leftPanel.Children.Clear();
        _leftPanel.Children.Add(UiKit.MakeIconButton(
            _selectedMode == "__new__" ? "nav-item-selected" : "nav-item",
            Icons.Plus,
            "New virtual network switch",
            UiKit.Accent,
            () =>
            {
                _selectedMode = "__new__";
                RenderLeft();
                RenderRight();
            },
            13));

        _leftPanel.Children.Add(UiKit.MakeSectionHeading("Virtual Switches"));
        foreach (var sw in _switches)
        {
            var id = sw.Id;
            var isSel = _selectedMode == id;
            _leftPanel.Children.Add(UiKit.MakeIconButton(
                isSel ? "nav-item-selected" : "nav-item",
                Icons.Switch,
                $"{sw.Name} ({sw.SwitchType.Label()})",
                isSel ? UiKit.Accent : null,
                async () =>
                {
                    _selectedMode = id;
                    _extensions = [];
                    RenderLeft();
                    RenderRight();
                    var exts = await _controller.QueryClientAsync(_serverKey, "Loading switch extensions...", c => c.ListSwitchExtensionsAsync(id));
                    if (exts is not null && _selectedMode == id)
                    {
                        _extensions = [.. exts];
                        RenderRight();
                    }
                },
                13));
        }

        _leftPanel.Children.Add(UiKit.MakeSectionHeading("Global Network Settings"));
        _leftPanel.Children.Add(UiKit.MakeIconButton(
            _selectedMode == "__mac__" ? "nav-item-selected" : "nav-item",
            Icons.Settings,
            "MAC Address Range",
            _selectedMode == "__mac__" ? UiKit.Accent : null,
            () =>
            {
                _selectedMode = "__mac__";
                RenderLeft();
                RenderRight();
            },
            13));
    }

    private void RenderRight()
    {
        _rightPanel.Children.Clear();
        if (_selectedMode == "__new__")
        {
            RenderNewSwitchForm();
        }
        else if (_selectedMode == "__mac__")
        {
            RenderMacRangeForm();
        }
        else if (_switches.FirstOrDefault(s => s.Id == _selectedMode) is { } sw)
        {
            RenderExistingSwitch(sw);
        }
    }

    private void RenderNewSwitchForm()
    {
        _rightPanel.Children.Add(UiKit.MakeDialogTitle("Create Virtual Switch"));
        var nameBox = new TextBox { Watermark = "New Virtual Switch" };
        var notesBox = new TextBox();
        var typeCombo = new ComboBox();
        VirtualSwitchType[] types = [VirtualSwitchType.External, VirtualSwitchType.Internal, VirtualSwitchType.Private];
        foreach (var t in types)
        {
            typeCombo.Items.Add(t.Label());
        }

        typeCombo.SelectedIndex = 1;

        var nicCombo = new ComboBox();
        foreach (var nic in _physical)
        {
            nicCombo.Items.Add(nic.Name);
        }

        if (_physical.Count > 0)
        {
            nicCombo.SelectedIndex = 0;
        }

        var mgmtCb = new CheckBox { Content = "Allow management operating system to share this network adapter", IsChecked = true };
        var iovCb = new CheckBox { Content = "Enable single-root I/O virtualization (SR-IOV)", IsChecked = false };

        var createBtn = new Button { Content = "Create Virtual Switch", HorizontalAlignment = HorizontalAlignment.Left };
        createBtn.Classes.Add("primary");
        createBtn.Click += async (_, _) =>
        {
            var name = (nameBox.Text ?? "").Trim();
            if (name.Length == 0)
            {
                return;
            }

            var swType = types[Math.Clamp(typeCombo.SelectedIndex, 0, types.Length - 1)];
            string? extPath = swType == VirtualSwitchType.External && nicCombo.SelectedIndex >= 0 && nicCombo.SelectedIndex < _physical.Count
                ? _physical[nicCombo.SelectedIndex].Path
                : null;
            await _controller.RunOnClientAsync(
                _serverKey,
                $"Creating virtual switch '{name}'...",
                c => c.CreateSwitchAsync(new NewSwitchSpec
                {
                    Name = name,
                    Notes = notesBox.Text ?? "",
                    SwitchType = swType,
                    ExternalAdapterPath = extPath,
                    AllowManagementOs = mgmtCb.IsChecked == true,
                    IovPreferred = iovCb.IsChecked == true,
                }),
                $"Created virtual switch '{name}'.");
            await ReloadAsync();
        };

        _rightPanel.Children.Add(new TextBlock { Text = "Name:" });
        _rightPanel.Children.Add(nameBox);
        _rightPanel.Children.Add(new TextBlock { Text = "Notes:" });
        _rightPanel.Children.Add(notesBox);
        _rightPanel.Children.Add(new TextBlock { Text = "Connection type:" });
        _rightPanel.Children.Add(typeCombo);
        _rightPanel.Children.Add(new TextBlock { Text = "External network adapter (for External switches):" });
        _rightPanel.Children.Add(nicCombo);
        _rightPanel.Children.Add(mgmtCb);
        _rightPanel.Children.Add(iovCb);
        _rightPanel.Children.Add(createBtn);
    }

    private void RenderExistingSwitch(VirtualSwitchInfo sw)
    {
        _rightPanel.Children.Add(UiKit.MakeDialogTitle(sw.Name));
        var nameBox = new TextBox { Text = sw.Name };
        var notesBox = new TextBox { Text = sw.Notes };

        var saveBtn = new Button { Content = "Save Changes" };
        saveBtn.Classes.Add("primary");
        saveBtn.Click += async (_, _) =>
        {
            await _controller.RunOnClientAsync(
                _serverKey, "Updating virtual switch...", c => c.ModifySwitchAsync(sw.Id, nameBox.Text ?? "", notesBox.Text ?? ""), "Updated virtual switch.");
            await ReloadAsync();
        };

        var delBtn = new Button { Content = "Remove Switch" };
        delBtn.Classes.Add("danger");
        delBtn.Click += async (_, _) =>
        {
            await _controller.RunOnClientAsync(
                _serverKey, $"Removing '{sw.Name}'...", c => c.DeleteSwitchAsync(sw.Path), $"Removed virtual switch '{sw.Name}'.");
            _selectedMode = "__new__";
            await ReloadAsync();
        };

        _rightPanel.Children.Add(new TextBlock { Text = "Name:" });
        _rightPanel.Children.Add(nameBox);
        _rightPanel.Children.Add(new TextBlock { Text = "Notes:" });
        _rightPanel.Children.Add(notesBox);
        _rightPanel.Children.Add(UiKit.MakeKeyValueRow("Connection type:", sw.SwitchType.Label()));
        _rightPanel.Children.Add(UiKit.MakeKeyValueRow("External adapter:", sw.ExternalAdapterName ?? "—"));
        _rightPanel.Children.Add(UiKit.MakeKeyValueRow("SR-IOV preferred:", sw.IovPreferred ? "Yes" : "No"));
        _rightPanel.Children.Add(new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { saveBtn, delBtn } });

        _rightPanel.Children.Add(UiKit.MakeSectionHeading("Switch Extensions"));
        if (_extensions.Count == 0)
        {
            _rightPanel.Children.Add(UiKit.MakeMuted("No switch extensions reported."));
        }
        else
        {
            foreach (var ext in _extensions)
            {
                var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
                var toggle = new Button { Content = ext.Enabled ? "Disable" : "Enable" };
                var ep = ext.Path;
                var nextEnabled = !ext.Enabled;
                toggle.Click += async (_, _) =>
                {
                    await _controller.RunOnClientAsync(
                        _serverKey,
                        nextEnabled ? "Enabling switch extension..." : "Disabling switch extension...",
                        c => c.SetSwitchExtensionEnabledAsync(ep, nextEnabled),
                        "Switch extension state updated.",
                        false);
                    _extensions = [.. await _controller.QueryClientAsync(_serverKey, "Reloading extensions...", c => c.ListSwitchExtensionsAsync(sw.Id)) ?? []];
                    RenderRight();
                };
                row.Children.Add(toggle);
                row.Children.Add(new TextBlock
                {
                    Text = $"{ext.Name} ({ext.ExtensionType}) — {(ext.Enabled ? "Enabled" : "Disabled")} • {ext.Vendor} {ext.Version}",
                    VerticalAlignment = VerticalAlignment.Center,
                    TextWrapping = TextWrapping.Wrap,
                });
                _rightPanel.Children.Add(row);
            }
        }
    }

    private void RenderMacRangeForm()
    {
        _rightPanel.Children.Add(UiKit.MakeDialogTitle("MAC Address Range"));
        _rightPanel.Children.Add(UiKit.MakeMuted("Define the pool of dynamic MAC addresses Hyper-V assigns to virtual network adapters."));
        var minBox = new TextBox { Text = _minMac };
        var maxBox = new TextBox { Text = _maxMac };
        var saveBtn = new Button { Content = "Save MAC Range", HorizontalAlignment = HorizontalAlignment.Left };
        saveBtn.Classes.Add("primary");
        saveBtn.Click += async (_, _) =>
        {
            await _controller.RunOnClientAsync(
                _serverKey, "Saving MAC address range...", c => c.SaveMacAddressRangeAsync(minBox.Text ?? "", maxBox.Text ?? ""), "Saved MAC address range.");
            await ReloadAsync();
        };
        _rightPanel.Children.Add(new TextBlock { Text = "Minimum MAC Address:" });
        _rightPanel.Children.Add(minBox);
        _rightPanel.Children.Add(new TextBlock { Text = "Maximum MAC Address:" });
        _rightPanel.Children.Add(maxBox);
        _rightPanel.Children.Add(saveBtn);
    }
}

/// <summary>Virtual SAN Manager dialog (Fibre Channel SANs, physical HBAs, global WWN pool).</summary>
internal sealed class SanManagerWindow : Window
{
    private readonly HvManagerController _controller;
    private readonly string _serverKey;
    private readonly StackPanel _leftPanel = new() { Spacing = 3, Margin = new Thickness(8) };
    private readonly StackPanel _rightPanel = new() { Spacing = 10, Margin = new Thickness(18) };
    private List<VirtualSanInfo> _sans;
    private readonly List<HostHbaPort> _hbas;
    private string _wwnn;
    private string _minWwpn;
    private string _maxWwpn;
    private string _selectedMode = "__new__";

    public static async Task OpenAsync(Window owner, HvManagerController controller, string serverKey)
    {
        var data = await controller.QueryClientAsync(
            serverKey,
            "Loading Virtual SANs...",
            async client =>
            {
                var sans = (await client.ListVirtualSansAsync().ConfigureAwait(false)).ToList();
                var hbas = (await client.ListHostHbaPortsAsync().ConfigureAwait(false)).ToList();
                var hs = await client.GetHostSettingsAsync().ConfigureAwait(false);
                return (sans, hbas, hs.CurrentWwnnAddress, hs.MinWwpnAddress, hs.MaxWwpnAddress);
            });
        if (data.sans is null)
        {
            return;
        }

        var win = new SanManagerWindow(controller, serverKey, data.sans, data.hbas ?? [], data.CurrentWwnnAddress ?? "", data.MinWwpnAddress ?? "", data.MaxWwpnAddress ?? "");
        win.Show(owner);
    }

    private SanManagerWindow(
        HvManagerController controller,
        string serverKey,
        List<VirtualSanInfo> sans,
        List<HostHbaPort> hbas,
        string wwnn,
        string minWwpn,
        string maxWwpn)
    {
        _controller = controller;
        _serverKey = serverKey;
        _sans = sans;
        _hbas = hbas;
        _wwnn = wwnn;
        _minWwpn = minWwpn;
        _maxWwpn = maxWwpn;

        Title = $"Virtual SAN Manager for {serverKey}";
        Width = 800;
        Height = 530;
        Icons.ApplyAppIcon(this);

        var closeBtn = new Button { Content = "Close" };
        closeBtn.Classes.Add("primary");
        closeBtn.Click += (_, _) => Close();
        var footer = new Border
        {
            Child = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Thickness(10),
                Children = { closeBtn },
            },
        };
        footer.Classes.Add("status-bar");
        DockPanel.SetDock(footer, Dock.Bottom);

        var leftBorder = new Border { Child = new ScrollViewer { Content = _leftPanel } };
        leftBorder.Classes.Add("pane");
        var rightScroll = new ScrollViewer { Content = _rightPanel };

        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("245,*") };
        Grid.SetColumn(leftBorder, 0);
        Grid.SetColumn(rightScroll, 1);
        grid.Children.Add(leftBorder);
        grid.Children.Add(rightScroll);

        var root = new DockPanel();
        root.Children.Add(footer);
        root.Children.Add(grid);
        Content = root;

        RenderLeft();
        RenderRight();
    }

    private async Task ReloadAsync()
    {
        var data = await _controller.QueryClientAsync(
            _serverKey,
            "Reloading Virtual SANs...",
            async client =>
            {
                var sans = (await client.ListVirtualSansAsync().ConfigureAwait(false)).ToList();
                var hs = await client.GetHostSettingsAsync().ConfigureAwait(false);
                return (sans, hs.CurrentWwnnAddress, hs.MinWwpnAddress, hs.MaxWwpnAddress);
            });
        if (data.sans is not null)
        {
            _sans = data.sans;
            _wwnn = data.CurrentWwnnAddress ?? _wwnn;
            _minWwpn = data.MinWwpnAddress ?? _minWwpn;
            _maxWwpn = data.MaxWwpnAddress ?? _maxWwpn;
            RenderLeft();
            RenderRight();
        }
    }

    private void RenderLeft()
    {
        _leftPanel.Children.Clear();
        _leftPanel.Children.Add(UiKit.MakeIconButton(
            _selectedMode == "__new__" ? "nav-item-selected" : "nav-item",
            Icons.Plus,
            "New Fibre Channel SAN",
            UiKit.Accent,
            () => { _selectedMode = "__new__"; RenderLeft(); RenderRight(); },
            13));

        _leftPanel.Children.Add(UiKit.MakeSectionHeading("Virtual Fibre Channel SANs"));
        foreach (var san in _sans)
        {
            var id = san.Id;
            _leftPanel.Children.Add(UiKit.MakeIconButton(
                _selectedMode == id ? "nav-item-selected" : "nav-item",
                Icons.San,
                san.Name,
                _selectedMode == id ? UiKit.Accent : null,
                () => { _selectedMode = id; RenderLeft(); RenderRight(); },
                13));
        }

        _leftPanel.Children.Add(UiKit.MakeSectionHeading("Global Fibre Channel Settings"));
        _leftPanel.Children.Add(UiKit.MakeIconButton(
            _selectedMode == "__wwn__" ? "nav-item-selected" : "nav-item",
            Icons.Settings,
            "World Wide Names",
            _selectedMode == "__wwn__" ? UiKit.Accent : null,
            () => { _selectedMode = "__wwn__"; RenderLeft(); RenderRight(); },
            13));
    }

    private void RenderRight()
    {
        _rightPanel.Children.Clear();
        if (_selectedMode == "__new__")
        {
            _rightPanel.Children.Add(UiKit.MakeDialogTitle("New Fibre Channel SAN"));
            var nameBox = new TextBox { Watermark = "New Virtual SAN" };
            var notesBox = new TextBox();
            var hbaChecks = new List<(string Path, CheckBox Cb)>();
            _rightPanel.Children.Add(new TextBlock { Text = "Name:" });
            _rightPanel.Children.Add(nameBox);
            _rightPanel.Children.Add(new TextBlock { Text = "Notes:" });
            _rightPanel.Children.Add(notesBox);
            _rightPanel.Children.Add(UiKit.MakeSectionHeading("Physical Fibre Channel HBAs"));
            if (_hbas.Count == 0)
            {
                _rightPanel.Children.Add(UiKit.MakeMuted("No physical Fibre Channel HBA ports detected on this host."));
            }
            else
            {
                foreach (var hba in _hbas)
                {
                    var cb = new CheckBox { Content = $"{hba.Name} (WWNN: {hba.Wwnn}, WWPN: {hba.Wwpn})" };
                    hbaChecks.Add((hba.Path, cb));
                    _rightPanel.Children.Add(cb);
                }
            }

            var createBtn = new Button { Content = "Create Virtual SAN", HorizontalAlignment = HorizontalAlignment.Left };
            createBtn.Classes.Add("primary");
            createBtn.Click += async (_, _) =>
            {
                var selectedPaths = hbaChecks.Where(x => x.Cb.IsChecked == true).Select(x => x.Path).ToList();
                await _controller.RunOnClientAsync(
                    _serverKey, "Creating Virtual SAN...", c => c.CreateVirtualSanAsync(nameBox.Text ?? "", notesBox.Text ?? "", selectedPaths), "Created Virtual SAN.");
                await ReloadAsync();
            };
            _rightPanel.Children.Add(createBtn);
        }
        else if (_selectedMode == "__wwn__")
        {
            _rightPanel.Children.Add(UiKit.MakeDialogTitle("World Wide Names"));
            var wwnnBox = new TextBox { Text = _wwnn };
            var minBox = new TextBox { Text = _minWwpn };
            var maxBox = new TextBox { Text = _maxWwpn };
            var saveBtn = new Button { Content = "Save WWN Range", HorizontalAlignment = HorizontalAlignment.Left };
            saveBtn.Classes.Add("primary");
            saveBtn.Click += async (_, _) =>
            {
                await _controller.RunOnClientAsync(
                    _serverKey, "Saving WWN range...", c => c.SaveFcWwnRangeAsync(wwnnBox.Text ?? "", minBox.Text ?? "", maxBox.Text ?? ""), "Saved WWN range.");
                await ReloadAsync();
            };
            _rightPanel.Children.Add(new TextBlock { Text = "World Wide Node Name (WWNN):" });
            _rightPanel.Children.Add(wwnnBox);
            _rightPanel.Children.Add(new TextBlock { Text = "Minimum WWPN:" });
            _rightPanel.Children.Add(minBox);
            _rightPanel.Children.Add(new TextBlock { Text = "Maximum WWPN:" });
            _rightPanel.Children.Add(maxBox);
            _rightPanel.Children.Add(saveBtn);
        }
        else if (_sans.FirstOrDefault(s => s.Id == _selectedMode) is { } san)
        {
            _rightPanel.Children.Add(UiKit.MakeDialogTitle(san.Name));
            _rightPanel.Children.Add(UiKit.MakeKeyValueRow("Pool ID:", san.Id));
            _rightPanel.Children.Add(UiKit.MakeKeyValueRow("Notes:", san.Notes));
            var delBtn = new Button { Content = "Delete Virtual SAN", HorizontalAlignment = HorizontalAlignment.Left };
            delBtn.Classes.Add("danger");
            delBtn.Click += async (_, _) =>
            {
                await _controller.RunOnClientAsync(_serverKey, $"Deleting '{san.Name}'...", c => c.DeleteVirtualSanAsync(san.Path), $"Deleted '{san.Name}'.");
                _selectedMode = "__new__";
                await ReloadAsync();
            };
            _rightPanel.Children.Add(delBtn);
        }
    }
}
