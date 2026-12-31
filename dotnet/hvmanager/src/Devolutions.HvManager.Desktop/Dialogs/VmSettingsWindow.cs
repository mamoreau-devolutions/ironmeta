using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>2-pane Virtual Machine Settings dialog (Hardware + Management parity with Hyper-V Manager).</summary>
internal sealed class VmSettingsWindow : Window
{
    private enum Section
    {
        AddHardware,
        FirmwareOrBios,
        Security,
        Memory,
        Processor,
        Storage,
        NetworkAdapters,
        FibreChannel,
        ComPorts,
        NameAndNotes,
        IntegrationServices,
        Checkpoints,
        SmartPaging,
        AutoStart,
        AutoStop,
    }

    private readonly HvManagerController _controller;
    private readonly string _serverKey;
    private readonly StackPanel _navPanel = new() { Spacing = 2, Margin = new Thickness(8) };
    private readonly StackPanel _pagePanel = new() { Spacing = 10, Margin = new Thickness(18) };
    private VmFullConfig _cfg;
    private List<VirtualSwitchInfo> _switches;
    private Section _activeSection = Section.Memory;

    public static async Task OpenAsync(
        Window owner, HvManagerController controller, string serverKey, string vmId)
    {
        var data = await controller.QueryClientAsync(
            serverKey,
            "Loading virtual machine settings...",
            async client =>
            {
                var cfg = await client.LoadVmConfigAsync(vmId).ConfigureAwait(false);
                var sw = (await client.ListSwitchesAsync().ConfigureAwait(false)).ToList();
                return (cfg, sw);
            });
        if (data.cfg is null)
        {
            return;
        }

        var win = new VmSettingsWindow(controller, serverKey, data.cfg, data.sw ?? []);
        win.Show(owner);
    }

    private VmSettingsWindow(
        HvManagerController controller,
        string serverKey,
        VmFullConfig cfg,
        List<VirtualSwitchInfo> switches)
    {
        _controller = controller;
        _serverKey = serverKey;
        _cfg = cfg;
        _switches = switches;

        Title = $"Settings for {cfg.Name} on {serverKey}";
        Width = 900;
        Height = 650;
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

        var footerBar = new Border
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
        footerBar.Classes.Add("status-bar");
        DockPanel.SetDock(footerBar, Dock.Bottom);

        var navBorder = new Border { Child = new ScrollViewer { Content = _navPanel } };
        navBorder.Classes.Add("pane");
        var pageScroll = new ScrollViewer { Content = _pagePanel };

        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("235,*") };
        Grid.SetColumn(navBorder, 0);
        Grid.SetColumn(pageScroll, 1);
        grid.Children.Add(navBorder);
        grid.Children.Add(pageScroll);

        var root = new DockPanel();
        root.Children.Add(footerBar);
        root.Children.Add(grid);
        Content = root;

        RenderNav();
        RenderPage();
    }

    private Task SaveAsync() =>
        _controller.RunOnClientAsync(
            _serverKey,
            $"Saving settings for '{_cfg.Name}'...",
            c => c.SaveVmConfigAsync(_cfg),
            $"Saved settings for '{_cfg.Name}'.");

    private async Task ReloadAsync()
    {
        var updated = await _controller.QueryClientAsync(
            _serverKey,
            "Reloading VM settings...",
            async client =>
            {
                var cfg = await client.LoadVmConfigAsync(_cfg.VmId).ConfigureAwait(false);
                var sw = (await client.ListSwitchesAsync().ConfigureAwait(false)).ToList();
                return (cfg, sw);
            });
        if (updated.cfg is not null)
        {
            _cfg = updated.cfg;
            _switches = updated.sw ?? _switches;
            RenderNav();
            RenderPage();
        }
    }

    private void RenderNav()
    {
        _navPanel.Children.Clear();
        (string Group, (string Label, string Icon, Section Sec)[] Items)[] groups =
        [
            (
                "Hardware",
                [
                    ("Add Hardware", Icons.Plus, Section.AddHardware),
                    (_cfg.Generation == 2 ? "Firmware" : "BIOS", Icons.Settings, Section.FirmwareOrBios),
                    ("Security", Icons.Shield, Section.Security),
                    ("Memory", Icons.Memory, Section.Memory),
                    ("Processor & NUMA", Icons.Cpu, Section.Processor),
                    ("Storage / Drives", Icons.Disk, Section.Storage),
                    ("Network Adapters", Icons.Switch, Section.NetworkAdapters),
                    ("Fibre Channel", Icons.San, Section.FibreChannel),
                    ("COM Ports", Icons.Server, Section.ComPorts),
                ]
            ),
            (
                "Management",
                [
                    ("Name & Notes", Icons.Rename, Section.NameAndNotes),
                    ("Integration Services", Icons.Settings, Section.IntegrationServices),
                    ("Checkpoints", Icons.Checkpoint, Section.Checkpoints),
                    ("Smart Paging Location", Icons.Disk, Section.SmartPaging),
                    ("Automatic Start Action", Icons.Play, Section.AutoStart),
                    ("Automatic Stop Action", Icons.Power, Section.AutoStop),
                ]
            ),
        ];

        foreach (var (group, items) in groups)
        {
            _navPanel.Children.Add(UiKit.MakeSectionHeading(group));
            foreach (var (label, icon, sec) in items)
            {
                var isSel = sec == _activeSection;
                var btn = UiKit.MakeIconButton(
                    isSel ? "nav-item-selected" : "nav-item",
                    icon,
                    label,
                    isSel ? UiKit.Accent : null,
                    () =>
                    {
                        _activeSection = sec;
                        RenderNav();
                        RenderPage();
                    },
                    13);
                _navPanel.Children.Add(btn);
            }
        }
    }

    private void RenderPage()
    {
        _pagePanel.Children.Clear();
        switch (_activeSection)
        {
            case Section.AddHardware:
                RenderAddHardware();
                break;
            case Section.FirmwareOrBios:
                RenderFirmwareOrBios();
                break;
            case Section.Security:
                RenderSecurity();
                break;
            case Section.Memory:
                RenderMemory();
                break;
            case Section.Processor:
                RenderProcessor();
                break;
            case Section.Storage:
                RenderStorage();
                break;
            case Section.NetworkAdapters:
                RenderNetworkAdapters();
                break;
            case Section.FibreChannel:
                RenderFibreChannel();
                break;
            case Section.ComPorts:
                RenderComPorts();
                break;
            case Section.NameAndNotes:
                RenderNameAndNotes();
                break;
            case Section.IntegrationServices:
                RenderIntegrationServices();
                break;
            case Section.Checkpoints:
                RenderCheckpoints();
                break;
            case Section.SmartPaging:
                RenderSmartPaging();
                break;
            case Section.AutoStart:
                RenderAutoStart();
                break;
            case Section.AutoStop:
                RenderAutoStop();
                break;
        }
    }

    private void RenderAddHardware()
    {
        AddTitle("Add Hardware", "Attach network adapters, storage controllers, drives, or Fibre Channel adapters.");

        _pagePanel.Children.Add(UiKit.MakeSectionHeading("Networking"));
        var swCombo = new ComboBox();
        swCombo.Items.Add("Not connected");
        foreach (var sw in _switches)
        {
            swCombo.Items.Add(sw.Name);
        }

        swCombo.SelectedIndex = _switches.Count > 0 ? 1 : 0;
        _pagePanel.Children.Add(swCombo);

        var nicRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var addNic = new Button { Content = "Add Network Adapter" };
        addNic.Classes.Add("primary");
        addNic.Click += async (_, _) =>
        {
            var idx = swCombo.SelectedIndex;
            var swId = idx > 0 && idx - 1 < _switches.Count ? _switches[idx - 1].Id : null;
            await _controller.RunOnClientAsync(_serverKey, "Adding network adapter...", c => c.AddNetworkAdapterAsync(_cfg.VmId, swId), "Added network adapter.", false);
            await ReloadAsync();
        };
        nicRow.Children.Add(addNic);

        if (_cfg.Generation == 1)
        {
            var addLeg = new Button { Content = "Add Legacy Network Adapter (Gen 1)" };
            addLeg.Click += async (_, _) =>
            {
                var idx = swCombo.SelectedIndex;
                var swId = idx > 0 && idx - 1 < _switches.Count ? _switches[idx - 1].Id : null;
                await _controller.RunOnClientAsync(_serverKey, "Adding legacy adapter...", c => c.AddLegacyNetworkAdapterAsync(_cfg.VmId, swId), "Added legacy network adapter.", false);
                await ReloadAsync();
            };
            nicRow.Children.Add(addLeg);
        }

        _pagePanel.Children.Add(nicRow);

        _pagePanel.Children.Add(UiKit.MakeSectionHeading("Controllers & Fibre Channel"));
        var ctrlRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var addScsi = new Button { Content = "Add SCSI Controller" };
        addScsi.Click += async (_, _) =>
        {
            await _controller.RunOnClientAsync(_serverKey, "Adding SCSI controller...", c => c.AddScsiControllerAsync(_cfg.VmId), "Added SCSI controller.", false);
            await ReloadAsync();
        };
        var addFc = new Button { Content = "Add Fibre Channel Adapter" };
        addFc.Click += async (_, _) =>
        {
            await _controller.RunOnClientAsync(_serverKey, "Adding Fibre Channel adapter...", c => c.AddFcAdapterAsync(_cfg.VmId, null), "Added Fibre Channel adapter.", false);
            await ReloadAsync();
        };
        ctrlRow.Children.Add(addScsi);
        ctrlRow.Children.Add(addFc);
        _pagePanel.Children.Add(ctrlRow);

        if (_cfg.Controllers.Count > 0)
        {
            _pagePanel.Children.Add(UiKit.MakeSectionHeading("Attach Drive to Controller"));
            var ctrlCombo = new ComboBox();
            foreach (var c in _cfg.Controllers)
            {
                ctrlCombo.Items.Add(c.Name);
            }

            ctrlCombo.SelectedIndex = 0;
            var locBox = new TextBox { Text = "0", Watermark = "Slot location (e.g. 0, 1, 2)" };
            var mediaBox = new TextBox { Watermark = @"Optional VHDX / ISO path on host (e.g. C:\VMs\disk.vhdx)" };
            var drvBtns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
            var addHdd = new Button { Content = "Add Hard Drive" };
            addHdd.Classes.Add("primary");
            addHdd.Click += async (_, _) =>
            {
                var cIdx = Math.Clamp(ctrlCombo.SelectedIndex, 0, _cfg.Controllers.Count - 1);
                _ = uint.TryParse(locBox.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var loc);
                await _controller.RunOnClientAsync(
                    _serverKey,
                    "Adding hard drive...",
                    c => c.AddHardDriveAsync(_cfg.VmId, _cfg.Controllers[cIdx].Path, loc, mediaBox.Text),
                    "Added hard drive.",
                    false);
                await ReloadAsync();
            };
            var addDvd = new Button { Content = "Add DVD Drive" };
            addDvd.Click += async (_, _) =>
            {
                var cIdx = Math.Clamp(ctrlCombo.SelectedIndex, 0, _cfg.Controllers.Count - 1);
                _ = uint.TryParse(locBox.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var loc);
                await _controller.RunOnClientAsync(
                    _serverKey,
                    "Adding DVD drive...",
                    c => c.AddDvdDriveAsync(_cfg.VmId, _cfg.Controllers[cIdx].Path, loc, mediaBox.Text),
                    "Added DVD drive.",
                    false);
                await ReloadAsync();
            };
            drvBtns.Children.Add(addHdd);
            drvBtns.Children.Add(addDvd);

            _pagePanel.Children.Add(new TextBlock { Text = "Controller:" });
            _pagePanel.Children.Add(ctrlCombo);
            _pagePanel.Children.Add(new TextBlock { Text = "Location:" });
            _pagePanel.Children.Add(locBox);
            _pagePanel.Children.Add(new TextBlock { Text = "Disk or ISO file path (optional):" });
            _pagePanel.Children.Add(mediaBox);
            _pagePanel.Children.Add(drvBtns);
        }
    }

    private void RenderFirmwareOrBios()
    {
        AddTitle(
            _cfg.Generation == 2 ? "Firmware (UEFI)" : "BIOS",
            $"Generation {_cfg.Generation} • Configuration Version {_cfg.ConfigurationVersion}");

        if (_cfg.Generation == 1)
        {
            var numLock = new CheckBox { Content = "Enable Num Lock on startup", IsChecked = _cfg.BiosNumLock };
            numLock.IsCheckedChanged += (_, _) => _cfg = _cfg with { BiosNumLock = numLock.IsChecked == true };
            _pagePanel.Children.Add(numLock);

            _pagePanel.Children.Add(UiKit.MakeSectionHeading("Virtual Floppy Disk (.vfd)"));
            var vfdBox = new TextBox { Text = _cfg.FloppyPath, Watermark = @"C:\VMs\floppy.vfd (leave empty to eject)" };
            var vfdBtn = new Button { Content = "Apply Floppy Media" };
            vfdBtn.Click += async (_, _) =>
            {
                await _controller.RunOnClientAsync(
                    _serverKey, "Updating floppy media...", c => c.SetFloppyMediaAsync(_cfg.VmId, vfdBox.Text), "Updated floppy media.", false);
                await ReloadAsync();
            };
            _pagePanel.Children.Add(vfdBox);
            _pagePanel.Children.Add(vfdBtn);
        }

        _pagePanel.Children.Add(UiKit.MakeSectionHeading("Boot Order"));
        if (_cfg.BootOrder.Count == 0)
        {
            _pagePanel.Children.Add(UiKit.MakeMuted("No boot entries reported."));
            return;
        }

        for (var i = 0; i < _cfg.BootOrder.Count; i++)
        {
            var idx = i;
            var upBtn = new Button { Content = "▲", IsEnabled = idx > 0, Padding = new Thickness(6, 2) };
            upBtn.Click += (_, _) =>
            {
                (_cfg.BootOrder[idx - 1], _cfg.BootOrder[idx]) = (_cfg.BootOrder[idx], _cfg.BootOrder[idx - 1]);
                if (_cfg.BootSourcePaths.Count == _cfg.BootOrder.Count)
                {
                    (_cfg.BootSourcePaths[idx - 1], _cfg.BootSourcePaths[idx]) = (_cfg.BootSourcePaths[idx], _cfg.BootSourcePaths[idx - 1]);
                }

                RenderPage();
            };
            var dnBtn = new Button { Content = "▼", IsEnabled = idx < _cfg.BootOrder.Count - 1, Padding = new Thickness(6, 2) };
            dnBtn.Click += (_, _) =>
            {
                (_cfg.BootOrder[idx + 1], _cfg.BootOrder[idx]) = (_cfg.BootOrder[idx], _cfg.BootOrder[idx + 1]);
                if (_cfg.BootSourcePaths.Count == _cfg.BootOrder.Count)
                {
                    (_cfg.BootSourcePaths[idx + 1], _cfg.BootSourcePaths[idx]) = (_cfg.BootSourcePaths[idx], _cfg.BootSourcePaths[idx + 1]);
                }

                RenderPage();
            };

            var row = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Spacing = 8,
                Children =
                {
                    upBtn,
                    dnBtn,
                    new TextBlock { Text = $"{idx + 1}. {_cfg.BootOrder[idx]}", VerticalAlignment = VerticalAlignment.Center },
                },
            };
            _pagePanel.Children.Add(row);
        }
    }

    private void RenderSecurity()
    {
        AddTitle("Security", "Configure UEFI Secure Boot, virtual TPM (vTPM), and state/migration encryption.");
        if (_cfg.Generation != 2)
        {
            _pagePanel.Children.Add(UiKit.MakeMuted("Secure Boot and vTPM are available only on Generation 2 virtual machines."));
            return;
        }

        var sbCheck = new CheckBox { Content = "Enable Secure Boot", IsChecked = _cfg.Security.SecureBootEnabled };
        sbCheck.IsCheckedChanged += (_, _) =>
            _cfg = _cfg with { Security = _cfg.Security with { SecureBootEnabled = sbCheck.IsChecked == true } };
        _pagePanel.Children.Add(sbCheck);

        var tplCombo = new ComboBox();
        var selIdx = 0;
        for (var i = 0; i < SecureBootTemplates.All.Count; i++)
        {
            tplCombo.Items.Add(SecureBootTemplates.All[i].Label);
            if (SecureBootTemplates.All[i].Id.Equals(_cfg.Security.SecureBootTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                selIdx = i;
            }
        }

        tplCombo.SelectedIndex = selIdx;
        tplCombo.SelectionChanged += (_, _) =>
        {
            var idx = Math.Clamp(tplCombo.SelectedIndex, 0, SecureBootTemplates.All.Count - 1);
            _cfg = _cfg with { Security = _cfg.Security with { SecureBootTemplateId = SecureBootTemplates.All[idx].Id } };
        };
        _pagePanel.Children.Add(new TextBlock { Text = "Secure Boot Template:" });
        _pagePanel.Children.Add(tplCombo);

        var tpmCheck = new CheckBox { Content = "Enable Trusted Platform Module (vTPM)", IsChecked = _cfg.Security.TpmEnabled };
        tpmCheck.IsCheckedChanged += (_, _) =>
            _cfg = _cfg with { Security = _cfg.Security with { TpmEnabled = tpmCheck.IsChecked == true } };
        _pagePanel.Children.Add(tpmCheck);

        var encCheck = new CheckBox
        {
            Content = "Encrypt state and virtual machine migration traffic",
            IsChecked = _cfg.Security.EncryptStateAndMigration,
        };
        encCheck.IsCheckedChanged += (_, _) =>
            _cfg = _cfg with { Security = _cfg.Security with { EncryptStateAndMigration = encCheck.IsChecked == true } };
        _pagePanel.Children.Add(encCheck);

        var shieldCheck = new CheckBox { Content = "Enable Shielding", IsChecked = _cfg.Security.Shielded };
        shieldCheck.IsCheckedChanged += (_, _) =>
            _cfg = _cfg with { Security = _cfg.Security with { Shielded = shieldCheck.IsChecked == true } };
        _pagePanel.Children.Add(shieldCheck);
    }

    private void RenderMemory()
    {
        AddTitle("Memory", "Specify startup RAM, Dynamic Memory bounds, buffer percentage, and relative weight.");
        AddU64Field("Startup RAM (MB):", _cfg.Memory.StartupMb, v => _cfg = _cfg with { Memory = _cfg.Memory with { StartupMb = v } });

        var dynCheck = new CheckBox { Content = "Enable Dynamic Memory", IsChecked = _cfg.Memory.DynamicMemoryEnabled };
        dynCheck.IsCheckedChanged += (_, _) =>
            _cfg = _cfg with { Memory = _cfg.Memory with { DynamicMemoryEnabled = dynCheck.IsChecked == true } };
        _pagePanel.Children.Add(dynCheck);

        AddU64Field("Minimum RAM (MB):", _cfg.Memory.MinimumMb, v => _cfg = _cfg with { Memory = _cfg.Memory with { MinimumMb = v } });
        AddU64Field("Maximum RAM (MB):", _cfg.Memory.MaximumMb, v => _cfg = _cfg with { Memory = _cfg.Memory with { MaximumMb = v } });
        AddU32Field("Memory Buffer (%):", _cfg.Memory.BufferPercent, v => _cfg = _cfg with { Memory = _cfg.Memory with { BufferPercent = v } });
        AddU32Field("Memory Weight (0 - 10000):", _cfg.Memory.Weight, v => _cfg = _cfg with { Memory = _cfg.Memory with { Weight = v } });
    }

    private void RenderProcessor()
    {
        AddTitle("Processor & NUMA", "Configure virtual processors, resource control, compatibility, nested virtualization, and NUMA topology.");
        AddU32Field("Number of virtual processors:", _cfg.Processor.VirtualProcessors, v => _cfg = _cfg with { Processor = _cfg.Processor with { VirtualProcessors = Math.Max(1, v) } });
        AddU32Field("Virtual machine reserve (%):", _cfg.Processor.ReservePercent, v => _cfg = _cfg with { Processor = _cfg.Processor with { ReservePercent = Math.Min(100, v) } });
        AddU32Field("Virtual machine limit (%):", _cfg.Processor.LimitPercent, v => _cfg = _cfg with { Processor = _cfg.Processor with { LimitPercent = Math.Min(100, v) } });
        AddU32Field("Relative weight (0 - 10000):", _cfg.Processor.Weight, v => _cfg = _cfg with { Processor = _cfg.Processor with { Weight = v } });

        var compat = new CheckBox
        {
            Content = "Migrate to a physical computer with a different processor version",
            IsChecked = _cfg.Processor.CompatibilityForMigration,
        };
        compat.IsCheckedChanged += (_, _) => _cfg = _cfg with { Processor = _cfg.Processor with { CompatibilityForMigration = compat.IsChecked == true } };
        _pagePanel.Children.Add(compat);

        var cpuid = new CheckBox { Content = "Run an older operating system (Limit CPUID)", IsChecked = _cfg.Processor.LimitCpuid };
        cpuid.IsCheckedChanged += (_, _) => _cfg = _cfg with { Processor = _cfg.Processor with { LimitCpuid = cpuid.IsChecked == true } };
        _pagePanel.Children.Add(cpuid);

        var nested = new CheckBox
        {
            Content = "Expose hardware virtualization extensions (Nested Virtualization)",
            IsChecked = _cfg.Processor.ExposeVirtualizationExtensions,
        };
        nested.IsCheckedChanged += (_, _) => _cfg = _cfg with { Processor = _cfg.Processor with { ExposeVirtualizationExtensions = nested.IsChecked == true } };
        _pagePanel.Children.Add(nested);

        _pagePanel.Children.Add(UiKit.MakeSectionHeading("NUMA Topology"));
        AddU32Field("Hardware threads per core (0 = default):", _cfg.Processor.HwThreadsPerCore, v => _cfg = _cfg with { Processor = _cfg.Processor with { HwThreadsPerCore = v } });
        AddU32Field("Maximum processors per NUMA node:", _cfg.Processor.MaxProcessorsPerNumaNode, v => _cfg = _cfg with { Processor = _cfg.Processor with { MaxProcessorsPerNumaNode = v } });
        AddU64Field("Maximum memory per NUMA node (MB):", _cfg.Processor.MaxMemoryMbPerNumaNode, v => _cfg = _cfg with { Processor = _cfg.Processor with { MaxMemoryMbPerNumaNode = v } });
        AddU32Field("Maximum NUMA nodes per socket:", _cfg.Processor.MaxNumaNodesPerSocket, v => _cfg = _cfg with { Processor = _cfg.Processor with { MaxNumaNodesPerSocket = v } });
    }

    private void RenderStorage()
    {
        AddTitle("Storage Controllers & Drives", "Inspect and edit attached virtual hard disks, QoS IOPS limits, and DVD ISO media.");
        if (_cfg.Controllers.Count == 0)
        {
            _pagePanel.Children.Add(UiKit.MakeMuted("No storage controllers found."));
            return;
        }

        foreach (var ctrl in _cfg.Controllers)
        {
            _pagePanel.Children.Add(UiKit.MakeSectionHeading(ctrl.Name));
            if (ctrl.Drives.Count == 0)
            {
                _pagePanel.Children.Add(UiKit.MakeMuted("No drives attached to this controller."));
            }

            for (var dIdx = 0; dIdx < ctrl.Drives.Count; dIdx++)
            {
                var drv = ctrl.Drives[dIdx];
                var capturedCtrl = ctrl;
                var capturedIdx = dIdx;
                var cardStack = new StackPanel { Spacing = 6 };
                cardStack.Children.Add(new TextBlock
                {
                    Text = $"{drv.Kind.Label()} at Location {drv.ControllerLocation}",
                    FontWeight = FontWeight.DemiBold,
                });

                var pathBox = new TextBox
                {
                    Text = drv.HostResourcePath,
                    Watermark = drv.Kind == DriveKind.DvdDrive ? "Path to .iso image (empty = Eject)" : "Path to .vhdx/.vhd file",
                };
                cardStack.Children.Add(pathBox);

                if (drv.Kind == DriveKind.HardDrive)
                {
                    pathBox.TextChanged += (_, _) =>
                        capturedCtrl.Drives[capturedIdx] = capturedCtrl.Drives[capturedIdx] with { HostResourcePath = pathBox.Text ?? "" };

                    var minIops = new TextBox { Text = drv.IopsReservation.ToString(CultureInfo.InvariantCulture), Width = 120 };
                    var maxIops = new TextBox { Text = drv.IopsLimit.ToString(CultureInfo.InvariantCulture), Width = 120 };
                    minIops.TextChanged += (_, _) =>
                    {
                        if (ulong.TryParse(minIops.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var v))
                        {
                            capturedCtrl.Drives[capturedIdx] = capturedCtrl.Drives[capturedIdx] with { IopsReservation = v };
                        }
                    };
                    maxIops.TextChanged += (_, _) =>
                    {
                        if (ulong.TryParse(maxIops.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var v))
                        {
                            capturedCtrl.Drives[capturedIdx] = capturedCtrl.Drives[capturedIdx] with { IopsLimit = v };
                        }
                    };

                    cardStack.Children.Add(new StackPanel
                    {
                        Orientation = Orientation.Horizontal,
                        Spacing = 10,
                        Children =
                        {
                            new TextBlock { Text = "Min IOPS:", VerticalAlignment = VerticalAlignment.Center },
                            minIops,
                            new TextBlock { Text = "Max IOPS:", VerticalAlignment = VerticalAlignment.Center },
                            maxIops,
                        },
                    });
                }

                var btnRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
                if (drv.Kind == DriveKind.HardDrive)
                {
                    var newVhd = new Button { Content = "New..." };
                    newVhd.Click += (_, _) => StorageWizards.OpenNewVhd(this, _controller, _serverKey);
                    var editVhd = new Button { Content = "Edit..." };
                    editVhd.Click += (_, _) => StorageWizards.OpenEditVhd(this, _controller, _serverKey, pathBox.Text);
                    var inspectVhd = new Button { Content = "Inspect..." };
                    inspectVhd.Click += (_, _) => StorageWizards.OpenInspectVhd(this, _controller, _serverKey, pathBox.Text);
                    btnRow.Children.Add(newVhd);
                    btnRow.Children.Add(editVhd);
                    btnRow.Children.Add(inspectVhd);
                }
                else if (drv.Kind == DriveKind.DvdDrive)
                {
                    var applyIso = new Button { Content = "Mount / Eject ISO" };
                    applyIso.Classes.Add("primary");
                    applyIso.Click += async (_, _) =>
                    {
                        await _controller.RunOnClientAsync(
                            _serverKey, "Updating DVD media...", c => c.SetDvdMediaAsync(_cfg.VmId, drv.DrivePath, pathBox.Text), "Updated DVD media.", false);
                        await ReloadAsync();
                    };
                    btnRow.Children.Add(applyIso);
                }

                var removeBtn = new Button { Content = "Remove Drive" };
                removeBtn.Classes.Add("danger");
                removeBtn.Click += async (_, _) =>
                {
                    await _controller.RunOnClientAsync(
                        _serverKey, "Removing drive...", c => c.RemoveVmDeviceAsync(drv.DrivePath), "Removed drive.", false);
                    await ReloadAsync();
                };
                btnRow.Children.Add(removeBtn);
                cardStack.Children.Add(btnRow);

                var card = new Border { Child = cardStack };
                card.Classes.Add("card");
                _pagePanel.Children.Add(card);
            }
        }
    }

    private void RenderNetworkAdapters()
    {
        AddTitle("Network Adapters", "Configure virtual switches, MAC addresses, VLAN IDs, hardware acceleration, security, and bandwidth.");
        if (_cfg.NetworkAdapters.Count == 0)
        {
            _pagePanel.Children.Add(UiKit.MakeMuted("No network adapters attached. Use Add Hardware to attach one."));
            return;
        }

        for (var i = 0; i < _cfg.NetworkAdapters.Count; i++)
        {
            var nic = _cfg.NetworkAdapters[i];
            var nicIdx = i;

            var swCombo = new ComboBox();
            swCombo.Items.Add("Not connected");
            var selIdx = 0;
            for (var s = 0; s < _switches.Count; s++)
            {
                swCombo.Items.Add(_switches[s].Name);
                if (nic.SwitchId is not null && _switches[s].Id.Equals(nic.SwitchId, StringComparison.OrdinalIgnoreCase))
                {
                    selIdx = s + 1;
                }
            }

            swCombo.SelectedIndex = selIdx;
            var staticMac = new CheckBox { Content = "Static MAC Address", IsChecked = nic.StaticMacAddress };
            var macBox = new TextBox { Text = nic.MacAddress, Width = 180 };
            var vlanBox = new TextBox { Text = nic.VlanId?.ToString(CultureInfo.InvariantCulture) ?? "", Watermark = "None", Width = 90 };
            var spoof = new CheckBox { Content = "Enable MAC address spoofing", IsChecked = nic.MacSpoofingAllowed };
            var dhcp = new CheckBox { Content = "Enable DHCP guard", IsChecked = nic.DhcpGuard };
            var router = new CheckBox { Content = "Enable Router guard", IsChecked = nic.RouterGuard };
            var prot = new CheckBox { Content = "Protected network", IsChecked = nic.ProtectedNetwork };
            var team = new CheckBox { Content = "Enable NIC teaming", IsChecked = nic.NicTeamingAllowed };
            var vmq = new CheckBox { Content = "Enable VMQ", IsChecked = nic.VmqEnabled };
            var ipsec = new CheckBox { Content = "Enable IPsec task offloading", IsChecked = nic.IpsecOffloadEnabled };
            var sriov = new CheckBox { Content = "Enable SR-IOV", IsChecked = nic.SriovEnabled };
            var pmCombo = new ComboBox();
            pmCombo.Items.Add("None");
            pmCombo.Items.Add("Destination");
            pmCombo.Items.Add("Source");
            pmCombo.SelectedIndex = Math.Clamp((int)nic.PortMirroringMode, 0, 2);
            var minBw = new TextBox { Text = nic.MinBandwidthMbps.ToString(CultureInfo.InvariantCulture), Width = 90 };
            var maxBw = new TextBox { Text = nic.MaxBandwidthMbps.ToString(CultureInfo.InvariantCulture), Width = 90 };

            var applyBtn = new Button { Content = "Apply Adapter Settings" };
            applyBtn.Classes.Add("primary");
            applyBtn.Click += async (_, _) =>
            {
                var swIdx = swCombo.SelectedIndex;
                var newSwId = swIdx > 0 && swIdx - 1 < _switches.Count ? _switches[swIdx - 1].Id : null;
                ushort? vlan = ushort.TryParse((vlanBox.Text ?? "").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var parsedVlan)
                    ? parsedVlan
                    : null;
                _ = ulong.TryParse(minBw.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var minMbps);
                _ = ulong.TryParse(maxBw.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var maxMbps);

                var updated = _cfg.NetworkAdapters[nicIdx] with
                {
                    SwitchId = newSwId,
                    StaticMacAddress = staticMac.IsChecked == true,
                    MacAddress = macBox.Text ?? "",
                    VlanId = vlan,
                    MacSpoofingAllowed = spoof.IsChecked == true,
                    DhcpGuard = dhcp.IsChecked == true,
                    RouterGuard = router.IsChecked == true,
                    ProtectedNetwork = prot.IsChecked == true,
                    PortMirroringMode = (ushort)Math.Clamp(pmCombo.SelectedIndex, 0, 2),
                    NicTeamingAllowed = team.IsChecked == true,
                    VmqEnabled = vmq.IsChecked == true,
                    IpsecOffloadEnabled = ipsec.IsChecked == true,
                    SriovEnabled = sriov.IsChecked == true,
                    MinBandwidthMbps = minMbps,
                    MaxBandwidthMbps = maxMbps,
                };
                await _controller.RunOnClientAsync(
                    _serverKey, "Updating network adapter...", c => c.UpdateNetworkAdapterAsync(_cfg.VmId, updated), "Updated network adapter.", false);
                await ReloadAsync();
            };

            var removeBtn = new Button { Content = "Remove Adapter" };
            removeBtn.Classes.Add("danger");
            removeBtn.Click += async (_, _) =>
            {
                await _controller.RunOnClientAsync(
                    _serverKey, "Removing network adapter...", c => c.RemoveVmDeviceAsync(nic.SettingPath), "Removed network adapter.", false);
                await ReloadAsync();
            };

            var card = new Border
            {
                Child = new StackPanel
                {
                    Spacing = 6,
                    Children =
                    {
                        new TextBlock { Text = $"{nic.Name}{(nic.IsLegacy ? " (Legacy)" : "")}", FontWeight = FontWeight.DemiBold },
                        new TextBlock { Text = "Virtual Switch:" },
                        swCombo,
                        new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10, Children = { staticMac, macBox, new TextBlock { Text = "VLAN ID:", VerticalAlignment = VerticalAlignment.Center }, vlanBox } },
                        new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, Children = { spoof, dhcp, router } },
                        new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, Children = { prot, team } },
                        new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { new TextBlock { Text = "Port mirroring:", VerticalAlignment = VerticalAlignment.Center }, pmCombo } },
                        new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12, Children = { vmq, ipsec, sriov } },
                        new StackPanel
                        {
                            Orientation = Orientation.Horizontal,
                            Spacing = 10,
                            Children =
                            {
                                new TextBlock { Text = "Min Bandwidth (Mbps):", VerticalAlignment = VerticalAlignment.Center },
                                minBw,
                                new TextBlock { Text = "Max Bandwidth (Mbps):", VerticalAlignment = VerticalAlignment.Center },
                                maxBw,
                            },
                        },
                        new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Children = { applyBtn, removeBtn } },
                    },
                },
            };
            card.Classes.Add("card");
            _pagePanel.Children.Add(card);
        }
    }

    private void RenderFibreChannel()
    {
        AddTitle("Fibre Channel Adapters", "Synthetic Fibre Channel HBAs attached to this virtual machine.");
        if (_cfg.FcAdapters.Count == 0)
        {
            _pagePanel.Children.Add(UiKit.MakeMuted("No Fibre Channel adapters attached."));
            return;
        }

        foreach (var fc in _cfg.FcAdapters)
        {
            var rem = new Button { Content = "Remove" };
            rem.Classes.Add("danger");
            rem.Click += async (_, _) =>
            {
                await _controller.RunOnClientAsync(_serverKey, "Removing Fibre Channel adapter...", c => c.RemoveVmDeviceAsync(fc.Path), "Removed Fibre Channel adapter.", false);
                await ReloadAsync();
            };
            var card = new Border
            {
                Child = new StackPanel
                {
                    Spacing = 4,
                    Children =
                    {
                        new TextBlock { Text = fc.Name, FontWeight = FontWeight.DemiBold },
                        UiKit.MakeMuted($"SAN Pool: {fc.SanPoolId}  •  Primary WWNN/WWPN: {fc.PrimaryWwnn} / {fc.PrimaryWwpn}"),
                        rem,
                    },
                },
            };
            card.Classes.Add("card");
            _pagePanel.Children.Add(card);
        }
    }

    private void RenderComPorts()
    {
        AddTitle("COM Ports", "Configure named pipe paths for Generation 1 serial COM ports.");
        if (_cfg.ComPorts.Count == 0)
        {
            _pagePanel.Children.Add(UiKit.MakeMuted("No serial COM ports available on this virtual machine."));
            return;
        }

        for (var i = 0; i < _cfg.ComPorts.Count; i++)
        {
            var idx = i;
            var port = _cfg.ComPorts[idx];
            AddTextField($"{port.Name} named pipe (e.g. \\\\.\\pipe\\vm-com1):", port.PipePath, v =>
                _cfg.ComPorts[idx] = _cfg.ComPorts[idx] with { PipePath = v });
        }
    }

    private void RenderNameAndNotes()
    {
        AddTitle("Name & Notes", "Rename this virtual machine or update administrator notes.");
        AddTextField("Name:", _cfg.Name, v => _cfg = _cfg with { Name = v });
        var notesBox = new TextBox
        {
            Text = _cfg.Notes,
            AcceptsReturn = true,
            Height = 140,
            TextWrapping = TextWrapping.Wrap,
        };
        notesBox.TextChanged += (_, _) => _cfg = _cfg with { Notes = notesBox.Text ?? "" };
        _pagePanel.Children.Add(new TextBlock { Text = "Notes:" });
        _pagePanel.Children.Add(notesBox);
    }

    private void RenderIntegrationServices()
    {
        AddTitle("Integration Services", "Select which Hyper-V guest integration services are offered to this VM.");
        for (var i = 0; i < _cfg.IntegrationServices.Count; i++)
        {
            var idx = i;
            var item = _cfg.IntegrationServices[idx];
            var cb = new CheckBox { Content = item.DisplayName, IsChecked = item.Enabled };
            cb.IsCheckedChanged += (_, _) =>
                _cfg.IntegrationServices[idx] = _cfg.IntegrationServices[idx] with { Enabled = cb.IsChecked == true };
            _pagePanel.Children.Add(cb);
        }
    }

    private void RenderCheckpoints()
    {
        AddTitle("Checkpoints", "Configure Production/Standard checkpoint type, automatic checkpoints, and storage location.");
        CheckpointPolicy[] policies =
        [
            CheckpointPolicy.ProductionOrStandard,
            CheckpointPolicy.ProductionOnly,
            CheckpointPolicy.Standard,
            CheckpointPolicy.Disabled,
        ];
        var combo = new ComboBox();
        var selIdx = 0;
        for (var i = 0; i < policies.Length; i++)
        {
            combo.Items.Add(policies[i].Label());
            if (policies[i] == _cfg.CheckpointPolicy)
            {
                selIdx = i;
            }
        }

        combo.SelectedIndex = selIdx;
        combo.SelectionChanged += (_, _) =>
        {
            var idx = Math.Clamp(combo.SelectedIndex, 0, policies.Length - 1);
            _cfg = _cfg with { CheckpointPolicy = policies[idx] };
        };
        _pagePanel.Children.Add(new TextBlock { Text = "Checkpoint type:" });
        _pagePanel.Children.Add(combo);

        var autoCb = new CheckBox { Content = "Use automatic checkpoints", IsChecked = _cfg.AutomaticCheckpointsEnabled };
        autoCb.IsCheckedChanged += (_, _) => _cfg = _cfg with { AutomaticCheckpointsEnabled = autoCb.IsChecked == true };
        _pagePanel.Children.Add(autoCb);

        AddTextField("Checkpoint file location:", _cfg.CheckpointFileLocation, v => _cfg = _cfg with { CheckpointFileLocation = v });
    }

    private void RenderSmartPaging()
    {
        AddTitle("Smart Paging File Location", "Specify the folder where Hyper-V stores Smart Paging files if memory is constrained on restart.");
        AddTextField("Smart Paging file location:", _cfg.SmartPagingFileLocation, v => _cfg = _cfg with { SmartPagingFileLocation = v });
    }

    private void RenderAutoStart()
    {
        AddTitle("Automatic Start Action", "Choose what this VM should do when the physical Hyper-V host starts.");
        AutoStartAction[] actions = [AutoStartAction.Nothing, AutoStartAction.StartIfRunning, AutoStartAction.AlwaysStart];
        var combo = new ComboBox();
        var selIdx = 1;
        for (var i = 0; i < actions.Length; i++)
        {
            combo.Items.Add(actions[i].Label());
            if (actions[i] == _cfg.AutoStartAction)
            {
                selIdx = i;
            }
        }

        combo.SelectedIndex = selIdx;
        combo.SelectionChanged += (_, _) =>
        {
            var idx = Math.Clamp(combo.SelectedIndex, 0, actions.Length - 1);
            _cfg = _cfg with { AutoStartAction = actions[idx] };
        };
        _pagePanel.Children.Add(combo);
        AddU32Field("Startup delay (seconds):", _cfg.AutoStartDelaySecs, v => _cfg = _cfg with { AutoStartDelaySecs = v });
    }

    private void RenderAutoStop()
    {
        AddTitle("Automatic Stop Action", "Choose what this VM should do when the physical Hyper-V host shuts down.");
        AutoStopAction[] actions = [AutoStopAction.Save, AutoStopAction.TurnOff, AutoStopAction.ShutDown];
        var combo = new ComboBox();
        var selIdx = 0;
        for (var i = 0; i < actions.Length; i++)
        {
            combo.Items.Add(actions[i].Label());
            if (actions[i] == _cfg.AutoStopAction)
            {
                selIdx = i;
            }
        }

        combo.SelectedIndex = selIdx;
        combo.SelectionChanged += (_, _) =>
        {
            var idx = Math.Clamp(combo.SelectedIndex, 0, actions.Length - 1);
            _cfg = _cfg with { AutoStopAction = actions[idx] };
        };
        _pagePanel.Children.Add(combo);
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

    private void AddU64Field(string label, ulong initial, Action<ulong> onChange) =>
        AddTextField(label, initial.ToString(CultureInfo.InvariantCulture), text =>
        {
            if (ulong.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var v))
            {
                onChange(v);
            }
        });
}
