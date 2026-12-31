using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>VM lifecycle wizards: New VM, Export, Import, Move, Enable Replication, and Replication Health.</summary>
internal static class VmWizards
{
    public static void OpenNewVm(
        Window owner, HvManagerController controller, string serverKey, List<VirtualSwitchInfo> switches)
    {
        var win = new Window { Title = "New Virtual Machine Wizard", Width = 580, Height = 610 };
        Icons.ApplyAppIcon(win);

        var nameBox = new TextBox { Text = "New Virtual Machine" };
        var storeBox = new TextBox { Watermark = "Leave empty to use host default VM folder" };

        var genCombo = new ComboBox();
        genCombo.Items.Add("Generation 2 (UEFI, Secure Boot, SCSI boot — Recommended)");
        genCombo.Items.Add("Generation 1 (Legacy BIOS, IDE)");
        genCombo.SelectedIndex = 0;

        var memBox = new TextBox { Text = "2048" };
        var dynCheck = new CheckBox { Content = "Use Dynamic Memory for this virtual machine", IsChecked = true };

        var swCombo = new ComboBox();
        swCombo.Items.Add("Not connected");
        foreach (var sw in switches)
        {
            swCombo.Items.Add(sw.Name);
        }

        swCombo.SelectedIndex = switches.Count > 0 ? 1 : 0;

        var diskModeCombo = new ComboBox();
        diskModeCombo.Items.Add("Create a new virtual hard disk (.vhdx)");
        diskModeCombo.Items.Add("Use an existing virtual hard disk");
        diskModeCombo.Items.Add("Attach a virtual hard disk later");
        diskModeCombo.SelectedIndex = 0;

        var diskPathBox = new TextBox { Text = @"C:\Users\Public\Documents\Hyper-V\Virtual Hard Disks\New Virtual Machine.vhdx" };
        var diskSizeBox = new TextBox { Text = "64" };
        var isoBox = new TextBox { Watermark = @"Optional bootable ISO path on host (e.g. C:\ISOs\windows.iso)" };

        var createBtn = new Button { Content = "Finish" };
        createBtn.Classes.Add("primary");
        createBtn.Click += (_, _) =>
        {
            var name = (nameBox.Text ?? "").Trim();
            if (name.Length == 0)
            {
                return;
            }

            _ = ulong.TryParse((memBox.Text ?? "2048").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var memMb);
            _ = ulong.TryParse((diskSizeBox.Text ?? "64").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var sizeGb);
            var swIdx = swCombo.SelectedIndex;
            var swId = swIdx > 0 && swIdx - 1 < switches.Count ? switches[swIdx - 1].Id : null;

            NewVmDiskOption diskOpt = diskModeCombo.SelectedIndex switch
            {
                0 => new NewVmDiskOption.CreateNew((diskPathBox.Text ?? "").Trim(), Math.Max(1UL, sizeGb)),
                1 => new NewVmDiskOption.UseExisting((diskPathBox.Text ?? "").Trim()),
                _ => new NewVmDiskOption.AttachLater(),
            };

            var spec = new NewVmSpec
            {
                Name = name,
                StorePath = string.IsNullOrWhiteSpace(storeBox.Text) ? null : storeBox.Text.Trim(),
                Generation = genCombo.SelectedIndex == 1 ? (byte)1 : (byte)2,
                StartupMemoryMb = Math.Max(128UL, memMb),
                DynamicMemory = dynCheck.IsChecked == true,
                SwitchId = swId,
                DiskOption = diskOpt,
                InstallIsoPath = string.IsNullOrWhiteSpace(isoBox.Text) ? null : isoBox.Text.Trim(),
            };

            _ = controller.RunOnClientAsync(serverKey, $"Creating virtual machine '{name}'...", c => c.CreateVmAsync(spec), $"Created virtual machine '{name}'.");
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
            Children = { createBtn, cancelBtn },
        };
        DockPanel.SetDock(footer, Dock.Bottom);

        var form = new StackPanel
        {
            Spacing = 8,
            Children =
            {
                UiKit.MakeDialogTitle("New Virtual Machine"),
                new TextBlock { Text = "Name:" },
                nameBox,
                new TextBlock { Text = "Custom VM storage path (optional):" },
                storeBox,
                new TextBlock { Text = "Generation:" },
                genCombo,
                new TextBlock { Text = "Startup memory (MB):" },
                memBox,
                dynCheck,
                new TextBlock { Text = "Virtual Switch:" },
                swCombo,
                new TextBlock { Text = "Virtual Hard Disk:" },
                diskModeCombo,
                new TextBlock { Text = "Disk file path on host:" },
                diskPathBox,
                new TextBlock { Text = "New disk size (GB):" },
                diskSizeBox,
                new TextBlock { Text = "Install operating system from ISO (optional):" },
                isoBox,
            },
        };

        var root = new DockPanel { Margin = new Thickness(18) };
        root.Children.Add(footer);
        root.Children.Add(new ScrollViewer { Content = form });
        win.Content = root;
        win.Show(owner);
    }

    public static void OpenExportVm(Window owner, HvManagerController controller, string serverKey, string vmId, string vmName) =>
        CommonDialogs.OpenPrompt(
            owner,
            $"Export Virtual Machine - {vmName}",
            "Destination directory on Hyper-V host:",
            @"C:\HyperV-Exports",
            "Export",
            dest => _ = controller.RunOnClientAsync(
                serverKey, $"Exporting '{vmName}'...", c => c.ExportVmAsync(new ExportVmSpec(vmId, dest)), $"Exported '{vmName}' to {dest}.", false));

    public static void OpenImportVm(Window owner, HvManagerController controller, string serverKey)
    {
        var win = new Window { Title = "Import Virtual Machine Wizard", Width = 540, Height = 380 };
        Icons.ApplyAppIcon(win);

        var defBox = new TextBox { Watermark = @"C:\HyperV-Exports\MyVM\Virtual Machines\<GUID>.vmcx" };
        var snapBox = new TextBox { Watermark = "Optional snapshot folder path on host" };
        var typeCombo = new ComboBox();
        ImportVmType[] types = [ImportVmType.RegisterInPlace, ImportVmType.Restore, ImportVmType.CopyNewId];
        foreach (var t in types)
        {
            typeCombo.Items.Add(t.Label());
        }

        typeCombo.SelectedIndex = 0;

        var importBtn = new Button { Content = "Import" };
        importBtn.Classes.Add("primary");
        importBtn.Click += (_, _) =>
        {
            var spec = new ImportVmSpec(
                (defBox.Text ?? "").Trim(),
                (snapBox.Text ?? "").Trim(),
                types[Math.Clamp(typeCombo.SelectedIndex, 0, types.Length - 1)]);
            _ = controller.RunOnClientAsync(serverKey, "Importing virtual machine...", c => c.ImportVmAsync(spec), "Imported virtual machine.");
            win.Close();
        };

        var cancelBtn = new Button { Content = "Cancel" };
        cancelBtn.Click += (_, _) => win.Close();

        win.Content = new StackPanel
        {
            Margin = new Thickness(18),
            Spacing = 10,
            Children =
            {
                UiKit.MakeDialogTitle("Import Virtual Machine"),
                new TextBlock { Text = "VM definition file (.vmcx / .xml) on Hyper-V host:" },
                defBox,
                new TextBlock { Text = "Snapshot folder (optional):" },
                snapBox,
                new TextBlock { Text = "Import type:" },
                typeCombo,
                new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Spacing = 8,
                    Margin = new Thickness(0, 10, 0, 0),
                    Children = { importBtn, cancelBtn },
                },
            },
        };
        win.Show(owner);
    }

    public static void OpenMoveVm(Window owner, HvManagerController controller, string serverKey, string vmId, string vmName)
    {
        var win = new Window { Title = $"Move Virtual Machine - {vmName}", Width = 560, Height = 480 };
        Icons.ApplyAppIcon(win);

        var modeCombo = new ComboBox();
        modeCombo.Items.Add("Move the virtual machine to another Hyper-V host (Live Migration)");
        modeCombo.Items.Add("Move the virtual machine's storage on this host");
        modeCombo.SelectedIndex = 0;

        var hostBox = new TextBox { Watermark = "Destination Hyper-V server name or FQDN" };
        var incStorageCb = new CheckBox { Content = "Also move virtual machine storage to destination host", IsChecked = false };
        var rootFolderBox = new TextBox { Watermark = @"Destination storage folder (e.g. D:\HyperV\MyVM)" };
        var singleFolderCb = new CheckBox { Content = "Move all of the virtual machine's data to a single location", IsChecked = true };
        var vhdBox = new TextBox { Watermark = "Optional separate VHD folder" };
        var snapBox = new TextBox { Watermark = "Optional separate checkpoints folder" };

        var moveBtn = new Button { Content = "Finish" };
        moveBtn.Classes.Add("primary");
        moveBtn.Click += (_, _) =>
        {
            MoveVmSpec spec = modeCombo.SelectedIndex == 0
                ? new MoveVmSpec.MoveToHost(vmId, (hostBox.Text ?? "").Trim(), incStorageCb.IsChecked == true, (rootFolderBox.Text ?? "").Trim())
                : new MoveVmSpec.MoveStorage(vmId, (rootFolderBox.Text ?? "").Trim(), singleFolderCb.IsChecked == true, (vhdBox.Text ?? "").Trim(), (snapBox.Text ?? "").Trim(), "");

            _ = controller.RunOnClientAsync(serverKey, $"Moving '{vmName}'...", c => c.MoveVmAsync(spec), $"Moved '{vmName}'.");
            win.Close();
        };

        var cancelBtn = new Button { Content = "Cancel" };
        cancelBtn.Click += (_, _) => win.Close();

        win.Content = new StackPanel
        {
            Margin = new Thickness(18),
            Spacing = 9,
            Children =
            {
                UiKit.MakeDialogTitle($"Move '{vmName}'"),
                new TextBlock { Text = "Move type:" },
                modeCombo,
                new TextBlock { Text = "Destination Hyper-V server (Move to Host):" },
                hostBox,
                incStorageCb,
                new TextBlock { Text = "Destination storage folder:" },
                rootFolderBox,
                singleFolderCb,
                vhdBox,
                snapBox,
                new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Spacing = 8,
                    Margin = new Thickness(0, 10, 0, 0),
                    Children = { moveBtn, cancelBtn },
                },
            },
        };
        win.Show(owner);
    }

    public static void OpenEnableReplication(
        Window owner, HvManagerController controller, string serverKey, string vmId, string vmName)
    {
        var win = new Window { Title = $"Enable Replication for {vmName}", Width = 540, Height = 530 };
        Icons.ApplyAppIcon(win);

        var replicaBox = new TextBox { Watermark = "Replica server FQDN (e.g. hv02.corp.local)" };
        var portBox = new TextBox { Text = "80" };
        var authCombo = new ComboBox();
        authCombo.Items.Add("Kerberos authentication (HTTP)");
        authCombo.Items.Add("Certificate-based authentication (HTTPS)");
        authCombo.SelectedIndex = 0;

        var certBox = new TextBox { Watermark = "Certificate thumbprint (HTTPS only)" };
        var compCb = new CheckBox { Content = "Compress the data transmitted over the network", IsChecked = true };

        var freqCombo = new ComboBox();
        ushort[] freqs = [30, 300, 900];
        freqCombo.Items.Add("30 seconds");
        freqCombo.Items.Add("5 minutes (Default)");
        freqCombo.Items.Add("15 minutes");
        freqCombo.SelectedIndex = 1;

        var historyBox = new TextBox { Text = "0" };
        var vssBox = new TextBox { Text = "0" };
        var startCb = new CheckBox { Content = "Start initial replication immediately over the network", IsChecked = true };

        var finishBtn = new Button { Content = "Finish" };
        finishBtn.Classes.Add("primary");
        finishBtn.Click += (_, _) =>
        {
            _ = ushort.TryParse(portBox.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var port);
            _ = ushort.TryParse(historyBox.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var hist);
            _ = ushort.TryParse(vssBox.Text, NumberStyles.None, CultureInfo.InvariantCulture, out var vss);
            var spec = new EnableReplicationSpec
            {
                VmId = vmId,
                ReplicaServer = (replicaBox.Text ?? "").Trim(),
                ReplicaPort = port > 0 ? port : (ushort)80,
                AuthType = authCombo.SelectedIndex == 1 ? (ushort)2 : (ushort)1,
                CertThumbprint = (certBox.Text ?? "").Trim(),
                CompressionEnabled = compCb.IsChecked == true,
                FrequencySeconds = freqs[Math.Clamp(freqCombo.SelectedIndex, 0, freqs.Length - 1)],
                RecoveryHistory = hist,
                AppConsistentIntervalHours = vss,
                StartImmediately = startCb.IsChecked == true,
            };
            _ = controller.RunOnClientAsync(serverKey, $"Enabling replication for '{vmName}'...", c => c.EnableReplicationAsync(spec), $"Enabled replication for '{vmName}'.");
            win.Close();
        };

        var cancelBtn = new Button { Content = "Cancel" };
        cancelBtn.Click += (_, _) => win.Close();

        win.Content = new StackPanel
        {
            Margin = new Thickness(18),
            Spacing = 8,
            Children =
            {
                UiKit.MakeDialogTitle($"Enable Replication - {vmName}"),
                new TextBlock { Text = "Replica server:" },
                replicaBox,
                new TextBlock { Text = "Connection port:" },
                portBox,
                new TextBlock { Text = "Authentication:" },
                authCombo,
                certBox,
                compCb,
                new TextBlock { Text = "Replication frequency:" },
                freqCombo,
                new TextBlock { Text = "Additional recovery points (0..24):" },
                historyBox,
                new TextBlock { Text = "VSS app-consistent interval hours (0 = disabled):" },
                vssBox,
                startCb,
                new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Spacing = 8,
                    Margin = new Thickness(0, 8, 0, 0),
                    Children = { finishBtn, cancelBtn },
                },
            },
        };
        win.Show(owner);
    }

    public static async Task OpenReplicationHealthAsync(
        Window owner, HvManagerController controller, string serverKey, string vmId)
    {
        var stats = await controller.QueryClientAsync(serverKey, "Loading replication health...", c => c.GetReplicationHealthAsync(vmId));
        if (stats is null)
        {
            return;
        }

        var win = new Window { Title = $"Replication Health - {stats.VmName}", Width = 600, Height = 520 };
        Icons.ApplyAppIcon(win);

        var infoPanel = new StackPanel { Spacing = 4 };
        infoPanel.Children.Add(UiKit.MakeKeyValueRow("Replication Enabled:", stats.Enabled ? "Yes" : "No"));
        infoPanel.Children.Add(UiKit.MakeKeyValueRow("Mode:", stats.Mode));
        infoPanel.Children.Add(UiKit.MakeKeyValueRow("State:", stats.State));
        infoPanel.Children.Add(UiKit.MakeKeyValueRow("Health:", stats.Health));
        infoPanel.Children.Add(UiKit.MakeKeyValueRow("Primary Server:", stats.PrimaryServer));
        infoPanel.Children.Add(UiKit.MakeKeyValueRow("Replica Server:", stats.ReplicaServer));
        infoPanel.Children.Add(UiKit.MakeKeyValueRow("Last Replication:", stats.LastReplicationTime));
        infoPanel.Children.Add(UiKit.MakeKeyValueRow("Successful / Missed:", $"{stats.SuccessfulReplications} / {stats.MissedReplications}"));
        infoPanel.Children.Add(UiKit.MakeKeyValueRow("Average / Max Size:", $"{Formatting.FormatBytes(stats.AverageSizeBytes)} / {Formatting.FormatBytes(stats.MaxSizeBytes)}"));
        infoPanel.Children.Add(UiKit.MakeKeyValueRow("Average Latency:", $"{stats.AverageLatencySecs} s"));

        var actionsWrap = new WrapPanel { Orientation = Orientation.Horizontal };
        (string Label, ReplicationAction Action, bool Danger)[] actions =
        [
            ("Pause", ReplicationAction.Pause, false),
            ("Resume", ReplicationAction.Resume, false),
            ("Planned Failover", ReplicationAction.PlannedFailover, false),
            ("Failover", ReplicationAction.Failover, true),
            ("Commit Failover", ReplicationAction.CommitFailover, false),
            ("Cancel Failover", ReplicationAction.CancelFailover, false),
            ("Test Failover", ReplicationAction.TestFailover, false),
            ("Reverse Replication", ReplicationAction.ReverseReplication, false),
            ("Resynchronize", ReplicationAction.Resynchronize, false),
            ("Reset Statistics", ReplicationAction.ResetStatistics, false),
            ("Remove Replication", ReplicationAction.RemoveReplication, true),
        ];

        foreach (var (label, act, danger) in actions)
        {
            var btn = new Button { Content = label, Margin = new Thickness(0, 0, 6, 6), IsEnabled = stats.Enabled };
            if (danger)
            {
                btn.Classes.Add("danger");
            }

            btn.Click += (_, _) =>
            {
                _ = controller.RunOnClientAsync(serverKey, $"{label}...", c => c.ReplicationActionAsync(vmId, act), $"{label} completed.");
                win.Close();
            };
            actionsWrap.Children.Add(btn);
        }

        var closeBtn = new Button { Content = "Close", HorizontalAlignment = HorizontalAlignment.Right };
        closeBtn.Classes.Add("primary");
        closeBtn.Click += (_, _) => win.Close();

        win.Content = new StackPanel
        {
            Margin = new Thickness(18),
            Spacing = 12,
            Children =
            {
                UiKit.MakeDialogTitle($"Replication Health — {stats.VmName}"),
                new Border { Child = infoPanel, Classes = { "card" } },
                UiKit.MakeSectionHeading("Replication Operations"),
                actionsWrap,
                closeBtn,
            },
        };
        win.Show(owner);
    }
}
