using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>Quick Create Virtual Machine dialog (single-step rapid VM provisioning from ISO or VHDX).</summary>
internal static class QuickCreateWindow
{
    public static void Open(
        Window owner,
        HvManagerController controller,
        string serverKey,
        IReadOnlyList<VirtualSwitchInfo> switches)
    {
        var win = new Window
        {
            Title = $"Quick Create Virtual Machine — {serverKey}",
            Width = 600,
            Height = 600,
        };
        Icons.ApplyAppIcon(win);

        var nameBox = new TextBox { Text = "Quick VM" };
        var srcBox = new TextBox { Watermark = @"C:\ISOs\install.iso  or  C:\VMs\template.vhdx (optional)" };
        var memBox = new TextBox { Text = "4096", Width = 140 };
        var cpuBox = new TextBox { Text = "2", Width = 140 };
        var diskBox = new TextBox { Text = "64", Width = 140 };

        var genCombo = new ComboBox();
        genCombo.Items.Add("Generation 2 (UEFI, Secure Boot, SCSI — Recommended)");
        genCombo.Items.Add("Generation 1 (Legacy BIOS, IDE)");
        genCombo.SelectedIndex = 0;

        var sbCheck = new CheckBox { Content = "Enable UEFI Secure Boot (Generation 2)", IsChecked = true };
        var sbCombo = new ComboBox();
        foreach (var t in SecureBootTemplates.All)
        {
            sbCombo.Items.Add(t.Label);
        }

        sbCombo.SelectedIndex = 0;

        var swCombo = new ComboBox();
        swCombo.Items.Add("Not Connected");
        foreach (var sw in switches)
        {
            swCombo.Items.Add($"{sw.Name} ({sw.SwitchType.Label()})");
        }

        swCombo.SelectedIndex = switches.Count > 0 ? 1 : 0;

        var startCheck = new CheckBox { Content = "Start virtual machine immediately after creation", IsChecked = false };

        var presetRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        (string Btn, string VmName, string Ram, string Cpus, string Disk, int SbIdx)[] presets =
        [
            ("Windows 11", "Windows 11 Dev", "4096", "4", "80", 0),
            ("Windows Server 2025", "WinServer2025", "4096", "2", "64", 0),
            ("Ubuntu Linux", "Ubuntu 24.04 LTS", "2048", "2", "40", 1),
        ];
        foreach (var p in presets)
        {
            var btn = new Button { Content = p.Btn };
            var captured = p;
            btn.Click += (_, _) =>
            {
                nameBox.Text = captured.VmName;
                memBox.Text = captured.Ram;
                cpuBox.Text = captured.Cpus;
                diskBox.Text = captured.Disk;
                genCombo.SelectedIndex = 0;
                sbCheck.IsChecked = true;
                sbCombo.SelectedIndex = captured.SbIdx;
            };
            presetRow.Children.Add(btn);
        }

        var hwRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 12,
            Children =
            {
                new StackPanel { Spacing = 4, Children = { UiKit.MakeMuted("Startup RAM (MB):"), memBox } },
                new StackPanel { Spacing = 4, Children = { UiKit.MakeMuted("Virtual CPUs:"), cpuBox } },
                new StackPanel { Spacing = 4, Children = { UiKit.MakeMuted("New VHDX Size (GB):"), diskBox } },
            },
        };

        var createBtn = new Button { Content = "Create Virtual Machine" };
        createBtn.Classes.Add("primary");
        createBtn.Click += (_, _) =>
        {
            var name = (nameBox.Text ?? "").Trim();
            if (name.Length == 0)
            {
                return;
            }

            _ = ulong.TryParse((memBox.Text ?? "4096").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var ram);
            _ = uint.TryParse((cpuBox.Text ?? "2").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var cpus);
            _ = ulong.TryParse((diskBox.Text ?? "64").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var diskGb);
            var swIdx = swCombo.SelectedIndex;
            var swId = swIdx > 0 && swIdx - 1 < switches.Count ? switches[swIdx - 1].Id : null;
            var sbIdx = Math.Clamp(sbCombo.SelectedIndex, 0, SecureBootTemplates.All.Count - 1);

            var spec = new QuickCreateSpec
            {
                Name = name,
                Generation = genCombo.SelectedIndex == 1 ? (byte)1 : (byte)2,
                StartupMemoryMb = Math.Max(512UL, ram),
                VirtualProcessors = Math.Max(1U, cpus),
                SwitchId = swId,
                InstallSourcePath = (srcBox.Text ?? "").Trim(),
                NewDiskSizeGb = Math.Max(16UL, diskGb),
                EnableSecureBoot = sbCheck.IsChecked == true,
                SecureBootTemplateId = SecureBootTemplates.All[sbIdx].Id,
                StartAfterCreate = startCheck.IsChecked == true,
            };

            _ = controller.RunOnClientAsync(
                serverKey,
                $"Quick-creating virtual machine '{name}'...",
                c => c.QuickCreateVmAsync(spec),
                $"Quick-created virtual machine '{name}'.");
            win.Close();
        };

        var cancelBtn = new Button { Content = "Cancel" };
        cancelBtn.Click += (_, _) => win.Close();

        var footer = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8,
            Margin = new Thickness(12),
            Children = { createBtn, cancelBtn },
        };
        var footerBorder = new Border { Child = footer };
        footerBorder.Classes.Add("status-bar");
        DockPanel.SetDock(footerBorder, Dock.Bottom);

        var form = new StackPanel
        {
            Margin = new Thickness(18),
            Spacing = 9,
            Children =
            {
                UiKit.MakeDialogTitle("Quick Create Virtual Machine"),
                UiKit.MakeMuted("Rapidly create a Generation 2 virtual machine from a local ISO image or existing VHD/VHDX disk."),
                UiKit.MakeSectionHeading("Operating System Preset"),
                presetRow,
                new TextBlock { Text = "Virtual machine name:" },
                nameBox,
                new TextBlock { Text = "Local installation source (.iso or .vhdx/.vhd on Hyper-V host):" },
                srcBox,
                new TextBlock { Text = "Virtual Switch:" },
                swCombo,
                hwRow,
                new TextBlock { Text = "Generation:" },
                genCombo,
                sbCheck,
                UiKit.MakeMuted("Secure Boot template:"),
                sbCombo,
                startCheck,
            },
        };

        var root = new DockPanel();
        root.Children.Add(footerBorder);
        root.Children.Add(new ScrollViewer { Content = form });
        win.Content = root;
        win.Show(owner);
    }
}
