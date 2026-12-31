using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>Storage wizards and dialogs: New VHD/VHDX, Edit Disk, Inspect Disk, New Virtual Floppy Disk.</summary>
internal static class StorageWizards
{
    public static void OpenNewVhd(Window owner, HvManagerController controller, string serverKey)
    {
        var win = new Window { Title = "New Virtual Hard Disk Wizard", Width = 540, Height = 470 };
        Icons.ApplyAppIcon(win);

        var fmtCombo = new ComboBox();
        fmtCombo.Items.Add("VHDX (Recommended, up to 64 TB)");
        fmtCombo.Items.Add("VHD (Legacy, up to 2040 GB)");
        fmtCombo.Items.Add("VHD Set (.vhds, shared virtual disks for clusters)");
        fmtCombo.SelectedIndex = 0;

        var typeCombo = new ComboBox();
        typeCombo.Items.Add("Dynamically expanding");
        typeCombo.Items.Add("Fixed size");
        typeCombo.Items.Add("Differencing");
        typeCombo.SelectedIndex = 0;

        var pathBox = new TextBox { Text = @"C:\Users\Public\Documents\Hyper-V\Virtual Hard Disks\NewDisk.vhdx" };
        var sizeBox = new TextBox { Text = "64" };
        var parentBox = new TextBox { Watermark = "Parent VHD/VHDX path (only for Differencing disks)" };

        var createBtn = new Button { Content = "Create" };
        createBtn.Classes.Add("primary");
        createBtn.Click += (_, _) =>
        {
            var fmt = fmtCombo.SelectedIndex switch
            {
                1 => VhdFormat.Vhd,
                2 => VhdFormat.Vhds,
                _ => VhdFormat.Vhdx,
            };
            var diskType = typeCombo.SelectedIndex switch
            {
                1 => VhdType.Fixed,
                2 => VhdType.Differencing,
                _ => VhdType.Dynamic,
            };
            _ = ulong.TryParse((sizeBox.Text ?? "64").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var gb);
            var spec = new NewVhdSpec
            {
                Path = (pathBox.Text ?? "").Trim(),
                Format = fmt,
                DiskType = diskType,
                MaxSizeBytes = Math.Max(1UL, gb) * 1024UL * 1024UL * 1024UL,
                ParentPath = string.IsNullOrWhiteSpace(parentBox.Text) ? null : parentBox.Text.Trim(),
            };
            _ = controller.RunOnClientAsync(serverKey, $"Creating virtual hard disk '{spec.Path}'...", c => c.CreateVhdAsync(spec), $"Created '{spec.Path}'.", false);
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
                UiKit.MakeDialogTitle("New Virtual Hard Disk"),
                new TextBlock { Text = "Disk format:" },
                fmtCombo,
                new TextBlock { Text = "Disk type:" },
                typeCombo,
                new TextBlock { Text = "Destination file path on Hyper-V host:" },
                pathBox,
                new TextBlock { Text = "Maximum size (GB):" },
                sizeBox,
                new TextBlock { Text = "Parent disk path (Differencing only):" },
                parentBox,
                new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Spacing = 8,
                    Margin = new Thickness(0, 10, 0, 0),
                    Children = { createBtn, cancelBtn },
                },
            },
        };
        win.Show(owner);
    }

    public static void OpenEditVhd(Window owner, HvManagerController controller, string serverKey, string? initialPath = null)
    {
        var win = new Window { Title = "Edit Virtual Hard Disk Wizard", Width = 560, Height = 510 };
        Icons.ApplyAppIcon(win);

        var srcBox = new TextBox
        {
            Text = initialPath ?? "",
            Watermark = @"C:\VMs\disk.vhdx",
        };
        var actionCombo = new ComboBox();
        actionCombo.Items.Add("Compact (reclaim unused space)");
        actionCombo.Items.Add("Expand (increase capacity)");
        actionCombo.Items.Add("Convert (change format or type)");
        actionCombo.Items.Add("Merge (differencing disk into parent or new disk)");
        actionCombo.SelectedIndex = 0;

        var sizeBox = new TextBox { Text = "128", Watermark = "New size in GB (for Expand)" };
        var destBox = new TextBox { Watermark = "Destination path (for Convert / Merge to new disk)" };
        var fmtCombo = new ComboBox();
        fmtCombo.Items.Add("VHDX");
        fmtCombo.Items.Add("VHD");
        fmtCombo.Items.Add("VHD Set (VHDS)");
        fmtCombo.SelectedIndex = 0;

        var typeCombo = new ComboBox();
        typeCombo.Items.Add("Dynamically expanding");
        typeCombo.Items.Add("Fixed size");
        typeCombo.SelectedIndex = 0;

        var runBtn = new Button { Content = "Finish" };
        runBtn.Classes.Add("primary");
        runBtn.Click += (_, _) =>
        {
            var src = (srcBox.Text ?? "").Trim();
            if (src.Length == 0)
            {
                return;
            }

            var fmt = fmtCombo.SelectedIndex switch
            {
                1 => VhdFormat.Vhd,
                2 => VhdFormat.Vhds,
                _ => VhdFormat.Vhdx,
            };
            var diskType = typeCombo.SelectedIndex == 1 ? VhdType.Fixed : VhdType.Dynamic;
            _ = ulong.TryParse((sizeBox.Text ?? "128").Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var gb);

            EditVhdOperation op = actionCombo.SelectedIndex switch
            {
                1 => new EditVhdOperation.Expand(src, Math.Max(1UL, gb) * 1024UL * 1024UL * 1024UL),
                2 => new EditVhdOperation.Convert(src, (destBox.Text ?? "").Trim(), fmt, diskType),
                3 => new EditVhdOperation.Merge(src, string.IsNullOrWhiteSpace(destBox.Text) ? null : destBox.Text.Trim()),
                _ => new EditVhdOperation.Compact(src, src.EndsWith(".vhd", StringComparison.OrdinalIgnoreCase) ? VhdFormat.Vhd : VhdFormat.Vhdx),
            };

            _ = controller.RunOnClientAsync(serverKey, $"Editing virtual hard disk '{src}'...", c => c.EditVhdAsync(op), "Completed disk operation.", false);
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
                UiKit.MakeDialogTitle("Edit Virtual Hard Disk"),
                new TextBlock { Text = "Virtual hard disk path on Hyper-V host:" },
                srcBox,
                new TextBlock { Text = "Action:" },
                actionCombo,
                new TextBlock { Text = "New size in GB (Expand):" },
                sizeBox,
                new TextBlock { Text = "Destination file path (Convert / Merge):" },
                destBox,
                new TextBlock { Text = "Target format (Convert):" },
                fmtCombo,
                new TextBlock { Text = "Target type (Convert):" },
                typeCombo,
                new StackPanel
                {
                    Orientation = Orientation.Horizontal,
                    HorizontalAlignment = HorizontalAlignment.Right,
                    Spacing = 8,
                    Margin = new Thickness(0, 10, 0, 0),
                    Children = { runBtn, cancelBtn },
                },
            },
        };
        win.Show(owner);
    }

    public static void OpenInspectVhd(Window owner, HvManagerController controller, string serverKey, string? initialPath = null)
    {
        var win = new Window { Title = "Inspect Virtual Hard Disk", Width = 540, Height = 460 };
        Icons.ApplyAppIcon(win);

        var pathBox = new TextBox { Text = initialPath ?? "", Watermark = @"C:\VMs\disk.vhdx" };
        var resultPanel = new StackPanel { Spacing = 4 };

        async Task RunInspectAsync()
        {
            var path = (pathBox.Text ?? "").Trim();
            if (path.Length == 0)
            {
                return;
            }

            var info = await controller.QueryClientAsync(serverKey, "Inspecting virtual hard disk...", c => c.InspectVhdAsync(path));
            resultPanel.Children.Clear();
            if (info is null)
            {
                resultPanel.Children.Add(UiKit.MakeMuted("Unable to inspect virtual hard disk."));
                return;
            }

            resultPanel.Children.Add(UiKit.MakeKeyValueRow("Path:", info.Path));
            resultPanel.Children.Add(UiKit.MakeKeyValueRow("Format:", info.Format.Label()));
            resultPanel.Children.Add(UiKit.MakeKeyValueRow("Type:", info.DiskType.Label()));
            resultPanel.Children.Add(UiKit.MakeKeyValueRow("Current File Size:", Formatting.FormatBytes(info.FileSizeBytes)));
            resultPanel.Children.Add(UiKit.MakeKeyValueRow("Maximum Disk Size:", Formatting.FormatBytes(info.MaxInternalSizeBytes)));
            resultPanel.Children.Add(UiKit.MakeKeyValueRow("Minimum Size:", Formatting.FormatBytes(info.MinInternalSizeBytes)));
            resultPanel.Children.Add(UiKit.MakeKeyValueRow("Parent Path:", info.ParentPath));
            resultPanel.Children.Add(UiKit.MakeKeyValueRow("Block Size:", Formatting.FormatBytes(info.BlockSizeBytes)));
            resultPanel.Children.Add(UiKit.MakeKeyValueRow("Sector Size (Logical / Physical):", $"{info.LogicalSectorSize} B / {info.PhysicalSectorSize} B"));
            resultPanel.Children.Add(UiKit.MakeKeyValueRow("In Use:", info.InUse ? "Yes" : "No"));
        }

        var inspectBtn = new Button { Content = "Inspect" };
        inspectBtn.Classes.Add("primary");
        inspectBtn.Click += async (_, _) => await RunInspectAsync();

        if (!string.IsNullOrWhiteSpace(initialPath))
        {
            win.Opened += async (_, _) => await RunInspectAsync();
        }

        var closeBtn = new Button { Content = "Close", HorizontalAlignment = HorizontalAlignment.Right };
        closeBtn.Click += (_, _) => win.Close();

        var inputRow = new DockPanel();
        DockPanel.SetDock(inspectBtn, Dock.Right);
        inspectBtn.Margin = new Thickness(8, 0, 0, 0);
        inputRow.Children.Add(inspectBtn);
        inputRow.Children.Add(pathBox);

        win.Content = new StackPanel
        {
            Margin = new Thickness(18),
            Spacing = 12,
            Children =
            {
                UiKit.MakeDialogTitle("Inspect Virtual Hard Disk"),
                new TextBlock { Text = "Virtual hard disk path on Hyper-V host:" },
                inputRow,
                new Border { Child = resultPanel, Classes = { "card" } },
                closeBtn,
            },
        };
        win.Show(owner);
    }

    public static void OpenNewFloppy(Window owner, HvManagerController controller, string serverKey) =>
        CommonDialogs.OpenPrompt(
            owner,
            "New Virtual Floppy Disk",
            "Destination .vfd file path on Hyper-V host:",
            @"C:\Users\Public\Documents\Hyper-V\Virtual Hard Disks\NewFloppy.vfd",
            "Create",
            path => _ = controller.RunOnClientAsync(
                serverKey, $"Creating virtual floppy '{path}'...", c => c.CreateVirtualFloppyDiskAsync(path), $"Created '{path}'.", false));
}
