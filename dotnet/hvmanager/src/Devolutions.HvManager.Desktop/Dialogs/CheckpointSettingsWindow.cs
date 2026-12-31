using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>Checkpoint Settings dialog (inspect snapshot configuration and edit Checkpoint Name &amp; Notes).</summary>
internal static class CheckpointSettingsWindow
{
    public static async Task OpenAsync(
        Window owner,
        HvManagerController controller,
        string serverKey,
        string vmId,
        string checkpointId)
    {
        var details = await controller.QueryClientAsync(
            serverKey,
            "Loading checkpoint settings...",
            c => c.GetCheckpointDetailsAsync(vmId, checkpointId));
        if (details is null)
        {
            return;
        }

        var win = new Window
        {
            Title = $"Checkpoint Settings — {details.Name}",
            Width = 580,
            Height = 560,
        };
        Icons.ApplyAppIcon(win);

        var nameBox = new TextBox { Text = details.Name };
        var notesBox = new TextBox { Text = details.Notes, AcceptsReturn = true, Height = 76 };

        var infoStack = new StackPanel { Spacing = 4 };
        infoStack.Children.Add(UiKit.MakeKeyValueRow("Creation Time:", details.CreationTime));
        infoStack.Children.Add(UiKit.MakeKeyValueRow("Checkpoint Type:", details.Kind));
        infoStack.Children.Add(UiKit.MakeKeyValueRow(
            "Status:",
            (details.IsCurrent ? "Active (Now)" : "Historical") + (details.IsAutomatic ? "  •  Automatic" : "")));
        infoStack.Children.Add(UiKit.MakeKeyValueRow(
            "Generation / Version:",
            $"Generation {details.Generation}  •  v{details.ConfigurationVersion}"));
        infoStack.Children.Add(UiKit.MakeKeyValueRow(
            "Memory:",
            $"{details.MemoryMb} MB ({(details.DynamicMemory ? "Dynamic" : "Static")})"));
        infoStack.Children.Add(UiKit.MakeKeyValueRow(
            "Virtual Processors:",
            details.VirtualProcessors.ToString(CultureInfo.InvariantCulture)));

        var infoCard = new Border { Child = infoStack };
        infoCard.Classes.Add("card");

        var body = new StackPanel
        {
            Margin = new Thickness(18),
            Spacing = 10,
            Children =
            {
                UiKit.MakeDialogTitle(details.Name),
                new TextBlock { Text = "Checkpoint Name:" },
                nameBox,
                new TextBlock { Text = "Notes:" },
                notesBox,
                UiKit.MakeSectionHeading("Snapshot Configuration (Read-Only)"),
                infoCard,
            },
        };

        if (details.Disks.Count > 0)
        {
            body.Children.Add(UiKit.MakeSectionHeading("Captured Storage"));
            foreach (var d in details.Disks)
            {
                body.Children.Add(UiKit.MakeMuted($"• {d}"));
            }
        }

        if (details.NetworkAdapters.Count > 0)
        {
            body.Children.Add(UiKit.MakeSectionHeading("Captured Network Adapters"));
            foreach (var n in details.NetworkAdapters)
            {
                body.Children.Add(UiKit.MakeMuted($"• {n}"));
            }
        }

        var okBtn = new Button { Content = "OK" };
        okBtn.Classes.Add("primary");
        okBtn.Click += (_, _) =>
        {
            var newName = (nameBox.Text ?? "").Trim();
            if (newName.Length == 0)
            {
                return;
            }

            var newNotes = notesBox.Text ?? "";
            _ = controller.RunOnClientAsync(
                serverKey,
                "Saving checkpoint settings...",
                c => c.UpdateCheckpointSettingsAsync(details.VmId, details.CheckpointId, newName, newNotes),
                $"Checkpoint '{newName}' settings saved.");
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
            Children = { okBtn, cancelBtn },
        };
        var footerBorder = new Border { Child = footer };
        footerBorder.Classes.Add("status-bar");
        DockPanel.SetDock(footerBorder, Dock.Bottom);

        var root = new DockPanel();
        root.Children.Add(footerBorder);
        root.Children.Add(new ScrollViewer { Content = body });
        win.Content = root;
        win.Show(owner);
    }
}
