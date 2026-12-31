using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>Hyper-V Active Jobs (<c>Msvm_ConcreteJob</c>) and Hyper-V Event Logs (<c>Win32_NTLogEvent</c>) windows.</summary>
internal static class JobsAndEventsWindows
{
    public static async Task OpenJobsAsync(Window owner, HvManagerController controller, string serverKey)
    {
        var initial = await controller.QueryClientAsync(
            serverKey, "Querying Hyper-V jobs...", c => c.ListJobsAsync()) ?? [];

        var win = new Window
        {
            Title = $"Hyper-V Active Jobs & Tasks — {serverKey}",
            Width = 720,
            Height = 500,
        };
        Icons.ApplyAppIcon(win);

        var listPanel = new StackPanel { Spacing = 8, Margin = new Thickness(14) };

        async Task ReloadAsync()
        {
            var jobs = await controller.QueryClientAsync(
                serverKey, "Refreshing Hyper-V jobs...", c => c.ListJobsAsync()) ?? [];
            RenderJobs(jobs);
        }

        void RenderJobs(IReadOnlyList<HyperVJobInfo> jobs)
        {
            listPanel.Children.Clear();
            if (jobs.Count == 0)
            {
                listPanel.Children.Add(UiKit.MakeMuted("No active or recent Hyper-V background jobs on this host."));
                return;
            }

            foreach (var job in jobs)
            {
                var stack = new StackPanel { Spacing = 4 };
                stack.Children.Add(new TextBlock
                {
                    Text = $"{job.Name}  —  {job.StateLabel} ({job.PercentComplete}%)",
                    FontWeight = FontWeight.DemiBold,
                });
                stack.Children.Add(UiKit.MakeMuted(
                    $"Status: {(job.Status.Length > 0 ? job.Status : "—")}  •  Started: {(job.StartTime.Length > 0 ? job.StartTime : "—")}"));
                if (job.Description.Length > 0)
                {
                    stack.Children.Add(new TextBlock { Text = job.Description, TextWrapping = TextWrapping.Wrap });
                }

                if (job.ErrorCode != 0)
                {
                    stack.Children.Add(new TextBlock
                    {
                        Text = $"Error {job.ErrorCode}: {job.ErrorDescription}",
                        Foreground = UiKit.Danger,
                        TextWrapping = TextWrapping.Wrap,
                    });
                }

                if (job.Cancellable && job.JobState is >= 2 and <= 6)
                {
                    var cancelBtn = new Button { Content = "Cancel Job", HorizontalAlignment = HorizontalAlignment.Left };
                    cancelBtn.Classes.Add("danger");
                    var jp = job.Path;
                    cancelBtn.Click += async (_, _) =>
                    {
                        await controller.RunOnClientAsync(
                            serverKey, "Cancelling Hyper-V job...", c => c.CancelJobAsync(jp), "Job cancellation requested.", false);
                        await ReloadAsync();
                    };
                    stack.Children.Add(cancelBtn);
                }

                var card = new Border { Child = stack };
                card.Classes.Add("card");
                listPanel.Children.Add(card);
            }
        }

        RenderJobs(initial);

        var refreshBtn = new Button { Content = "Refresh" };
        refreshBtn.Classes.Add("primary");
        refreshBtn.Click += async (_, _) => await ReloadAsync();
        DockPanel.SetDock(refreshBtn, Dock.Right);

        var topDock = new DockPanel();
        topDock.Children.Add(refreshBtn);
        topDock.Children.Add(UiKit.MakeDialogTitle("Hyper-V Jobs (Msvm_ConcreteJob)"));
        var topBorder = new Border { Child = topDock, Margin = new Thickness(8) };
        topBorder.Classes.Add("pane-header");
        DockPanel.SetDock(topBorder, Dock.Top);

        var closeBtn = new Button { Content = "Close", HorizontalAlignment = HorizontalAlignment.Right };
        closeBtn.Click += (_, _) => win.Close();
        var footer = new Border { Child = closeBtn, Padding = new Thickness(10) };
        footer.Classes.Add("status-bar");
        DockPanel.SetDock(footer, Dock.Bottom);

        var root = new DockPanel();
        root.Children.Add(topBorder);
        root.Children.Add(footer);
        root.Children.Add(new ScrollViewer { Content = listPanel });
        win.Content = root;
        win.Show(owner);
    }

    public static async Task OpenEventsAsync(Window owner, HvManagerController controller, string serverKey)
    {
        var currentEvents = await controller.QueryClientAsync(
            serverKey, "Querying Hyper-V event logs...", c => c.ListHyperVEventsAsync(150)) ?? [];

        var win = new Window
        {
            Title = $"Hyper-V Event Logs — {serverKey}",
            Width = 860,
            Height = 580,
        };
        Icons.ApplyAppIcon(win);

        var levelCombo = new ComboBox();
        string[] levels = ["All", "Error", "Warning", "Information"];
        foreach (var l in levels)
        {
            levelCombo.Items.Add(l);
        }

        levelCombo.SelectedIndex = 0;

        var searchBox = new TextBox { Width = 280, Watermark = "Filter by source, event ID, or message..." };
        var listPanel = new StackPanel { Spacing = 6, Margin = new Thickness(12) };

        void RenderEvents()
        {
            listPanel.Children.Clear();
            var lvl = levels[Math.Clamp(levelCombo.SelectedIndex, 0, levels.Length - 1)];
            var q = (searchBox.Text ?? "").Trim();

            var filtered = currentEvents
                .Where(e => lvl == "All" || e.EventType.Equals(lvl, StringComparison.OrdinalIgnoreCase))
                .Where(e => q.Length == 0
                    || e.SourceName.Contains(q, StringComparison.OrdinalIgnoreCase)
                    || e.Message.Contains(q, StringComparison.OrdinalIgnoreCase)
                    || e.EventCode.ToString(CultureInfo.InvariantCulture).Contains(q, StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (filtered.Count == 0)
            {
                listPanel.Children.Add(UiKit.MakeMuted("No matching Hyper-V event log entries found."));
                return;
            }

            foreach (var ev in filtered)
            {
                var hdr = new TextBlock
                {
                    Text = $"[{ev.EventType}] Event {ev.EventCode} — {ev.SourceName} ({ev.TimeGenerated})",
                    FontWeight = FontWeight.DemiBold,
                    TextWrapping = TextWrapping.Wrap,
                };
                if (ev.EventType.Equals("Error", StringComparison.OrdinalIgnoreCase))
                {
                    hdr.Foreground = UiKit.Danger;
                }
                else if (ev.EventType.Equals("Warning", StringComparison.OrdinalIgnoreCase))
                {
                    hdr.Foreground = UiKit.Warning;
                }

                var stack = new StackPanel { Spacing = 3, Children = { hdr } };
                if (ev.Message.Length > 0)
                {
                    stack.Children.Add(UiKit.MakeMuted(ev.Message));
                }

                var card = new Border { Child = stack };
                card.Classes.Add("card");
                listPanel.Children.Add(card);
            }
        }

        levelCombo.SelectionChanged += (_, _) => RenderEvents();
        searchBox.TextChanged += (_, _) => RenderEvents();

        var refreshBtn = new Button { Content = "Refresh Events" };
        refreshBtn.Classes.Add("primary");
        refreshBtn.Click += async (_, _) =>
        {
            currentEvents = await controller.QueryClientAsync(
                serverKey, "Refreshing Hyper-V event logs...", c => c.ListHyperVEventsAsync(150)) ?? [];
            RenderEvents();
        };

        RenderEvents();

        var topBar = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Margin = new Thickness(10),
            Children = { levelCombo, searchBox, refreshBtn },
        };
        var topBorder = new Border { Child = topBar };
        topBorder.Classes.Add("toolbar-strip");
        DockPanel.SetDock(topBorder, Dock.Top);

        var closeBtn = new Button { Content = "Close", HorizontalAlignment = HorizontalAlignment.Right };
        closeBtn.Click += (_, _) => win.Close();
        var footer = new Border { Child = closeBtn, Padding = new Thickness(10) };
        footer.Classes.Add("status-bar");
        DockPanel.SetDock(footer, Dock.Bottom);

        var root = new DockPanel();
        root.Children.Add(topBorder);
        root.Children.Add(footer);
        root.Children.Add(new ScrollViewer { Content = listPanel });
        win.Content = root;
        win.Show(owner);
    }
}
