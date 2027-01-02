using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Windows;

/// <summary>What is known about the selected virtual machine or checkpoint.</summary>
public static class DetailsPane
{
    /// <summary>The size of the picture of the screen.</summary>
    private const double PictureWidth = 240;
    private const double PictureHeight = 180;

    /// <summary>A line of a tab.</summary>
    internal abstract record Line
    {
        public sealed record HeadingLine(string Text) : Line;

        public sealed record FactLine(string Name, string Value) : Line;

        public sealed record WarningLine(string Name, string Value) : Line;

        public sealed record NoteLine(string Text) : Line;
    }

    internal static Line Fact(string name, string value) => new Line.FactLine(name, value);

    public static Border Build(AppState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        var tabs = new TabControl();
        var (summaryTab, summary) = TextTab(state, "Summary", Summary);
        var picture = Picture(state);
        Grid.SetColumn(picture, 0);
        Grid.SetColumn(summary, 1);
        var both = new Grid { ColumnDefinitions = new("Auto,*") };
        both.Children.Add(picture);
        both.Children.Add(summary);
        summaryTab.Content = both;
        tabs.Items.Add(summaryTab);
        foreach (var (title, lines) in new (string, Func<AppState, IReadOnlyList<Line>>)[]
        {
            ("Memory", Memory),
            ("Networking", Networking),
            ("Replication", Replication),
        })
        {
            var (tab, content) = TextTab(state, title, lines);
            tab.Content = content;
            tabs.Items.Add(tab);
        }

        var border = new Border { Child = tabs };
        border.Classes.Add("pane");
        return border;
    }

    /// <summary>A tab and the lines that it shows, which are not in it yet.</summary>
    private static (TabItem Tab, ScrollViewer Content) TextTab(AppState state, string title, Func<AppState, IReadOnlyList<Line>> read)
    {
        var tab = new TabItem { Header = title };
        var panel = new StackPanel { Orientation = Orientation.Vertical, Margin = new(12), Spacing = 5 };
        var lines = state.Scope.Memo(() => read(state), SequenceComparer<Line>.Instance);
        state.Scope.Effect(() =>
        {
            panel.Children.Clear();
            foreach (var line in lines.Get())
            {
                switch (line)
                {
                    case Line.HeadingLine { Text: var text }:
                        var heading = TextBlock(text, null);
                        heading.Classes.Add("section-heading");
                        panel.Children.Add(heading);
                        break;
                    case Line.NoteLine { Text: var text }:
                        var note = TextBlock(text, null);
                        note.Classes.Add("muted");
                        panel.Children.Add(note);
                        break;
                    case Line.FactLine { Name: var name, Value: var value }:
                        panel.Children.Add(NamedValue(name, value, null));
                        break;
                    case Line.WarningLine { Name: var name, Value: var value }:
                        panel.Children.Add(NamedValue(name, value, Theme.Danger));
                        break;
                    default:
                        break;
                }
            }
        });
        return (tab, new ScrollViewer { Content = panel });
    }

    private static Grid NamedValue(string name, string value, Color? color)
    {
        var row = new Grid { ColumnDefinitions = new("170,*") };
        var nameBlock = TextBlock(name, null);
        nameBlock.Classes.Add("muted");
        var valueBlock = TextBlock(value.Length == 0 ? "\u2014" : value, color);
        Grid.SetColumn(valueBlock, 1);
        row.Children.Add(nameBlock);
        row.Children.Add(valueBlock);
        return row;
    }

    private static TextBlock TextBlock(string text, Color? color)
    {
        var block = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
        if (color is { } foreground)
        {
            block.Foreground = Theme.Brush(foreground);
        }

        return block;
    }

    /// <summary>The screen of the virtual machine, which opens its console.</summary>
    private static Border Picture(AppState state)
    {
        var image = new Image { Stretch = Stretch.Fill };
        RenderOptions.SetBitmapInterpolationMode(image, BitmapInterpolationMode.HighQuality);
        var border = new Border
        {
            Width = PictureWidth,
            Height = PictureHeight,
            Margin = new(12, 12, 0, 12),
            CornerRadius = new(4),
            ClipToBounds = true,
            VerticalAlignment = VerticalAlignment.Top,
            HorizontalAlignment = HorizontalAlignment.Left,
            Background = new SolidColorBrush(Color.FromRgb(24, 24, 28)),
            Child = image,
        };
        border.Classes.Add("picture");
        border.DoubleTapped += (_, _) =>
        {
            var ids = state.SelectedVmIds.GetUntracked();
            if (state.SelectedServerKey.GetUntracked() is { } key && ids is [var id])
            {
                Commands.RunOnMachine(state, key, id, VmAction.Connect);
            }
        };
        var thumbnail = state.Scope.Memo(() => Thumbnail(state));
        state.Scope.Effect(() =>
        {
            var old = image.Source as IDisposable;
            image.Source = thumbnail.Get() is { } picture ? ToBitmap(picture) : null;
            old?.Dispose();
        });
        return border;
    }

    private static WriteableBitmap? ToBitmap(VmThumbnail picture)
    {
        if (picture.Width == 0 || picture.Height == 0 || picture.Rgba.Length < picture.Width * picture.Height * 4)
        {
            return null;
        }

        var bitmap = new WriteableBitmap(
            new PixelSize(picture.Width, picture.Height),
            new Vector(96, 96),
            PixelFormat.Rgba8888,
            AlphaFormat.Unpremul);
        using var buffer = bitmap.Lock();
        var row = picture.Width * 4;
        for (var y = 0; y < picture.Height; y++)
        {
            Marshal.Copy(picture.Rgba, y * row, buffer.Address + (y * buffer.RowBytes), row);
        }

        return bitmap;
    }

    /// <summary>The selected checkpoint, unless the host made it for replication: it is then about the virtual machine.</summary>
    private static CheckpointNode? ShownCheckpoint(AppState state) =>
        state.SelectedCheckpoint() is { IsOfReplica: false } checkpoint ? checkpoint : null;

    private static VmThumbnail? Thumbnail(AppState state) =>
        ShownCheckpoint(state) is not null ? state.CheckpointDetails.Get()?.Thumbnail : state.Details.Get()?.Thumbnail;

    /// <summary>What to say instead when there is not exactly one virtual machine.</summary>
    private static List<Line> NothingSelected(AppState state) =>
    [
        new Line.NoteLine(state.SelectedVmIds.Get().Count switch
        {
            0 => "No virtual machine is selected.",
            1 => "Loading\u2026",
            _ => "Several virtual machines are selected.",
        }),
    ];

    private static IReadOnlyList<Line> Summary(AppState state)
    {
        if (state.SelectedVm() is not { } vm)
        {
            return NothingSelected(state);
        }

        return ShownCheckpoint(state) is { } checkpoint
            ? SummaryOfCheckpoint(checkpoint)
            : SummaryOfMachine(vm, state.Details.Get()?.IsClustered ?? false);
    }

    private static List<Line> SummaryOfCheckpoint(CheckpointNode checkpoint) =>
    [
        new Line.HeadingLine(checkpoint.Name),
        Fact("Taken:", checkpoint.CreationTime),
        Fact("Configuration version:", checkpoint.Version),
        Fact("Notes:", checkpoint.Notes),
    ];

    private static List<Line> SummaryOfMachine(VmSummary vm, bool isClustered)
    {
        List<Line> lines =
        [
            new Line.HeadingLine(vm.Name),
            Fact("Created:", vm.CreationTime),
            Fact("Configuration version:", vm.ConfigurationVersion),
            Fact("Generation:", vm.Generation.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            Fact("Clustered:", isClustered ? "Yes" : "No"),
        ];
        if (vm.State.IsRunning() || vm.State.IsPaused())
        {
            lines.Add(Fact("Heartbeat:", vm.Heartbeat));
            lines.Add(Fact("Operating system:", vm.GuestOs));
        }

        if (vm.Status.Length > 0)
        {
            lines.Add(new Line.WarningLine("Problem:", vm.Status));
        }

        lines.Add(Fact("Notes:", vm.Notes));
        return lines;
    }

    /// <summary>The devices of what is shown.</summary>
    private static DeviceDetails? Devices(AppState state) =>
        ShownCheckpoint(state) is not null ? state.CheckpointDetails.Get()?.Devices : state.Details.Get()?.Devices;

    private static IReadOnlyList<Line> Memory(AppState state)
    {
        if (state.SelectedVm() is not { } vm || Devices(state) is not { } devices)
        {
            return NothingSelected(state);
        }

        ulong? assigned = ShownCheckpoint(state) is null && vm.State.UsesHost() ? vm.AssignedMemoryMb : null;
        return MemoryLines(devices.Memory, assigned);
    }

    internal static List<Line> MemoryLines(MemoryDetails memory, ulong? assignedMb)
    {
        static string Megabytes(ulong value) => $"{value} MB";
        List<Line> lines =
        [
            Fact("Startup memory:", Megabytes(memory.StartupMb)),
            Fact("Dynamic memory:", memory.IsDynamic ? "On" : "Off"),
        ];
        if (memory.IsDynamic)
        {
            lines.Add(Fact("Minimum memory:", Megabytes(memory.MinimumMb)));
            lines.Add(Fact("Maximum memory:", Megabytes(memory.MaximumMb)));
        }

        if (assignedMb is { } assigned)
        {
            lines.Add(Fact("Assigned memory:", Megabytes(assigned)));
            if (memory.DemandMb is { } demand)
            {
                lines.Add(Fact("Memory demand:", Megabytes(demand)));
            }
        }

        if (memory.Status is { } status)
        {
            lines.Add(status.IsWarning()
                ? new Line.WarningLine("Memory status:", status.Label())
                : Fact("Memory status:", status.Label()));
        }

        return lines;
    }

    private static IReadOnlyList<Line> Networking(AppState state)
    {
        if (state.SelectedVm() is null || Devices(state) is not { } devices)
        {
            return NothingSelected(state);
        }

        return devices.Adapters.Count == 0
            ? [new Line.NoteLine("There are no network adapters.")]
            : [.. devices.Adapters.SelectMany(AdapterLines)];
    }

    internal static List<Line> AdapterLines(AdapterDetails adapter)
    {
        var kind = adapter.IsLegacy ? " (legacy)" : "";
        var address = (adapter.MacAddress, adapter.HasStaticMac) switch
        {
            ("", _) => "Chosen at the first start",
            (var mac, true) => $"{mac} (static)",
            (var mac, false) => $"{mac} (dynamic)",
        };
        List<Line> lines =
        [
            new Line.HeadingLine($"{adapter.Name}{kind}"),
            Fact("Connection:", adapter.Connection.Label()),
            Fact("MAC address:", address),
        ];
        if (adapter.Vlan.Label() is { } vlan)
        {
            lines.Add(Fact("VLAN:", vlan));
        }

        if (adapter.Addresses.Count > 0)
        {
            lines.Add(Fact("IP addresses:", string.Join(", ", adapter.Addresses)));
        }

        if (adapter.Status is { } status)
        {
            lines.Add(Fact("Status:", status.Label()));
        }

        return lines;
    }

    private static IReadOnlyList<Line> Replication(AppState state)
    {
        if (state.SelectedVm() is null || state.Details.Get() is not { } details)
        {
            return NothingSelected(state);
        }

        var info = details.Replication;
        if (!info.IsEnabled)
        {
            return [new Line.NoteLine("This virtual machine is not replicated.")];
        }

        List<Line> lines = [Fact("Role:", info.Mode.Label())];
        lines.AddRange(LinkLines(info.Relationship, info.PrimaryServer, info.ReplicaServer));
        if (info.Extended is { } extended)
        {
            lines.Add(new Line.HeadingLine("Extended replication"));
            lines.AddRange(LinkLines(extended, info.ReplicaServer, info.ExtendedReplicaServer));
        }

        if (info.TestReplicaId is not null)
        {
            lines.Add(Fact("Test failover:", "In progress"));
        }

        return lines;
    }

    private static List<Line> LinkLines(ReplicationRelationship link, string from, string to)
    {
        var healthLabel = link.Health.Label();
        Line health = link.Health == ReplicationHealth.Normal
            ? Fact("Health:", healthLabel)
            : new Line.WarningLine("Health:", healthLabel);
        var last = link.LastReplicationTime.Length == 0 ? "Never" : link.LastReplicationTime;
        return
        [
            Fact("State:", link.State.Label()),
            health,
            Fact("Primary server:", from),
            Fact("Replica server:", to),
            Fact("Last replication:", last),
        ];
    }
}
