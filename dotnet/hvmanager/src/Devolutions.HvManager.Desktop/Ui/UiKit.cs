using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Core;

namespace Devolutions.HvManager.Desktop.Ui;

internal static class UiKit
{
    public static readonly IBrush Accent = new SolidColorBrush(Color.Parse("#0067C0"));
    public static readonly IBrush Success = new SolidColorBrush(Color.Parse("#107C10"));
    public static readonly IBrush Warning = new SolidColorBrush(Color.Parse("#C19C00"));
    public static readonly IBrush Danger = new SolidColorBrush(Color.Parse("#C42B1C"));
    public static readonly IBrush Muted = new SolidColorBrush(Color.Parse("#6B7280"));

    public static readonly IBrush PillRunningBg = new SolidColorBrush(Color.Parse("#22107C10"));
    public static readonly IBrush PillOffBg = new SolidColorBrush(Color.Parse("#20808080"));
    public static readonly IBrush PillSavedBg = new SolidColorBrush(Color.Parse("#220067C0"));
    public static readonly IBrush PillPausedBg = new SolidColorBrush(Color.Parse("#26C19C00"));

    public static Button MakeIconButton(
        string cssClass, string svgPath, string label, IBrush? tint, Action onClick, double iconSize = 14)
    {
        var row = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 6,
            Children =
            {
                Icons.Create(svgPath, iconSize, tint),
                new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center },
            },
        };
        var btn = new Button { Content = row };
        btn.Classes.Add(cssClass);
        AutomationProperties.SetName(btn, label);
        btn.Click += (_, _) => onClick();
        return btn;
    }

    public static Border MakePaneHeader(string titleText)
    {
        var tb = new TextBlock { Text = titleText, VerticalAlignment = VerticalAlignment.Center };
        tb.Classes.Add("pane-title");
        var border = new Border { Child = tb };
        border.Classes.Add("pane-header");
        return border;
    }

    public static TextBlock MakeSectionHeading(string text, Thickness? margin = null)
    {
        var tb = new TextBlock { Text = text, Margin = margin ?? new Thickness(4, 10, 4, 2) };
        tb.Classes.Add("section-heading");
        return tb;
    }

    public static TextBlock MakeMuted(string text)
    {
        var tb = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
        tb.Classes.Add("muted");
        return tb;
    }

    public static TextBlock MakeDialogTitle(string text)
    {
        var tb = new TextBlock { Text = text };
        tb.Classes.Add("dialog-title");
        return tb;
    }

    public static Border MakeStatePill(VmState state)
    {
        IBrush bg;
        IBrush fg;
        if (state.IsRunning())
        {
            (bg, fg) = (PillRunningBg, Success);
        }
        else if (state.IsSaved())
        {
            (bg, fg) = (PillSavedBg, Accent);
        }
        else if (state.IsPaused())
        {
            (bg, fg) = (PillPausedBg, Warning);
        }
        else
        {
            (bg, fg) = (PillOffBg, Muted);
        }

        return new Border
        {
            Background = bg,
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(8, 2),
            HorizontalAlignment = HorizontalAlignment.Left,
            VerticalAlignment = VerticalAlignment.Center,
            Child = new TextBlock
            {
                Text = state.Label(),
                Foreground = fg,
                FontSize = 11.5,
                FontWeight = FontWeight.Medium,
            },
        };
    }

    public static Grid MakeKeyValueRow(string key, string value)
    {
        var grid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("195,*"),
            Margin = new Thickness(0, 2),
        };
        var k = new TextBlock { Text = key, VerticalAlignment = VerticalAlignment.Top };
        k.Classes.Add("muted");
        var v = new TextBlock
        {
            Text = string.IsNullOrEmpty(value) ? "—" : value,
            TextWrapping = TextWrapping.Wrap,
        };
        Grid.SetColumn(k, 0);
        Grid.SetColumn(v, 1);
        grid.Children.Add(k);
        grid.Children.Add(v);
        return grid;
    }

    public static MenuItem MakeMenuItem(string header, Action onClick, string? gesture = null)
    {
        var item = new MenuItem { Header = header };
        if (!string.IsNullOrEmpty(gesture))
        {
            item.InputGesture = Avalonia.Input.KeyGesture.Parse(gesture);
        }

        item.Click += (_, _) => onClick();
        return item;
    }
}
