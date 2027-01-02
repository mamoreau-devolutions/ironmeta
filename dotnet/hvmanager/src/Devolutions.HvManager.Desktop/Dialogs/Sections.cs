using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

// Settings dialogs: a list of sections at the left, the page of the selected one at the right.

/// <summary>A line of the list. Without key it is the heading of the lines below.</summary>
public sealed record SettingsSection<K>(K? Key, string Title, string Icon)
{
    /// <summary>The current value, in short.</summary>
    public string Summary { get; init; } = "";

    public int Depth { get; init; }

    internal bool HasKey { get; private init; }

    public static SettingsSection<K> Group(string title) => new(default, title, Icons.Settings);

    public static SettingsSection<K> New(K key, string icon, string title) => new(key, title, icon) { HasKey = true };

    public SettingsSection<K> WithSummary(string summary) => this with { Summary = summary };

    public SettingsSection<K> Nested(int depth) => this with { Depth = depth };
}

public sealed class SectionDialog<D, K>
    where D : class
{
    public required string Title { get; init; }

    public required (double Width, double Height) Size { get; init; }

    public required Func<D, IReadOnlyList<SettingsSection<K>>> Sections { get; init; }

    public required Action<Form<D>, K> Render { get; init; }

    /// <summary>What keeps the settings from being saved, and where.</summary>
    public required Func<D, (K Section, string Text)?> Problem { get; init; }

    /// <summary>Save. The dialog is to be closed when the second argument is true.</summary>
    public required Action<Form<D>, bool> Save { get; init; }

    /// <summary>Controls above the list and the page, drawn again with them.</summary>
    public Action<Form<D>, StackPanel>? Toolbar { get; init; }
}

public static class Sections
{
    /// <summary>Room for text in the list; longer text is cut.</summary>
    private const double TextWidth = 210;

    /// <summary>Open a settings dialog on the section <paramref name="initial"/>.</summary>
    public static (Form<D> Form, Signal<K> Selected) OpenSections<D, K>(
        AppState state, string serverKey, SectionDialog<D, K> dialog, D draft, K initial)
        where D : class
    {
        ArgumentNullException.ThrowIfNull(dialog);
        var (form, page) = Form<D>.Create(state, serverKey, dialog.Title, dialog.Size, draft);
        var scope = form.Scope;
        var selected = new Signal<K>(initial);

        Button Accept(string label, bool closes)
        {
            var button = new Button { Content = label };
            button.Click += (_, _) =>
            {
                if (dialog.Problem(form.Draft) is { } found)
                {
                    selected.Set(found.Section);
                    form.ShowError(found.Text);
                    return;
                }

                form.ClearMessage();
                dialog.Save(form, closes);
            };
            form.DisableWhileRunning(button);
            return button;
        }

        var ok = Accept("OK", true);
        ok.Classes.Add("primary");
        var apply = Accept("Apply", false);
        var cancel = new Button { Content = "Cancel" };
        cancel.Click += (_, _) => form.Close();
        var footer = form.Footer(ok, apply, cancel);

        var list = new StackPanel { Orientation = Orientation.Vertical, Margin = new(8), Spacing = 1 };
        var listBorder = new Border { Child = new ScrollViewer { Content = list } };
        listBorder.Classes.Add("pane");
        var toolbar = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Margin = new(12, 8, 12, 8),
            IsVisible = dialog.Toolbar is not null,
        };
        Grid.SetColumnSpan(toolbar, 2);
        var body = new Grid { ColumnDefinitions = new("280,*"), RowDefinitions = new("Auto,*") };
        Grid.SetRow(listBorder, 1);
        Grid.SetRow(page, 1);
        Grid.SetColumn(listBorder, 0);
        Grid.SetColumn(page, 1);
        body.Children.Add(toolbar);
        body.Children.Add(listBorder);
        body.Children.Add(page);

        var comparer = EqualityComparer<K>.Default;
        scope.Effect(() =>
        {
            var current = selected.Get();
            form.BeginPage();
            var lines = dialog.Sections(form.Draft);

            // The section of a device that was removed: go to the first one.
            if (!lines.Any(line => line.HasKey && comparer.Equals(line.Key, current))
                && lines.FirstOrDefault(line => line.HasKey) is { } first)
            {
                current = first.Key!;
            }

            list.Children.Clear();
            foreach (var line in lines)
            {
                list.Children.Add(SectionLine(form, line, current, selected));
            }

            if (dialog.Toolbar is { } tools)
            {
                toolbar.Children.Clear();
                tools(form, toolbar);
            }

            dialog.Render(form, current);
        });
        form.Show(footer, body);
        return (form, selected);
    }

    private static Button SectionLine<D, K>(Form<D> form, SettingsSection<K> line, K current, Signal<K> selected)
        where D : class
    {
        var button = new Button
        {
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Left,
        };
        var title = new TextBlock { Text = line.Title, TextTrimming = TextTrimming.CharacterEllipsis, MaxWidth = TextWidth };
        if (!line.HasKey)
        {
            title.Classes.Add("section-heading");
            button.Classes.Add("nav-item");
            button.IsHitTestVisible = false;
            button.Focusable = false;
            button.Content = title;
            return button;
        }

        var key = line.Key!;
        var isCurrent = EqualityComparer<K>.Default.Equals(key, current);
        button.Classes.Add(isCurrent ? "nav-item-selected" : "nav-item");
        if (isCurrent)
        {
            title.FontWeight = FontWeight.DemiBold;
        }

        var text = new StackPanel { Orientation = Orientation.Vertical };
        text.Children.Add(title);
        if (line.Summary.Length > 0)
        {
            var summary = new TextBlock
            {
                Text = line.Summary,
                TextTrimming = TextTrimming.CharacterEllipsis,
                MaxWidth = TextWidth - (line.Depth * 16),
            };
            summary.Classes.Add("muted");
            text.Children.Add(summary);
        }

        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new(line.Depth * 16, 0, 0, 0) };
        row.Children.Add(Icons.Icon(line.Icon, 15));
        row.Children.Add(text);
        button.Content = row;
        button.Click += (_, _) =>
        {
            form.ClearMessage();
            selected.Set(key);
        };
        return button;
    }
}
