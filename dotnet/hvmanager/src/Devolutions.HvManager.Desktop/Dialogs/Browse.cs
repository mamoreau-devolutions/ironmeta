using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>What a path is picked for.</summary>
public abstract record PathKind
{
    private PathKind()
    {
    }

    public static PathKind Folder { get; } = new FolderKind();

    public static PathKind VhdFiles { get; } = Open("vhdx", "vhd", "avhdx", "avhd", "vhds");

    public static PathKind IsoFiles { get; } = Open("iso");

    public static PathKind FloppyFiles { get; } = Open("vfd");

    /// <summary>An existing file with one of these extensions, or any file when there are none.</summary>
    public static PathKind Open(params string[] extensions) => new OpenKind(extensions);

    /// <summary>A file to create, with this extension.</summary>
    public static PathKind Save(string extension) => new SaveKind(extension);

    internal string Title => this switch
    {
        FolderKind => "Select Folder",
        OpenKind => "Open File",
        _ => "Save File",
    };

    internal string AcceptLabel => this switch
    {
        FolderKind => "Select Folder",
        OpenKind => "Open",
        _ => "Save",
    };

    internal IReadOnlyList<string> Extensions => this switch
    {
        OpenKind open => open.Kinds,
        SaveKind save => [save.Extension],
        _ => [],
    };

    internal bool IsFolder => this is FolderKind;

    private sealed record FolderKind : PathKind;

    private sealed record OpenKind(string[] Kinds) : PathKind;

    private sealed record SaveKind(string Extension) : PathKind;

    /// <summary>Files to create get the extension they need when the user typed none.</summary>
    internal string WithExtension(string name) =>
        this is SaveKind { Extension: var extension }
        && !name.ToLowerInvariant().EndsWith($".{extension}", StringComparison.Ordinal)
            ? $"{name}.{extension}"
            : name;
}

/// <summary>The host to browse.</summary>
/// <param name="OtherHost">Another host, which is reached with the account of the server.</param>
public sealed record HostPlace(string ServerKey, string? OtherHost = null)
{
    internal void Read<T>(AppState state, string label, Func<HyperVClient, Task<T>> work, Action<Outcome<T>> done)
    {
        var other = OtherHost;
        state.Run(
            ServerKey,
            Lane.Shared,
            label,
            async client =>
            {
                if (other is null)
                {
                    return await work(client).ConfigureAwait(false);
                }

                var connected = await client.ConnectOtherAsync(other).ConfigureAwait(false);
                await using (connected.ConfigureAwait(false))
                {
                    return await work(connected).ConfigureAwait(false);
                }
            },
            (_, result) => done(result));
    }
}

/// <summary>File and folder browser of a host. It works over WMI, so that a remote host is browsed just like the local one.</summary>
public sealed class Browse
{
    private readonly AppState _state;
    private readonly HostPlace _place;
    private readonly PathKind _kind;
    private readonly Window _window;
    private readonly ListBox _list = new();
    private readonly TextBox _location = new();
    private readonly TextBox _name;
    private readonly TextBlock _message;
    private Action<string>? _picked;

    /// <summary>Empty for the list of drives.</summary>
    private string _folder = "";
    private IReadOnlyList<HostFile> _entries = [];

    private Browse(AppState state, HostPlace place, PathKind kind, Action<string> picked)
    {
        _state = state;
        _place = place;
        _kind = kind;
        _picked = picked;
        _window = new Window { Title = kind.Title, Width = 640, Height = 500 };
        Theme.ApplyAppIcon(_window);
        _name = new TextBox { Margin = new(0, 0, 8, 0), Watermark = "File name", IsVisible = !kind.IsFolder };
        _message = new TextBlock { VerticalAlignment = VerticalAlignment.Center };
        _message.Classes.Add("muted");
    }

    /// <summary>Let the user pick a path of the host. <paramref name="current"/> is where to start.</summary>
    public static void OpenHostBrowser(AppState state, HostPlace place, PathKind kind, string current, Action<string> picked)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(place);
        ArgumentNullException.ThrowIfNull(kind);
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(picked);
        var browser = new Browse(state, place, kind, picked);
        browser.Build();
        current = current.Trim();
        string start;
        if (kind.IsFolder)
        {
            start = current;
        }
        else
        {
            if (current.Length > 0)
            {
                browser._name.Text = HostPaths.HostFileName(current);
            }

            start = HostPaths.HostParentFolder(current) ?? "";
        }

        state.Mount(browser._window);
        browser.Show(start);
    }

    private void Build()
    {
        var up = new Button { Content = "Up" };
        var go = new Button { Content = "Go" };
        var drives = new Button { Content = "Drives" };
        var topTools = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Margin = new(8, 0, 0, 0) };
        topTools.Children.AddRange([go, up, drives]);
        DockPanel.SetDock(topTools, Dock.Right);
        var top = new DockPanel { Margin = new(12) };
        top.Children.Add(topTools);
        top.Children.Add(_location);
        DockPanel.SetDock(top, Dock.Top);

        var accept = new Button { Content = _kind.AcceptLabel };
        accept.Classes.Add("primary");
        var cancel = new Button { Content = "Cancel" };
        var bottomTools = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
        bottomTools.Children.AddRange([accept, cancel]);
        DockPanel.SetDock(bottomTools, Dock.Right);
        DockPanel.SetDock(_message, Dock.Top);
        var bottom = new DockPanel { Margin = new(12) };
        bottom.Children.AddRange([_message, bottomTools, _name]);
        var bottomBorder = new Border { Child = bottom };
        bottomBorder.Classes.Add("status-bar");
        DockPanel.SetDock(bottomBorder, Dock.Bottom);

        var root = new DockPanel();
        root.Children.AddRange([top, bottomBorder, _list]);
        _window.Content = root;

        go.Click += (_, _) => Show((_location.Text ?? "").Trim());
        up.Click += (_, _) => Show(HostPaths.HostParentFolder(_folder) ?? "");
        drives.Click += (_, _) => Show("");
        _list.SelectionChanged += (_, _) =>
        {
            if (Selected() is { IsFolder: false } entry)
            {
                _name.Text = entry.Name;
            }
        };
        _list.DoubleTapped += (_, _) =>
        {
            switch (Selected())
            {
                case { IsFolder: true } entry:
                    Show(entry.Path);
                    break;
                case not null:
                    Accept();
                    break;
            }
        };
        accept.Click += (_, _) => Accept();
        cancel.Click += (_, _) => _window.Close();
    }

    /// <summary>Show a folder, or the drives when it is empty.</summary>
    private void Show(string folder)
    {
        _message.Text = "Loading\u2026";
        if (folder.Length == 0)
        {
            _place.Read(
                _state,
                "Reading the drives\u2026",
                async client => (IReadOnlyList<HostFile>)[.. (await client.ListDrivesAsync().ConfigureAwait(false)).Select(DriveEntry)],
                result => Loaded(folder, result));
            return;
        }

        var kind = _kind;
        _place.Read(
            _state,
            $"Reading {folder}\u2026",
            async client =>
            {
                var entries = await client.ListFolderAsync(folder, kind.Extensions).ConfigureAwait(false);
                return kind.IsFolder ? [.. entries.Where(entry => entry.IsFolder)] : entries;
            },
            result => Loaded(folder, result));
    }

    private void Loaded(string folder, Outcome<IReadOnlyList<HostFile>> result)
    {
        if (!result.IsOk)
        {
            _message.Text = AppState.ErrorText(result.Error);
            return;
        }

        var entries = result.Value!;
        _location.Text = folder;
        _message.Text = $"{entries.Count} items";
        _folder = folder;
        _entries = entries;
        Draw();
    }

    private void Draw()
    {
        _list.Items.Clear();
        foreach (var entry in _entries)
        {
            var row = new Grid { ColumnDefinitions = new("26,*,90,150") };
            var icon = Icons.Icon(entry.IsFolder ? Icons.Folder : Icons.File, 13, Theme.Muted);
            icon.HorizontalAlignment = HorizontalAlignment.Left;
            row.Children.Add(icon);
            var size = entry.IsFolder ? "" : Format.FormatBytes(entry.SizeBytes);
            (string Text, int Column)[] details = [(entry.Name, 1), (size, 2), (entry.Modified, 3)];
            foreach (var (text, column) in details)
            {
                var block = new TextBlock { Text = text, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new(0, 0, 10, 0) };
                Grid.SetColumn(block, column);
                row.Children.Add(block);
            }

            var item = new ListBoxItem { Padding = new(8, 3), Content = row };
            AutomationProperties.SetName(item, entry.Name);
            _list.Items.Add(item);
        }
    }

    private HostFile? Selected() =>
        _list.SelectedIndex >= 0 && _list.SelectedIndex < _entries.Count ? _entries[_list.SelectedIndex] : null;

    private void Accept()
    {
        var selected = Selected();
        string path;
        if (_kind.IsFolder)
        {
            path = selected?.Path ?? _folder;
        }
        else
        {
            var name = (_name.Text ?? "").Trim();
            if (name.Length == 0)
            {
                // The button opens the selected folder when no file is named.
                if (selected is { IsFolder: true } folder)
                {
                    Show(folder.Path);
                }

                return;
            }

            if (name.Contains('\\', StringComparison.Ordinal) || name.Contains('/', StringComparison.Ordinal))
            {
                path = name;
            }
            else if (_folder.Length == 0)
            {
                _message.Text = "Open a folder first.";
                return;
            }
            else
            {
                path = HostPaths.HostJoin(_folder, _kind.WithExtension(name));
            }
        }

        if (path.Length == 0)
        {
            _message.Text = "Select a folder.";
            return;
        }

        var picked = _picked;
        _picked = null;
        picked?.Invoke(path);
        _window.Close();
    }

    private static HostFile DriveEntry(HostDrive drive) => new()
    {
        Path = $"{drive.Name}\\",
        IsFolder = true,
        SizeBytes = drive.SizeBytes,

        // The last column says how much room there is.
        Modified = $"{Format.FormatBytes(drive.FreeBytes)} free",
    };
}
