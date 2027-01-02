using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

// Dialogs and wizards made of pages of labelled controls that edit a draft.
//
// A Dialog with one page is a plain dialog; with several it is a wizard with a list of steps. The window stays open while
// its operation runs and shows why it failed, so that nothing has to be typed again.

/// <summary>One page of a <see cref="Dialog{D}"/>.</summary>
public sealed record Page<D>(string Title, Action<Form<D>> Render)
    where D : class
{
    /// <summary>Why the next page cannot be shown yet.</summary>
    public Func<D, string?> Problem { get; init; } = _ => null;

    public Func<D, bool> IsShown { get; init; } = _ => true;

    /// <summary>Work to do before the next page, which ends with <see cref="Form{D}.GoOn"/>.</summary>
    public Action<Form<D>>? Work { get; init; }

    public Page<D> Checked(Func<D, string?> problem) => this with { Problem = problem };

    public Page<D> ShownIf(Func<D, bool> isShown) => this with { IsShown = isShown };

    /// <summary>Do some work before the next page, or before the end when it is the last one.</summary>
    public Page<D> Then(Action<Form<D>> work) => this with { Work = work };
}

/// <summary>Description of a dialog or wizard.</summary>
public sealed class Dialog<D>
    where D : class
{
    public required string Title { get; init; }

    public required (double Width, double Height) Size { get; init; }

    /// <summary>Label of the button that runs <see cref="Submit"/>.</summary>
    public required string Accept { get; init; }

    public bool IsDanger { get; init; }

    /// <summary>Whether a wizard has a "Finish" button on every page, for those whose other pages have usable values.</summary>
    public bool FinishesEarly { get; init; }

    public required IReadOnlyList<Page<D>> Pages { get; init; }

    /// <summary>Starts the operation, usually with <see cref="Form{D}.Submit"/>.</summary>
    public required Action<Form<D>> Submit { get; init; }
}

/// <summary>The label of a button, and what it does.</summary>
public sealed record FormCommand<D>(string Label, Action<Form<D>> Clicked)
    where D : class;

public static class Forms
{
    /// <summary>Open a dialog. The returned form can still change the draft, for what is loaded later.</summary>
    public static Form<D> OpenDialog<D>(AppState state, string serverKey, Dialog<D> dialog, D draft)
        where D : class
    {
        ArgumentNullException.ThrowIfNull(dialog);
        var (form, page) = Form<D>.Create(state, serverKey, dialog.Title, dialog.Size, draft);
        var scope = form.Scope;
        var step = new Signal<int>(0);
        var pages = dialog.Pages;
        var isWizard = pages.Count > 1;

        var previous = new Button { Content = "< Previous", IsVisible = isWizard };
        previous.Click += (_, _) =>
        {
            if (ShownBefore(pages, form.Draft, step.GetUntracked()) is { } index)
            {
                form.ClearMessage();
                step.Set(index);
            }
        };

        var accept = new Button { Content = dialog.Accept };
        accept.Classes.Add(dialog.IsDanger ? "danger" : "primary");
        accept.Click += (_, _) =>
        {
            var current = step.GetUntracked() < pages.Count ? pages[step.GetUntracked()] : null;
            if (current?.Problem(form.Draft) is { } problem)
            {
                form.ShowError(problem);
                return;
            }

            form.ClearMessage();
            if (current?.Work is { } work)
            {
                work(form);
            }
            else
            {
                form.GoOn();
            }
        };
        form.Navigate = title =>
        {
            int? next = title is null
                ? ShownAfter(pages, form.Draft, step.GetUntracked())
                : pages.Select((page, index) => (page, index)).Where(pair => pair.page.Title == title).Select(pair => (int?)pair.index).FirstOrDefault();
            if (next is { } index)
            {
                step.Set(index);
            }
            else
            {
                dialog.Submit(form);
            }
        };

        var finishesEarly = isWizard && dialog.FinishesEarly;
        var finish = new Button { Content = dialog.Accept, IsVisible = finishesEarly };
        finish.Click += (_, _) =>
        {
            var draft = form.Draft;
            var problem = pages
                .Select((page, index) => (page, index))
                .Where(pair => pair.page.IsShown(draft))
                .Select(pair => (pair.index, text: pair.page.Problem(draft)))
                .FirstOrDefault(pair => pair.text is not null);
            if (problem.text is { } text)
            {
                step.Set(problem.index);
                form.ShowError(text);
                return;
            }

            form.ClearMessage();
            dialog.Submit(form);
        };

        var cancel = new Button { Content = "Cancel", IsVisible = dialog.Accept != "Close" };
        cancel.Click += (_, _) =>
        {
            if (!form.CancelOperation())
            {
                form.Close();
            }
        };
        var footer = form.Footer(previous, accept, finish, cancel);

        var rail = new StackPanel { Orientation = Orientation.Vertical, Margin = new(14), Spacing = 6 };
        var railBorder = new Border { Child = rail, IsVisible = isWizard };
        railBorder.Classes.Add("pane");

        var body = new Grid { ColumnDefinitions = new(isWizard ? "210,*" : "0,*") };
        Grid.SetColumn(railBorder, 0);
        Grid.SetColumn(page, 1);
        body.Children.Add(railBorder);
        body.Children.Add(page);

        // The page, drawn again on another step or when a choice changes what it shows.
        scope.Effect(() =>
        {
            var index = step.Get();
            form.BeginPage();
            var draft = form.Draft;
            previous.IsEnabled = ShownBefore(pages, draft, index) is not null;
            var isLast = ShownAfter(pages, draft, index) is null;
            accept.Content = isLast ? dialog.Accept : "Next >";
            finish.IsVisible = finishesEarly && !isLast;
            if (isWizard)
            {
                DrawRail(rail, pages, draft, index);
            }

            if (index < pages.Count)
            {
                if (isWizard)
                {
                    form.Title(pages[index].Title);
                }

                pages[index].Render(form);
            }
        });
        form.DisableWhileRunning(accept);
        form.DisableWhileRunning(finish);
        form.DisableWhileRunning(previous);
        form.Show(footer, body);
        return form;
    }

    private static int? ShownBefore<D>(IReadOnlyList<Page<D>> pages, D draft, int index)
        where D : class
    {
        for (var before = Math.Min(index, pages.Count) - 1; before >= 0; before--)
        {
            if (pages[before].IsShown(draft))
            {
                return before;
            }
        }

        return null;
    }

    private static int? ShownAfter<D>(IReadOnlyList<Page<D>> pages, D draft, int index)
        where D : class
    {
        for (var after = index + 1; after < pages.Count; after++)
        {
            if (pages[after].IsShown(draft))
            {
                return after;
            }
        }

        return null;
    }

    private static void DrawRail<D>(StackPanel rail, IReadOnlyList<Page<D>> pages, D draft, int current)
        where D : class
    {
        rail.Children.Clear();
        var number = 0;
        for (var index = 0; index < pages.Count; index++)
        {
            if (!pages[index].IsShown(draft))
            {
                continue;
            }

            number++;
            var label = new TextBlock { Text = $"{number}. {pages[index].Title}", TextWrapping = TextWrapping.Wrap };
            if (index == current)
            {
                label.FontWeight = FontWeight.DemiBold;
                label.Foreground = Theme.Brush(Theme.Accent);
            }
            else
            {
                label.Classes.Add("muted");
            }

            rail.Children.Add(label);
        }
    }
}

/// <summary>The open dialog: its draft, and the page that controls are added to.</summary>
public sealed class Form<D>
    where D : class
{
    private readonly StackPanel _panel;
    private readonly Signal<long> _revision = new(0);
    private readonly Signal<bool> _isRunning = new(false);
    private readonly Signal<(string Text, bool IsError)?> _message = new(null);

    /// <summary>Whether the controls that are added now can be used.</summary>
    private bool _isEditable = true;

    /// <summary>The operation that runs, when it can be cancelled.</summary>
    private Follower? _follower;
    private bool _isClosed;
    private Action<Form<D>>? _closingWork;

    /// <summary>The host that has the paths that are added now, when it is not the server.</summary>
    private string? _otherHost;

    private Form(AppState state, string serverKey, Window window, D draft, StackPanel panel)
    {
        State = state;
        ServerKey = serverKey;
        Window = window;
        Draft = draft;
        _panel = panel;

        // The effects of the window end with it.
        window.Closed += (_, _) => Scope.Dispose();
    }

    public AppState State { get; }

    public string ServerKey { get; }

    public Window Window { get; }

    /// <summary>The effects of the window.</summary>
    public Scope Scope { get; } = new();

    /// <summary>Change it in place, then call <see cref="Redraw"/> when the page shows it; or use <see cref="Change"/>.</summary>
    public D Draft { get; private set; }

    /// <summary>Goes to the page with this title, or after the current one when there is none.</summary>
    internal Action<string?>? Navigate { get; set; }

    public bool IsEditable => _isEditable;

    /// <summary>For those that said what to do <see cref="WhenClosed">once closed</see>.</summary>
    public bool IsClosed => _isClosed;

    /// <summary>A window with a page, not shown yet. The second value is the control that scrolls the page.</summary>
    internal static (Form<D> Form, ScrollViewer Page) Create(
        AppState state, string serverKey, string title, (double Width, double Height) size, D draft)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(draft);
        var window = new Window { Title = title, Width = size.Width, Height = size.Height };
        Theme.ApplyAppIcon(window);
        var panel = new StackPanel { Orientation = Orientation.Vertical, Margin = new(20), Spacing = 8 };
        var scroller = new ScrollViewer { Content = panel };
        return (new Form<D>(state, serverKey, window, draft, panel), scroller);
    }

    /// <summary>The bottom bar: messages at the left, buttons at the right.</summary>
    internal Border Footer(params Button[] buttons)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        row.Children.AddRange(buttons);
        DockPanel.SetDock(row, Dock.Right);
        var text = new TextBlock { TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center, Margin = new(0, 0, 12, 0) };
        var panel = new DockPanel { Margin = new(12) };
        panel.Children.Add(row);
        panel.Children.Add(text);
        var border = new Border { Child = panel };
        border.Classes.Add("status-bar");
        DockPanel.SetDock(border, Dock.Bottom);
        Scope.Effect(() =>
        {
            var current = _message.Get();
            text.Text = current?.Text ?? "";
            text.Foreground = Theme.Brush(current is { IsError: true } ? Theme.Danger : Theme.Muted);
        });
        return border;
    }

    internal void DisableWhileRunning(Button button) => Scope.Effect(() => button.IsEnabled = !_isRunning.Get());

    internal void Show(Border footer, Control body)
    {
        var root = new DockPanel();
        root.Children.Add(footer);
        root.Children.Add(body);
        Window.Content = root;
        State.Mount(Window);
    }

    /// <summary>Empty the page before it is drawn again. Tracked: an effect that calls this runs again on <see cref="Redraw"/>.</summary>
    internal void BeginPage()
    {
        _revision.Get();
        _isEditable = true;
        BrowseOn(null);
        _panel.Children.Clear();
    }

    /// <summary>Whether the inputs and buttons that the page adds from now on can be used, for what cannot change at the moment.</summary>
    public void SetEditable(bool isEditable) => _isEditable = isEditable;

    /// <summary>The host that has the paths that the page adds from now on, when it is not the server of the dialog.</summary>
    public void BrowseOn(string? otherHost) => _otherHost = otherHost;

    internal void ClearMessage() => _message.Set(null);

    /// <summary>Change the draft and draw the page again.</summary>
    public void Change(Action<D> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        change(Draft);
        Redraw();
    }

    /// <summary>Put another draft, and draw the page again: for drafts that are records.</summary>
    public void Replace(D draft)
    {
        ArgumentNullException.ThrowIfNull(draft);
        Draft = draft;
        Redraw();
    }

    public void Redraw() => _revision.Update(revision => revision + 1);

    public void Close() => Window.Close();

    public void ShowError(string text) => _message.Set((text, true));

    public void ShowMessage(string text) => _message.Set((text, false));

    /// <summary>Run the operation of the dialog, then close it and refresh the host. A failure is shown in the dialog.</summary>
    public void Submit(Lane lane, string label, string done, Func<HyperVClient, Task> work)
    {
        ArgumentNullException.ThrowIfNull(work);
        SubmitThen<Unit>(
            lane,
            label,
            done,
            async client =>
            {
                await work(client).ConfigureAwait(false);
                return default;
            },
            (form, _) => form.Close());
    }

    /// <summary>As <see cref="Submit"/>, for a dialog that stays open or goes on with what the operation returns.</summary>
    public void SubmitThen<T>(Lane lane, string label, string done, Func<HyperVClient, Task<T>> work, Action<Form<D>, T> then)
    {
        ArgumentNullException.ThrowIfNull(then);
        _isRunning.Set(true);
        ShowMessage(label);
        State.Run(ServerKey, lane, label, work, (state, result) =>
        {
            _isRunning.Set(false);
            if (result.IsOk)
            {
                ShowMessage(done);
                state.StatusText.Set(done);
                state.RefreshServer(ServerKey);
                then(this, result.Value!);
            }
            else
            {
                var error = AppState.ErrorText(result.Error);
                ShowError(error);

                // The dialog may have been closed meanwhile.
                state.StatusText.Set(error);
            }
        });
    }

    /// <summary>
    /// As <see cref="SubmitThen{T}"/>, for an operation that tells how far it is and can be cancelled. <paramref name="then"/>
    /// gets its failure too, after it was shown.
    /// </summary>
    public void SubmitFollowed<T>(string label, Func<HyperVClient, Follower, Task<T>> work, Action<Form<D>, Outcome<T>> then)
    {
        ArgumentNullException.ThrowIfNull(work);
        ArgumentNullException.ThrowIfNull(then);
        Follower? follower = null;
        follower = new Follower(text => Dispatcher.UIThread.Post(() =>
        {
            // The last steps can arrive after the end.
            if (_follower is not null && ReferenceEquals(_follower, follower))
            {
                ShowMessage(text);
            }
        }));
        _follower = follower;
        _isRunning.Set(true);
        ShowMessage(label);
        State.Run(ServerKey, Lane.Dedicated, label, client => work(client, follower), (state, result) =>
        {
            _follower = null;
            _isRunning.Set(false);
            ClearMessage();
            if (!result.IsOk)
            {
                var error = AppState.ErrorText(result.Error);
                if (_isClosed)
                {
                    state.StatusText.Set(error);
                }

                ShowError(error);
            }

            state.RefreshServer(ServerKey);
            then(this, result);
            EndIfClosed();
        });
    }

    /// <summary>Prepare the next page of a wizard, with the buttons disabled meanwhile. A failure is shown in the dialog.</summary>
    public void Prepare<T>(string label, Func<HyperVClient, Task<T>> work, Action<Form<D>, T> then)
    {
        ArgumentNullException.ThrowIfNull(then);
        _isRunning.Set(true);
        ShowMessage(label);
        State.Run(ServerKey, Lane.Shared, label, work, (_, result) =>
        {
            _isRunning.Set(false);
            ClearMessage();
            if (result.IsOk)
            {
                then(this, result.Value!);
            }
            else
            {
                ShowError(AppState.ErrorText(result.Error));
            }

            EndIfClosed();
        });
    }

    /// <summary>
    /// Do some work once the window is closed, after what runs at that moment has ended: an operation that can be cancelled
    /// is.
    /// </summary>
    public void WhenClosed(Action<Form<D>> work)
    {
        _closingWork = work;
        Window.Closed += (_, _) =>
        {
            _isClosed = true;
            CancelOperation();
            EndIfClosed();
        };
    }

    private void EndIfClosed()
    {
        if (_isRunning.GetUntracked() || !_isClosed)
        {
            return;
        }

        var work = _closingWork;
        _closingWork = null;
        work?.Invoke(this);
    }

    /// <summary>Cancel the operation that runs; false when none can be.</summary>
    internal bool CancelOperation()
    {
        if (_follower is not { } follower)
        {
            return false;
        }

        follower.Cancel();
        ShowMessage("Cancelling\u2026");
        return true;
    }

    /// <summary>Go to the next page, or finish.</summary>
    public void GoOn() => Navigate?.Invoke(null);

    /// <summary>Go to the page with this title.</summary>
    public void GoTo(string title) => Navigate?.Invoke(title);

    /// <summary>Show that something runs that the dialog does not start itself, until <see cref="End"/>.</summary>
    public void Begin(string label)
    {
        _isRunning.Set(true);
        ShowMessage(label);
    }

    public void End()
    {
        _isRunning.Set(false);
        ClearMessage();
    }

    /// <summary>Load something for the dialog; a failure is shown in it.</summary>
    public void Load<T>(string label, Func<HyperVClient, Task<T>> work, Action<Form<D>, T> loaded)
    {
        ArgumentNullException.ThrowIfNull(loaded);
        ShowMessage(label);
        State.Run(ServerKey, Lane.Shared, label, work, (_, result) =>
        {
            if (result.IsOk)
            {
                ClearMessage();
                loaded(this, result.Value!);
            }
            else
            {
                ShowError(AppState.ErrorText(result.Error));
            }
        });
    }

    /// <summary>Put text on the clipboard.</summary>
    public void Copy(string text) =>
        AppState.CopyText(Window, text, error =>
        {
            if (error is null)
            {
                ShowMessage("Copied.");
            }
            else
            {
                ShowError($"The clipboard cannot be used: {error.Message}");
            }
        });

    // ---------------------------------------------------------------------
    // Text
    // ---------------------------------------------------------------------

    public void Add(Control control) => _panel.Children.Add(control);

    public void Title(string text) => StyledText(text, "dialog-title");

    public void Heading(string text)
    {
        var block = new TextBlock { Text = text, Margin = new(0, 8, 0, 0) };
        block.Classes.Add("section-heading");
        Add(block);
    }

    public void Note(string text) => StyledText(text, "muted");

    public void Paragraph(string text) => Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap });

    public void Warning(string text) =>
        Add(new TextBlock { Text = $"\u26a0 {text}", Foreground = Theme.Brush(Theme.Warning), TextWrapping = TextWrapping.Wrap });

    private void StyledText(string text, string style)
    {
        var block = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap };
        block.Classes.Add(style);
        Add(block);
    }

    /// <summary>A name and its value, for summaries.</summary>
    public void Fact(string name, string value) => LiveFact(name, value);

    /// <summary>As <see cref="Fact"/>, with the control of the value, for one that follows an input of the page.</summary>
    public TextBlock LiveFact(string name, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var row = new Grid { ColumnDefinitions = new("190,*") };
        var nameBlock = new TextBlock { Text = name };
        nameBlock.Classes.Add("muted");
        var valueBlock = new TextBlock { Text = value.Trim().Length == 0 ? "\u2014" : value, TextWrapping = TextWrapping.Wrap };
        Grid.SetColumn(valueBlock, 1);
        row.Children.Add(nameBlock);
        row.Children.Add(valueBlock);
        Add(row);
        return valueBlock;
    }

    // ---------------------------------------------------------------------
    // Input. Each control writes its value to the draft with `set`.
    // ---------------------------------------------------------------------

    private void Label(string text) => Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap });

    public TextBox Text(string label, string value, Action<D, string> set)
    {
        Label(label);
        var input = TextBox(value, set);
        AutomationProperties.SetName(input, label);
        Add(input);
        return input;
    }

    public TextBox Multiline(string label, string value, Action<D, string> set)
    {
        var input = Text(label, value, set);
        input.AcceptsReturn = true;
        input.TextWrapping = TextWrapping.Wrap;
        input.Height = 90;
        return input;
    }

    /// <summary>A text box that is not added to the page yet.</summary>
    public TextBox TextBox(string value, Action<D, string> set)
    {
        ArgumentNullException.ThrowIfNull(set);
        var input = new TextBox { IsEnabled = _isEditable, Text = value };
        input.TextChanged += (_, _) => set(Draft, input.Text ?? "");
        return input;
    }

    /// <summary>A path on the host with a "Browse" button.</summary>
    public void Path(string label, string value, PathKind kind, Action<D, string> set)
    {
        Label(label);
        var row = new DockPanel();
        var browse = new Button { Content = "Browse\u2026", IsEnabled = _isEditable, Margin = new(8, 0, 0, 0) };
        DockPanel.SetDock(browse, Dock.Right);
        var input = TextBox(value, set);
        AutomationProperties.SetName(input, label);
        var place = new HostPlace(ServerKey, _otherHost);
        browse.Click += (_, _) =>
        {
            // Setting the text changes the draft.
            State.ReportFailure(() => Browse.OpenHostBrowser(State, place, kind, input.Text ?? "", path => input.Text = path));
        };
        row.Children.Add(browse);
        row.Children.Add(input);
        Add(row);
    }

    public CheckBox Check(string label, bool isChecked, Action<D, bool> set)
    {
        ArgumentNullException.ThrowIfNull(set);
        return CheckBox(label, isChecked, (form, value) => set(form.Draft, value));
    }

    /// <summary>A check box that other controls of the page depend on.</summary>
    public void Toggle(string label, bool isChecked, Action<D, bool> set)
    {
        ArgumentNullException.ThrowIfNull(set);
        CheckBox(label, isChecked, (form, value) => form.Change(draft => set(draft, value)));
    }

    public CheckBox CheckBox(string label, bool isChecked, Action<Form<D>, bool> changed)
    {
        ArgumentNullException.ThrowIfNull(changed);
        var input = new CheckBox { IsEnabled = _isEditable, Content = label, IsChecked = isChecked };
        input.IsCheckedChanged += (_, _) => changed(this, input.IsChecked == true);
        Add(input);
        return input;
    }

    /// <summary>Exclusive choices; picking one draws the page again.</summary>
    public void Choices<T>(IReadOnlyList<(T Value, string Label)> options, T current, Action<D, T> set)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(set);
        var group = Guid.NewGuid().ToString("N");
        foreach (var (value, label) in options)
        {
            var input = new RadioButton
            {
                IsEnabled = _isEditable,
                Content = label,
                GroupName = group,
                IsChecked = EqualityComparer<T>.Default.Equals(value, current),
            };
            input.Click += (_, _) => Change(draft => set(draft, value));
            Add(input);
        }
    }

    /// <summary>A drop-down list. <paramref name="current"/> is the selected position.</summary>
    public ComboBox Select(string label, IReadOnlyList<string> options, int? current, Action<Form<D>, int> changed)
    {
        ArgumentNullException.ThrowIfNull(label);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(changed);
        if (label.Length > 0)
        {
            Label(label);
        }

        var input = new ComboBox { IsEnabled = _isEditable, HorizontalAlignment = HorizontalAlignment.Stretch };
        AutomationProperties.SetName(input, label);
        foreach (var option in options)
        {
            input.Items.Add(new ComboBoxItem { Content = option });
        }

        input.SelectedIndex = current ?? -1;
        input.SelectionChanged += (_, _) =>
        {
            if (input.SelectedIndex >= 0)
            {
                changed(this, input.SelectedIndex);
            }
        };
        Add(input);
        return input;
    }

    /// <summary>A number within the range from <paramref name="minimum"/> to <paramref name="maximum"/>.</summary>
    public NumericUpDown Number(string label, ulong value, ulong minimum, ulong maximum, Action<D, ulong> set)
    {
        ArgumentNullException.ThrowIfNull(set);
        var row = new Grid { ColumnDefinitions = new("*,190") };
        var text = new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
        var input = new NumericUpDown
        {
            IsEnabled = _isEditable,
            Minimum = minimum,
            Maximum = maximum,
            FormatString = "0",
            Value = value,
        };
        AutomationProperties.SetName(input, label);
        input.ValueChanged += (_, _) =>
        {
            // Empty while the user types; keep the last number then.
            if (input.Value is { } number && number >= 0)
            {
                set(Draft, (ulong)decimal.Truncate(number));
            }
        };
        Grid.SetColumn(input, 1);
        row.Children.Add(text);
        row.Children.Add(input);
        Add(row);
        return input;
    }

    public void DateTime(string label, DateOnly date, TimeOnly time, Action<D, DateOnly, TimeOnly> set)
    {
        ArgumentNullException.ThrowIfNull(set);
        Label(label);
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var datePicker = new DatePicker { SelectedDate = new DateTimeOffset(date.ToDateTime(TimeOnly.MinValue)) };
        var timePicker = new TimePicker { SelectedTime = time.ToTimeSpan() };
        void Update()
        {
            if (datePicker.SelectedDate is { } picked && timePicker.SelectedTime is { } at)
            {
                set(Draft, DateOnly.FromDateTime(picked.Date), TimeOnly.FromTimeSpan(at));
            }
        }

        datePicker.SelectedDateChanged += (_, _) => Update();
        timePicker.SelectedTimeChanged += (_, _) => Update();
        row.Children.Add(datePicker);
        row.Children.Add(timePicker);
        Add(row);
    }

    public void Time(string label, TimeOnly value, Action<D, TimeOnly> set)
    {
        ArgumentNullException.ThrowIfNull(set);
        Label(label);
        var input = new TimePicker { IsEnabled = _isEditable, SelectedTime = value.ToTimeSpan() };
        AutomationProperties.SetName(input, label);
        input.SelectedTimeChanged += (_, _) =>
        {
            if (input.SelectedTime is { } time)
            {
                set(Draft, TimeOnly.FromTimeSpan(time));
            }
        };
        Add(input);
    }

    /// <summary>A row of buttons.</summary>
    public void Buttons(IEnumerable<FormCommand<D>> buttons)
    {
        ArgumentNullException.ThrowIfNull(buttons);
        var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        foreach (var command in buttons)
        {
            row.Children.Add(CommandButton(command));
        }

        Add(row);
    }

    /// <summary>A text with buttons at its right, for lists whose items can be edited or removed.</summary>
    public void Item(string text, IEnumerable<FormCommand<D>> buttons)
    {
        ArgumentNullException.ThrowIfNull(buttons);
        var row = new DockPanel();
        var tools = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        DockPanel.SetDock(tools, Dock.Right);
        foreach (var command in buttons)
        {
            tools.Children.Add(CommandButton(command));
        }

        row.Children.Add(tools);
        row.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center });
        Add(row);
    }

    private Button CommandButton(FormCommand<D> command)
    {
        var button = new Button { IsEnabled = _isEditable, Content = command.Label };
        button.Click += (_, _) => command.Clicked(this);
        return button;
    }
}
