using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>A button that answers a question, and what it does.</summary>
public sealed class Answer(string label, Action<AppState> then, bool isDanger = false)
{
    public string Label { get; } = label;

    public bool IsDanger { get; } = isDanger;

    public Action<AppState> Then { get; } = then;

    public static Answer Danger(string label, Action<AppState> then) => new(label, then, true);
}

/// <summary>Short questions, with the choice not to ask them again, and the prompt for a name.</summary>
public static class Questions
{
    private const double Margin = 20;

    /// <summary>
    /// Ask a question, which the answer "Cancel" closes. With <paramref name="hides"/>, the user can choose not to be asked
    /// again: the caller checks <see cref="Asks"/> first.
    /// </summary>
    public static void OpenQuestion(AppState state, string title, string text, Question? hides, IReadOnlyList<Answer> answers)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(answers);
        var (window, body) = SmallWindow(title);
        body.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap });

        var neverAgain = new CheckBox();
        if (hides is not null)
        {
            neverAgain.Content = answers.Count > 0 ? "Do not ask again" : "Do not show again";
            body.Children.Add(neverAgain);
        }

        void Hide()
        {
            if (hides is { } question && neverAgain.IsChecked == true)
            {
                state.ChangePreferences(preferences => preferences.HiddenQuestions.Add(question));
            }
        }

        var buttons = ButtonRow(body);
        var isInformation = answers.Count == 0;
        for (var index = 0; index < answers.Count; index++)
        {
            var answer = answers[index];
            var button = new Button { Content = answer.Label, IsDefault = index == 0 };
            button.Classes.Add(answer.IsDanger ? "danger" : "primary");
            var isAnswered = false;
            button.Click += (_, _) =>
            {
                window.Close();

                // A second click can come before the window is closed.
                if (!isAnswered)
                {
                    isAnswered = true;
                    Hide();
                    answer.Then(state);
                }
            };
            buttons.Children.Add(button);
        }

        var close = CloseButton(window, isInformation ? "OK" : "Cancel");
        if (isInformation)
        {
            close.IsDefault = true;
            close.Click += (_, _) => Hide();
        }

        buttons.Children.Add(close);
        state.Mount(window);
    }

    /// <summary>Ask for confirmation of something that cannot be hidden.</summary>
    public static void OpenConfirm(AppState state, string title, string message, string confirmLabel, bool danger, Action onConfirm)
    {
        ArgumentNullException.ThrowIfNull(onConfirm);
        OpenQuestion(state, title, message, null, [new Answer(confirmLabel, _ => onConfirm(), danger)]);
    }

    public static bool Asks(this AppState state, Question question)
    {
        ArgumentNullException.ThrowIfNull(state);
        return !state.Preferences.HiddenQuestions.Contains(question);
    }

    /// <summary>Do <paramref name="then"/> once the user agrees, or now when the question is hidden.</summary>
    public static void Confirm(this AppState state, Question question, string title, string text, Action<AppState> then)
    {
        ArgumentNullException.ThrowIfNull(then);
        if (state.Asks(question))
        {
            state.ReportFailure(() => OpenQuestion(state, title, text, question, [Answer.Danger(title, then)]));
        }
        else
        {
            then(state);
        }
    }

    /// <summary>Tell something that the user can choose not to be told again.</summary>
    public static void Inform(this AppState state, Question information, string title, string text)
    {
        if (state.Asks(information))
        {
            state.ReportFailure(() => OpenQuestion(state, title, text, information, []));
        }
    }

    /// <summary>Ask for a text of one line.</summary>
    public static void OpenPrompt(
        AppState state, string title, string label, string initialValue, string okLabel, Action<string> onSubmit)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(onSubmit);
        var (window, body) = SmallWindow(title);
        body.Children.Add(new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap });
        var input = new TextBox { Text = initialValue };
        Avalonia.Automation.AutomationProperties.SetName(input, label);
        body.Children.Add(input);

        var buttons = ButtonRow(body);
        var accept = new Button { Content = okLabel, IsDefault = true };
        accept.Classes.Add("primary");
        accept.Click += (_, _) =>
        {
            var text = (input.Text ?? "").Trim();
            if (text.Length > 0)
            {
                window.Close();
                onSubmit(text);
            }
        };
        buttons.Children.Add(accept);
        buttons.Children.Add(CloseButton(window, "Cancel"));
        window.Opened += (_, _) =>
        {
            input.Focus();
            input.SelectAll();
        };
        state.Mount(window);
    }

    /// <summary>A window that is as high as its content.</summary>
    private static (Window Window, StackPanel Body) SmallWindow(string title)
    {
        var window = new Window
        {
            Title = title,
            Width = 480,
            SizeToContent = SizeToContent.Height,
            CanResize = false,
            WindowStartupLocation = WindowStartupLocation.CenterScreen,
        };
        Theme.ApplyAppIcon(window);
        var body = new StackPanel { Orientation = Orientation.Vertical, Margin = new(Margin), Spacing = 14 };
        window.Content = body;
        return (window, body);
    }

    private static StackPanel ButtonRow(StackPanel body)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
        body.Children.Add(row);
        return row;
    }

    private static Button CloseButton(Window window, string label)
    {
        var button = new Button { Content = label, IsCancel = true };
        button.Click += (_, _) => window.Close();
        return button;
    }
}
