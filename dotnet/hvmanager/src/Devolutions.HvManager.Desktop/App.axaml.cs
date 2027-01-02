using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;
using Devolutions.HvManager.Desktop.VmConsole;
using Devolutions.HvManager.Desktop.Windows;

namespace Devolutions.HvManager.Desktop;

public sealed partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            Begin(desktop);
        }

        base.OnFrameworkInitializationCompleted();
    }

    private static void Begin(IClassicDesktopStyleApplicationLifetime desktop)
    {
        var start = Launch.Parse(desktop.Args ?? []);
        AppPreferences preferences;
        try
        {
            preferences = AppPreferences.Load();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            preferences = AppPreferences.CreateDefault();
        }

        Theme.SetRequestedTheme(preferences.Theme);
        var state = new AppState(preferences);
        desktop.Exit += (_, _) => state.Close();
        switch (start)
        {
            case Start.ManagerStart:
                var window = MainWindow.Build(state);
                desktop.MainWindow = window;
                state.ConnectInitialServers();
                break;
            case Start.ConsoleStart { Target: var target }:
                DialogLauncher.LaunchConsole(state, target);
                break;
            case Start.ExplainStart { Text: var text }:
                Launch.Explain(state, text);
                break;
            default:
                break;
        }

        // For smoke tests.
        if (int.TryParse(Environment.GetEnvironmentVariable("HVMANAGER_EXIT_AFTER_MS"), out var pause) && pause >= 0)
        {
            DispatcherTimer.RunOnce(() => desktop.Shutdown(), TimeSpan.FromMilliseconds(pause));
        }
    }
}
