using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Windows;

namespace Devolutions.HvManager.Desktop;

public sealed partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            AppPreferences prefs;
            try
            {
                prefs = AppPreferences.Load();
            }
            catch
            {
                prefs = AppPreferences.CreateDefault();
            }

            ApplyTheme(prefs.Theme);

            var controller = new HvManagerController(prefs, ApplyTheme);
            var mainWindow = new MainWindow(controller);
            desktop.MainWindow = mainWindow;
            desktop.Exit += (_, _) => _ = controller.DisposeAsync();
            controller.ConnectInitialServers();
        }

        base.OnFrameworkInitializationCompleted();
    }

    public void ApplyTheme(ThemePreference pref) =>
        RequestedThemeVariant = pref switch
        {
            ThemePreference.Light => ThemeVariant.Light,
            ThemePreference.Dark => ThemeVariant.Dark,
            _ => ThemeVariant.Default,
        };
}
