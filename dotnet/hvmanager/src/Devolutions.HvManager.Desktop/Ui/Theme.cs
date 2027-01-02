using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Platform;
using Avalonia.Styling;
using Devolutions.HvManager.Core;

namespace Devolutions.HvManager.Desktop.Ui;

/// <summary>The colors of the application. Its styles are in <c>App.axaml</c>.</summary>
public static class Theme
{
    public static readonly Color Accent = Color.Parse("#0067c0");
    public static readonly Color AccentHover = Color.Parse("#005a9e");
    public static readonly Color Success = Color.Parse("#2ea043");
    public static readonly Color Warning = Color.Parse("#c19c00");
    public static readonly Color Danger = Color.Parse("#c42b1c");
    public static readonly Color Muted = Color.Parse("#6b7280");

    private static WindowIcon? _icon;

    public static ThemeVariant VariantOf(ThemePreference theme) => theme switch
    {
        ThemePreference.Light => ThemeVariant.Light,
        ThemePreference.Dark => ThemeVariant.Dark,
        _ => ThemeVariant.Default,
    };

    public static IBrush Brush(Color color) => new SolidColorBrush(color);

    /// <summary>Give a window the icon of the application.</summary>
    public static void ApplyAppIcon(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);
        try
        {
            _icon ??= new WindowIcon(AssetLoader.Open(new Uri("avares://Devolutions.HvManager.Desktop/Assets/hvmanager.ico")));
            window.Icon = _icon;
        }
        catch (Exception error) when (error is IOException or InvalidOperationException)
        {
            Log.Debug("Cannot load the icon of the application", error);
        }
    }

    public static void SetRequestedTheme(ThemePreference theme)
    {
        if (Application.Current is { } application)
        {
            application.RequestedThemeVariant = VariantOf(theme);
        }
    }
}
