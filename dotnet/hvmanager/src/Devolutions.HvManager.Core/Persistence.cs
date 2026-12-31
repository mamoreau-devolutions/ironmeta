using System.Text.Json;
using System.Text.Json.Serialization;

namespace Devolutions.HvManager.Core;

[JsonConverter(typeof(JsonStringEnumConverter<ThemePreference>))]
public enum ThemePreference
{
    System,
    Light,
    Dark,
}

public static class ThemePreferenceExtensions
{
    public static ThemePreference Cycle(this ThemePreference pref) => pref switch
    {
        ThemePreference.System => ThemePreference.Light,
        ThemePreference.Light => ThemePreference.Dark,
        _ => ThemePreference.System,
    };

    public static string Label(this ThemePreference pref) => pref switch
    {
        ThemePreference.System => "System (OS Default)",
        ThemePreference.Light => "Light",
        ThemePreference.Dark => "Dark",
        _ => pref.ToString(),
    };
}

/// <summary>Application-level user preferences persisted as JSON (NativeAOT source-generated).</summary>
public sealed class AppPreferences
{
    public ThemePreference Theme { get; set; } = ThemePreference.System;
    public uint RefreshIntervalSecs { get; set; } = 15;
    public bool ConfirmDestructiveActions { get; set; } = true;
    public bool PreferEnhancedSession { get; set; } = true;
    public string VmConnectKeyboardMode { get; set; } = "fullscreen_only";
    public string VmConnectReleaseKey { get; set; } = "Ctrl+Alt+Left";
    public List<string> VisibleColumns { get; set; } =
    [
        "Name",
        "State",
        "CpuUsage",
        "AssignedMemory",
        "Uptime",
        "Status",
        "ConfigurationVersion",
    ];

    public List<ServerConnectionConfig> Servers { get; set; } = [];

    public static AppPreferences CreateDefault()
    {
        var prefs = new AppPreferences();
        if (OperatingSystem.IsWindows())
        {
            prefs.Servers.Add(ServerConnectionConfig.Local());
        }

        return prefs;
    }

    public static string DefaultConfigPath()
    {
        if (OperatingSystem.IsWindows())
        {
            var appData = Environment.GetEnvironmentVariable("APPDATA");
            if (!string.IsNullOrEmpty(appData))
            {
                return Path.Combine(appData, "hvmanager-dotnet", "config.json");
            }
        }
        else if (OperatingSystem.IsMacOS())
        {
            var home = Environment.GetEnvironmentVariable("HOME");
            if (!string.IsNullOrEmpty(home))
            {
                return Path.Combine(home, "Library", "Application Support", "hvmanager-dotnet", "config.json");
            }
        }
        else
        {
            var xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
            if (!string.IsNullOrEmpty(xdg))
            {
                return Path.Combine(xdg, "hvmanager-dotnet", "config.json");
            }

            var home = Environment.GetEnvironmentVariable("HOME");
            if (!string.IsNullOrEmpty(home))
            {
                return Path.Combine(home, ".config", "hvmanager-dotnet", "config.json");
            }
        }

        return "hvmanager-dotnet-config.json";
    }

    public static AppPreferences LoadFrom(string path)
    {
        if (!File.Exists(path))
        {
            return CreateDefault();
        }

        var text = File.ReadAllText(path);
        var loaded = JsonSerializer.Deserialize(text, HvManagerJsonContext.Default.AppPreferences);
        return loaded ?? CreateDefault();
    }

    public void SaveTo(string path)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(this, HvManagerJsonContext.Default.AppPreferences);
        File.WriteAllText(path, json);
    }

    public static AppPreferences Load() => LoadFrom(DefaultConfigPath());

    public void Save() => SaveTo(DefaultConfigPath());
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(AppPreferences))]
internal sealed partial class HvManagerJsonContext : JsonSerializerContext
{
}
