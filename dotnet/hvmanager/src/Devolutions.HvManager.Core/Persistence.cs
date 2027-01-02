using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Devolutions.HvManager.Core;

/// <summary>UI color theme preference (<see cref="System"/> follows the OS Light/Dark setting by default).</summary>
[JsonConverter(typeof(SnakeCaseEnumConverter<ThemePreference>))]
public enum ThemePreference
{
    System,
    Light,
    Dark,
}

/// <summary>Where the console sends Windows key combinations such as Alt+Tab.</summary>
[JsonConverter(typeof(SnakeCaseEnumConverter<KeyboardMode>))]
public enum KeyboardMode
{
    FullscreenOnly,
    Host,
    Vm,
}

/// <summary>A question that the user can choose not to be asked again.</summary>
[JsonConverter(typeof(SnakeCaseEnumConverter<Question>))]
public enum Question
{
    ApplyCheckpoint,
    DeleteCheckpoint,
    DeleteCheckpointSubtree,
    DeleteMachine,
    DeleteSavedState,
    ForceShutDown,
    RemoveReplication,
    Reset,
    ResetReplicationStatistics,
    Revert,
    ShutDown,
    StopService,
    TurnOff,
    Upgrade,

    /// <summary>Not a question: tells that a checkpoint is a production one.</summary>
    ProductionCheckpoint,

    /// <summary>The same, when a standard one was made instead.</summary>
    StandardCheckpoint,

    /// <summary>The name of a new checkpoint, in a console.</summary>
    NameCheckpoint,

    /// <summary>Connecting to a console that somebody else looks at.</summary>
    TakeConsoleOver,
}

public static class ThemePreferences
{
    public static ThemePreference Cycle(this ThemePreference theme) => theme switch
    {
        ThemePreference.System => ThemePreference.Light,
        ThemePreference.Light => ThemePreference.Dark,
        _ => ThemePreference.System,
    };

    public static string Label(this ThemePreference theme) => theme switch
    {
        ThemePreference.System => "System (OS Default)",
        ThemePreference.Light => "Light",
        ThemePreference.Dark => "Dark",
        _ => theme.ToString(),
    };
}

public static class KeyboardModes
{
    public static IReadOnlyList<KeyboardMode> All { get; } = [KeyboardMode.Host, KeyboardMode.Vm, KeyboardMode.FullscreenOnly];

    public static string Label(this KeyboardMode mode) => mode switch
    {
        KeyboardMode.Host => "To this computer",
        KeyboardMode.Vm => "To the virtual machine",
        KeyboardMode.FullscreenOnly => "To the virtual machine, only in full screen",
        _ => mode.ToString(),
    };
}

/// <summary>
/// Application-level user preferences persisted as JSON, in the format of Rust. A new instance, and the fields that a file does
/// not have, take the defaults of the Rust fields (no column, no server): <see cref="CreateDefault"/> makes the preferences of a
/// first start.
/// </summary>
public sealed class AppPreferences
{
    /// <summary>Key combinations that can release a captured mouse. The first is the default.</summary>
    public static IReadOnlyList<string> MouseReleaseKeys { get; } = ["Ctrl+Alt+Left", "Ctrl+Alt+Right", "Ctrl+Alt+Space", "Ctrl+Alt+Shift"];

    /// <summary>UI color theme (<c>system</c>, <c>light</c>, or <c>dark</c>).</summary>
    public ThemePreference Theme { get; set; }

    /// <summary>Auto-refresh interval in seconds (0 disables periodic refresh).</summary>
    public uint RefreshIntervalSecs { get; set; } = 15;

    /// <summary>The questions that are not asked anymore.</summary>
    public SortedSet<Question> HiddenQuestions { get; set; } = [];

    /// <summary>Whether applying a checkpoint takes another one first, once <see cref="Question.ApplyCheckpoint"/> is hidden.</summary>
    public bool TakesCheckpointBeforeApply { get; set; } = true;

    /// <summary>Prefer Enhanced Session Mode when opening VMConnect consoles.</summary>
    public bool PreferEnhancedSession { get; set; } = true;

    /// <summary>Where the console sends Windows key combinations.</summary>
    [JsonPropertyName("vmconnect_keyboard_mode")]
    public KeyboardMode KeyboardMode { get; set; }

    /// <summary>Mouse release key combination label (<c>Ctrl+Alt+Left</c>).</summary>
    [JsonPropertyName("vmconnect_release_key")]
    public string VmConnectReleaseKey { get; set; } = MouseReleaseKeys[0];

    /// <summary>The columns of the list of virtual machines, in their order.</summary>
    public List<string> VisibleColumns { get; set; } = [];

    /// <summary>The column that the list is sorted by; the name when empty.</summary>
    public string SortColumn { get; set; } = "";

    public bool SortsDescending { get; set; }

    /// <summary>The widths of columns that the user changed, in thousandths of the width of an average one.</summary>
    public Dictionary<string, uint> ColumnWidths { get; set; } = [];

    /// <summary>Where virtual machines were exported last.</summary>
    public string ExportFolder { get; set; } = "";

    /// <summary>The enhanced sessions whose settings the user keeps, by identifier of virtual machine.</summary>
    public Dictionary<string, SessionOptions> Sessions { get; set; } = [];

    public ConsolePreferences Console { get; set; } = new();

    /// <summary>The servers that consoles were opened on from the connection dialog, from the last one.</summary>
    public List<string> RecentServers { get; set; } = [];

    /// <summary>Saved Hyper-V server targets.</summary>
    public List<ServerConnectionConfig> Servers { get; set; } = [];

    /// <summary>The preferences of a first start: the Rust <c>Default</c>.</summary>
    public static AppPreferences CreateDefault()
    {
        var preferences = new AppPreferences
        {
            VisibleColumns = ["Name", "State", "CpuUsage", "AssignedMemory", "Uptime", "Status", "ConfigurationVersion"],
        };
        if (OperatingSystem.IsWindows())
        {
            preferences.Servers.Add(ServerConnectionConfig.Local());
        }

        return preferences;
    }

    /// <summary>
    /// Platform-appropriate config file path (<c>%APPDATA%\hvmanager-dotnet\config.json</c> on Windows,
    /// <c>~/.config/hvmanager-dotnet/config.json</c> on Linux, <c>~/Library/Application Support/hvmanager-dotnet/config.json</c>
    /// on macOS). Apart from that of the Rust application, whose format is the same.
    /// </summary>
    public static string DefaultConfigPath()
    {
        const string Folder = "hvmanager-dotnet";
        if (OperatingSystem.IsWindows())
        {
            if (Environment.GetEnvironmentVariable("APPDATA") is { Length: > 0 } appData)
            {
                return Path.Combine(appData, Folder, "config.json");
            }
        }
        else if (OperatingSystem.IsMacOS())
        {
            if (Environment.GetEnvironmentVariable("HOME") is { Length: > 0 } home)
            {
                return Path.Combine(home, "Library", "Application Support", Folder, "config.json");
            }
        }
        else
        {
            if (Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } xdg)
            {
                return Path.Combine(xdg, Folder, "config.json");
            }

            if (Environment.GetEnvironmentVariable("HOME") is { Length: > 0 } home)
            {
                return Path.Combine(home, ".config", Folder, "config.json");
            }
        }

        return "hvmanager-dotnet-config.json";
    }

    /// <summary>Put a server first among the recent ones.</summary>
    public void RememberServer(string host)
    {
        const int Most = 10;

        RecentServers.RemoveAll(known => known.Equals(host, StringComparison.OrdinalIgnoreCase));
        RecentServers.Insert(0, host);
        if (RecentServers.Count > Most)
        {
            RecentServers.RemoveRange(Most, RecentServers.Count - Most);
        }
    }

    /// <summary>Load preferences from <paramref name="path"/>, <see cref="CreateDefault"/> if the file does not exist.</summary>
    /// <exception cref="IOException">The file cannot be read.</exception>
    /// <exception cref="JsonException">The file is not valid.</exception>
    public static AppPreferences LoadFrom(string path)
    {
        if (!File.Exists(path))
        {
            return CreateDefault();
        }

        var text = File.ReadAllText(path);
        if (IsLegacyFormat(text))
        {
            File.Move(path, path + ".old", overwrite: true);
            return CreateDefault();
        }

        return JsonSerializer.Deserialize(text, PersistenceJsonContext.Default.AppPreferences) ?? CreateDefault();
    }

    // The first C# version wrote camelCase names and other values; it is set aside rather than half read.
    private static bool IsLegacyFormat(string text)
    {
        try
        {
            return JsonNode.Parse(text) is JsonObject root
                && root.Any(property => property.Key.Any(char.IsUpper));
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>Save preferences to <paramref name="path"/>, creating parent directories as needed.</summary>
    public void SaveTo(string path)
    {
        if (Path.GetDirectoryName(path) is { Length: > 0 } folder)
        {
            Directory.CreateDirectory(folder);
        }

        File.WriteAllText(path, JsonSerializer.Serialize(this, PersistenceJsonContext.Default.AppPreferences));
    }

    /// <summary>Load from the platform default config path.</summary>
    public static AppPreferences Load() => LoadFrom(DefaultConfigPath());

    /// <summary>Save to the platform default config path.</summary>
    public void Save() => SaveTo(DefaultConfigPath());
}

/// <summary>An enum as a snake_case string, as serde's <c>rename_all = "snake_case"</c> (and "lowercase" for one word).</summary>
internal sealed class SnakeCaseEnumConverter<TEnum>() : JsonStringEnumConverter<TEnum>(JsonNamingPolicy.SnakeCaseLower, allowIntegerValues: false)
    where TEnum : struct, Enum;

/// <summary>A point as the JSON array <c>[x, y]</c> of a Rust tuple.</summary>
internal sealed class PointConverter : JsonConverter<(int X, int Y)>
{
    public override (int X, int Y) Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartArray || !reader.Read())
        {
            throw new JsonException("expected [x, y]");
        }

        var x = reader.GetInt32();
        if (!reader.Read())
        {
            throw new JsonException("expected [x, y]");
        }

        var y = reader.GetInt32();
        if (!reader.Read() || reader.TokenType != JsonTokenType.EndArray)
        {
            throw new JsonException("expected [x, y]");
        }

        return (x, y);
    }

    public override void Write(Utf8JsonWriter writer, (int X, int Y) value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteStartArray();
        writer.WriteNumberValue(value.X);
        writer.WriteNumberValue(value.Y);
        writer.WriteEndArray();
    }
}

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    DefaultIgnoreCondition = JsonIgnoreCondition.Never)]
[JsonSerializable(typeof(AppPreferences))]
[JsonSerializable(typeof(SessionOptions))]
internal sealed partial class PersistenceJsonContext : JsonSerializerContext;
