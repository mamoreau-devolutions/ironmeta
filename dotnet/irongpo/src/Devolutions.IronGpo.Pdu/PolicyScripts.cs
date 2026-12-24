using System.Globalization;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>When a script runs. The first two are for computers, the others for users.</summary>
public enum ScriptEvent
{
    Startup,
    Shutdown,
    Logon,
    Logoff,
}

/// <summary>Where the file of a script is.</summary>
public enum ScriptLocation
{
    /// <summary>In the policy: the path below the folder of its side.</summary>
    Policy,

    /// <summary>Outside: a path of the computer that runs it, or of another server.</summary>
    Elsewhere,

    /// <summary>A relative path that leads out of the policy, or that is not one of a file.</summary>
    Invalid,
}

/// <param name="Command">The program or the script, which <see cref="Location"/> looks at.</param>
public sealed record PolicyScript(string Command, string Parameters = "")
{
    /// <summary>Where the file is, and its path below the folder of the side when it is in the policy.</summary>
    public (ScriptLocation Location, string? Path) Location(ScriptEvent when)
    {
        var command = Command.Trim('"');
        if (command is ['\\' or '/' or '%', ..] || (command is [var drive, ':', ..] && char.IsAsciiLetter(drive)))
        {
            return (ScriptLocation.Elsewhere, null);
        }

        return GpoPath.Names(command) is { } names
            ? (ScriptLocation.Policy, $@"Scripts\{when}\{string.Join('\\', names)}")
            : (ScriptLocation.Invalid, null);
    }
}

/// <summary>Which scripts run first, those of <c>psscripts.ini</c> or those of <c>scripts.ini</c>.</summary>
public enum PowerShellOrder
{
    NotConfigured,
    First,
    Last,
}

/// <summary>
/// <c>scripts.ini</c> or <c>psscripts.ini</c>: the scripts of a computer or a user (MS-GPSCR). They have the same format; only
/// the second one has the order.
/// </summary>
public sealed class PolicyScripts
{
    private const string Config = "ScriptsConfig";

    public PolicyScripts()
        : this(new IniFile(TextEncoding.Utf16))
    {
    }

    private PolicyScripts(IniFile ini)
    {
        Ini = ini;
    }

    /// <summary>All that is in the file.</summary>
    public IniFile Ini { get; }

    /// <exception cref="WireFormatException">The file is too large, or its text is not valid.</exception>
    public static PolicyScripts Parse(ReadOnlySpan<byte> bytes) => new(IniFile.Parse(bytes));

    public byte[] ToBytes() => Ini.ToBytes();

    /// <summary>The scripts in the order in which they run: that of their numbers.</summary>
    /// <exception cref="WireFormatException">One has no command.</exception>
    public IReadOnlyList<PolicyScript> Get(ScriptEvent when)
    {
        var scripts = new SortedDictionary<uint, (string? Command, string? Parameters)>();
        foreach (var item in Ini.Items(when.ToString()))
        {
            if (ParseKey(item) is not var (number, isCommand))
            {
                continue;
            }

            var script = scripts.GetValueOrDefault(number);
            scripts[number] = isCommand
                ? (script.Command ?? item.Value, script.Parameters)
                : (script.Command, script.Parameters ?? item.Value);
        }

        return [.. scripts.Select(script => string.IsNullOrEmpty(script.Value.Command)
            ? throw new WireFormatException($"The script {script.Key} has no command.")
            : new PolicyScript(script.Value.Command, script.Value.Parameters ?? ""))];
    }

    /// <summary>Writes the scripts of an event anew. Other lines stay.</summary>
    /// <exception cref="ArgumentException">A script would not be read back as it is.</exception>
    public void Set(ScriptEvent when, IReadOnlyList<PolicyScript> scripts) => Ini.Change(() =>
    {
        var section = when.ToString();
        Ini.Remove(section, item => ParseKey(item) is not null);
        for (var number = 0; number < scripts.Count; number++)
        {
            var (command, parameters) = scripts[number];
            if (command.Length is 0 or >= 260)
            {
                throw new ArgumentException($"The command of a script has {command.Length} characters.");
            }

            Ini.AddLine(section, Pair(number, "CmdLine", command));
            Ini.AddLine(section, Pair(number, "Parameters", parameters));
        }
    });

    /// <summary>
    /// The order for the scripts of an event. It is the same for startup and logon, and for shutdown and logoff.
    /// </summary>
    /// <exception cref="WireFormatException">It is neither true nor false.</exception>
    public PowerShellOrder GetPowerShellOrder(ScriptEvent when) => Ini.Get(Config, OrderKey(when)) switch
    {
        null => PowerShellOrder.NotConfigured,
        var value when FileText.Same(value, "true") => PowerShellOrder.First,
        var value when FileText.Same(value, "false") => PowerShellOrder.Last,
        var value => throw new WireFormatException($"{OrderKey(when)} is '{value}'."),
    };

    public void SetPowerShellOrder(ScriptEvent when, PowerShellOrder order)
    {
        if (order == PowerShellOrder.NotConfigured)
        {
            Ini.RemoveKey(Config, OrderKey(when));
        }
        else
        {
            Ini.Set(Config, OrderKey(when), order == PowerShellOrder.First ? "true" : "false");
        }
    }

    private static string OrderKey(ScriptEvent when) =>
        when is ScriptEvent.Startup or ScriptEvent.Logon ? "StartExecutePSFirst" : "EndExecutePSFirst";

    /// <summary>A line whose value is read back as it is.</summary>
    private static string Pair(int number, string kind, string value) => value.Trim() == value
        ? string.Create(CultureInfo.InvariantCulture, $"{number}{kind}={value}")
        : throw new ArgumentException($"'{value}' has a space at an end.");

    /// <summary>The number of a script, and whether the key is that of the command.</summary>
    private static (uint Number, bool IsCommand)? ParseKey(IniItem item)
    {
        if (item.Key is not { } key)
        {
            return null;
        }

        var digits = key.TakeWhile(char.IsAsciiDigit).Count();
        var isCommand = FileText.Same(key[digits..], "CmdLine");
        if ((!isCommand && !FileText.Same(key[digits..], "Parameters"))
            || !uint.TryParse(key[..digits], NumberStyles.None, CultureInfo.InvariantCulture, out var number))
        {
            return null;
        }

        return (number, isCommand);
    }
}
