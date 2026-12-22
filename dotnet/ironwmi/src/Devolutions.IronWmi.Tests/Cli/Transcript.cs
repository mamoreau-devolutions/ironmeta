using System.Globalization;
using System.Text;

namespace Devolutions.IronWmi.Tests.Cli;

/// <summary>What a sequence of commands prints, whoever runs them.</summary>
/// <param name="program">The command-line tool to run; null for the C# one, in this process.</param>
/// <param name="host">The address of the server.</param>
/// <param name="options">The options of every command: how to connect and authenticate.</param>
/// <param name="password">The password.</param>
internal sealed class Transcript(string? program, string host, string[] options, string password)
{
    private const string SharedServices =
        "SELECT Name, StartMode, PathName FROM Win32_Service WHERE ServiceType = 'Share Process'";

    private readonly StringBuilder _text = new();

    /// <summary>Uses the data of a test server in every way there is.</summary>
    public async Task<string> RecordAsync()
    {
        const string Environment = "Win32_Environment.Name=\"A\",UserName=\"<SYSTEM>\"";
        const string Process = "Win32_Process.Handle=\"1003\"";
        await RunAsync("query", "SELECT * FROM Win32_OperatingSystem");
        await RunAsync("query", "SELECT Name, ProcessId FROM Win32_Process");
        await RunAsync("query", "SELECT * FROM Win32_Process WHERE Handle = '9'");
        await RunAsync("query", "SELEKT");
        await RunAsync("query");
        await RunAsync("query", "SELECT * FROM X", "-n", @"root\none");
        await RunAsync("get", Process);
        await RunAsync("get", "Win32_OperatingSystem=@");
        await RunAsync("get", "Win32_Process.Handle=\"9\"");
        await RunAsync("get", "Win32_Process.Handle=\"open");
        await RunAsync("class", "Win32_Process");
        await RunAsync("class", "Win32_OperatingSystem");
        await RunAsync("class", "Win32_Missing");
        await RunAsync("classes");
        await RunAsync("classes", "CIM_Process", "--shallow");
        await RunAsync("call", "Win32_Process", "Create", "CommandLine=notepad.exe");
        await RunAsync("call", "Win32_Process", "Create", "CommandLine='1'", "--arch", "32", "--context", "Tag=x");
        await RunAsync("call", Process, "GetOwner");
        await RunAsync("call", "Win32_Process", "Create", "novalue");
        await RunAsync("call", "Win32_Process");
        await RunAsync("create", "Win32_Environment", "Name=A", "UserName=<SYSTEM>", "VariableValue=caf\u00E9 \u20AC <&>");
        await RunAsync("create", "Win32_Environment", "Name=A", "UserName=<SYSTEM>");
        await RunAsync("get", Environment);
        await RunAsync("set", Environment, "variablevalue='2'");
        await RunAsync("set", Environment, "Other=1");
        await RunAsync("set", Environment);
        await RunAsync("query", "SELECT * FROM Win32_Environment");
        await RunAsync("delete", Environment);
        await RunAsync("delete", Environment);
        await RunAsync("associators", Process);
        await RunAsync("references", Process, "--role", "Dependent", "--result-class", "X");
        await RunAsync("watch", "SELEKT");
        await RunAsync("watch", "SELECT * FROM __InstanceCreationEvent WITHIN 1", "--count", "0");
        await RunAsync("frobnicate");
        await RunAsync("get", Process, "-t", "smoke");

        // The texts of these errors differ.
        await RunAsync("call", "Win32_Process", "Missing");
        await RunAsync("call", "Win32_Process", "Create", "Priority=1", "Priority=2");
        await RunAsync("get", Process, "-p", "wrong");
        return _text.ToString();
    }

    /// <summary>Reads what does not change by itself on a Windows host.</summary>
    public async Task<string> ReadAsync()
    {
        const string Service = "Win32_Service.Name=\"Winmgmt\"";
        await RunAsync(
            "query",
            "SELECT Caption, Version, InstallDate, MUILanguages, OSProductSuite, PortableOperatingSystem, Organization, "
            + "OSArchitecture FROM Win32_OperatingSystem");
        await RunAsync("query", SharedServices);
        await RunAsync("query", "SELECT * FROM Win32_Bios");
        await RunAsync("query", "SELECT * FROM Win32_MissingClass");
        await RunAsync("get", Service);
        await RunAsync("get", "Win32_Service.Name=\"ironwmi-missing\"");
        await RunAsync("get", "Win32_LogicalDisk.DeviceID=\"C:\"", "-n", @"root\missing");
        await RunAsync("class", "Win32_Process");
        await RunAsync("class", "Win32_DependentService");
        await RunAsync("class", "Win32_Trustee");
        await RunAsync("class", "Win32_MissingClass");
        await RunAsync("classes", "CIM_LogicalDisk", "--shallow");
        await RunAsync("call", Service, "InterrogateService");
        const string Key = @"sSubKeyName=SOFTWARE\Microsoft";
        await RunAsync("call", "StdRegProv", "EnumKey", "hDefKey=2147483650", Key, "-n", @"root\default");
        await RunAsync("call", "StdRegProv", "EnumKey", "hDefKey=2147483650", Key, "-n", @"root\default", "--arch", "32");
        await RunAsync(
            "call", "StdRegProv", "GetDWORDValue", "hDefKey=2147483650",
            @"sSubKeyName=SOFTWARE\Microsoft\Windows NT\CurrentVersion", "sValueName=CurrentMajorVersionNumber", "-n",
            @"root\default");
        await RunAsync("associators", Service, "--assoc-class", "Win32_DependentService", "--role", "Dependent");
        await RunAsync("references", Service, "--result-class", "Win32_DependentService");
        return _text.ToString();
    }

    /// <summary>The errors that both tools tell in the same words are compared whole, the others by the exit code.</summary>
    private async Task RunAsync(string command, params string[] args)
    {
        string[] line = [command, host, .. args[..^Trailing(args)], .. options, .. args[^Trailing(args)..]];
        var outcome = program is null
            ? await Commands.RunAsync(line, password)
            : await Commands.RunProgramAsync(program, line, password);
        var output = args is [SharedServices, ..] ? SortObjects(outcome.Output) : outcome.Output;
        _text.Append(CultureInfo.InvariantCulture, $"$ {command} {string.Join(' ', args)}\n{output}");
        _text.Append(CultureInfo.InvariantCulture, $"exit code {outcome.Code}\n");
        if (outcome.Error.Length > 0 && !IsWordedDifferently(args))
        {
            _text.Append(outcome.Error.Split('\n')[0]).Append('\n');
        }
    }

    /// <summary>Windows gives the services in another order now and then, when several clients ask for them at once.</summary>
    private static string SortObjects(string output)
    {
        var objects = new List<string>();
        foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith(' ') && objects.Count > 0)
            {
                objects[^1] += line + "\n";
            }
            else
            {
                objects.Add(line + "\n");
            }
        }

        objects.Sort(StringComparer.Ordinal);
        return string.Concat(objects);
    }

    /// <summary>The options at the end, which win over those of every command.</summary>
    private static int Trailing(string[] args) =>
        Array.FindIndex(args, a => a.StartsWith('-')) is >= 0 and var index ? args.Length - index : 0;

    private static bool IsWordedDifferently(string[] args) => args is [_, "Missing"] or [_, _, "Priority=1", _]
        or [_, "-p", _];
}
