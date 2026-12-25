using System.Globalization;
using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi.Cli;

/// <summary>The command line is wrong; without a message, the user asked for help.</summary>
internal sealed class UsageException(string message = "") : Exception(message);

/// <summary>What <c>--transport</c> names.</summary>
internal enum Transport
{
    Dcom,
    WinRm,
    Https,
    CredSsp,
}

/// <summary>The parsed command line.</summary>
internal sealed class Arguments
{
    public const string Usage = """
        Usage: ironwmi <command> <host> [arguments] [options]

        Commands:
          query <wql>                       run a WQL query and print the instances
          get <path>                        print the instance at an object path, such as Win32_Service.Name="WinRM"
          call <path> <method> [n=v ...]    call a method of a class (static) or an instance; values are integers,
                                            true/false, or text ('quoted' to force text), or an array of
                                            them, such as @(1,2) or @('a','b')
          watch <wql>                       print the events of a WQL event query as they arrive
          create <class> [n=v ...]          create an instance of a class with these property values
          set <path> n=v [n=v ...]          change properties of the instance at a path
          delete <path>                     delete the instance at a path
          associators <path>                print the instances associated with the instance at a path
          references <path>                 print the association instances that refer to the instance at a path
          classes [superclass]              list the classes of the namespace (the subclasses of superclass); DCOM
          class <name>                      print the properties and methods of a class
          identify                          ask a WinRM server what it is (WS-Management Identify); without -u,
                                            unauthenticated, which tells only the stack version
          overview                          print what a server is, its services that should run, and its updates
          shares                            print the SMB shares
          features                          print the roles and features of a Windows Server, installed or not
          disks                             print the disks, partitions and volumes
          dfs                               print the namespaces of DFS, with their folders and targets
          replication                       print the state of DFS replication, its folders and connections
          resources                         print the quotas, file screens, file groups and storage reports
          machines                          print the virtual machines of a Hyper-V host

        Options:
          -u, --user <user>          DOMAIN\user, user@REALM or user; none for the current user, with --sspi system
          -p, --password <pass>      password (default: $IRONWMI_PASSWORD, which is not used without -u)
          -n, --namespace <ns>       WMI namespace (default: root\cimv2, or that of what overview to machines print)
          -t, --transport <t>        dcom (default), winrm (HTTP, port 5985, message encryption), https (port 5986)
                                     or credssp (HTTP with CredSSP, which gives the password to the server)
              --allow-ntlm-delegation  credssp: give the password after NTLM too, which does not prove the name
                                     of the server; by default only after Kerberos
              --auth <package>       negotiate (default), ntlm or kerberos; not for credssp
              --sspi <library>       the security library, auto (default), sspi-rs or system (that of Windows,
                                     which finds the KDC itself); not system for credssp
              --kdc <url>            KDC URL for Kerberos, such as tcp://dc.example.com:88, or a KDC proxy
                                     such as https://gateway.example.com/KdcProxy
              --kdc-ca <file>        trust this CA certificate (PEM or DER) for an https:// KDC proxy
              --ca <file>            HTTPS: trust this CA certificate (PEM or DER)
              --insecure             HTTPS: accept any server certificate
              --count <n>            watch: stop after n events
              --shallow              classes: only the immediate subclasses
              --json                 overview to machines: print one line of JSON
              --timeout <seconds>    WinRM: the operation timeout the server applies (default 60)
              --context <n=v>        a WMI context property sent with every call (repeatable), such as a provider's
                                     option; values as for call (integers fit in 32 bits). An IWbemContext over
                                     DCOM, a typed wmi: option over WinRM
              --arch <32|64>         the provider architecture: __ProviderArchitecture and __RequiredArchitecture
                                     (--arch 32 reaches the 32-bit registry view, WOW6432Node)
              --assoc-class <class>  associators: only through this association class
              --result-class <class> associators, references: only results of this class
              --role <role>          associators, references: only where the instance plays this role
              --result-role <role>   associators: only results that play this role
          -v, --verbose              log the connections

        The host may carry a port (host:port): the WinRM port, or over DCOM the endpoint mapper's (default 135).

        """;

    private readonly List<string> _positional = [];
    private readonly List<(string Name, ContextValue Value)> _context = [];
    private string? _namespace;
    private string? _user;
    private string? _password;

    private Arguments()
    {
    }

    public string Command { get; private set; } = "";

    public string Host { get; private set; } = "";

    /// <summary>The arguments after the host.</summary>
    public IReadOnlyList<string> Rest { get; private set; } = [];

    public string Namespace => _namespace ?? ServerReport.Namespace(Command) ?? "root\\cimv2";

    /// <summary>Null for <c>identify</c> without credentials.</summary>
    public NetworkCredential? Credential { get; private set; }

    public SecurityPackage Package { get; private set; } = SecurityPackage.Negotiate;

    public SecurityBackend Backend { get; private set; }

    /// <summary>Whether the user is that of the process, whom only the library of Windows can log in.</summary>
    public bool IsCurrentUser { get; private set; }

    /// <summary>The URL of the KDC, as given: it may have a token in it.</summary>
    public string? Kdc { get; private set; }

    /// <summary>The content of the file of <c>--kdc-ca</c>.</summary>
    public byte[]? KdcAuthority { get; private set; }

    public Transport Transport { get; private set; }

    /// <summary>The content of the file of <c>--ca</c>.</summary>
    public byte[]? Authority { get; private set; }

    public bool IsInsecure { get; private set; }

    /// <summary>Whether a CredSSP server that authenticated with NTLM gets the password.</summary>
    public bool AllowsNtlmDelegation { get; private set; }

    public ulong? Count { get; private set; }

    /// <summary>The WinRM operation timeout, in seconds.</summary>
    public ulong? Timeout { get; private set; }

    public AssociationFilter Association { get; private set; } = new();

    /// <summary>For <c>classes</c>: only the immediate subclasses.</summary>
    public bool IsShallow { get; private set; }

    /// <summary>For the commands of <see cref="ServerReport"/>: JSON instead of text.</summary>
    public bool IsJson { get; private set; }

    /// <summary>The WMI context of every call.</summary>
    public IReadOnlyList<(string Name, ContextValue Value)> Context => _context;

    public bool IsVerbose { get; private set; }

    /// <summary>Parses the command line, and reads the certificate files it names.</summary>
    public static Arguments Parse(IReadOnlyList<string> args, Func<string, string?> variable)
    {
        var parsed = new Arguments();
        for (var i = 0; i < args.Count; i++)
        {
            var name = args[i];
            parsed.Read(name, () => ++i < args.Count ? args[i] : throw new UsageException($"{name} needs a value"));
        }

        parsed.Complete(variable);
        return parsed;
    }

    /// <summary>The argument at <paramref name="index"/> after the host; the command needs it.</summary>
    public string Argument(int index, string what) =>
        index < Rest.Count ? Rest[index] : throw new ToolException($"{Command} needs {what}");

    /// <summary>The <c>name=value</c> arguments from <paramref name="index"/> on.</summary>
    public List<(string Name, CimValue Value)> Values(int index)
    {
        try
        {
            return [.. Rest.Skip(index).Select(Syntax.ParseValue)];
        }
        catch (FormatException e)
        {
            throw new ToolException(e.Message, e);
        }
    }

    private static ulong? Number(string text) =>
        !text.StartsWith('-')
        && ulong.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number)
            ? number
            : null;

    /// <summary>
    /// An unknown option as an error shows it: without a value that was put to it, as in <c>--password=secret</c> or
    /// <c>-psecret</c>.
    /// </summary>
    private static string NameOf(string option)
    {
        var end = option.StartsWith("--", StringComparison.Ordinal) ? option.IndexOf('=', StringComparison.Ordinal) : 2;
        return end >= 0 && end < option.Length ? $"{option[..end]}..." : option;
    }

    private static byte[] ReadFile(string path)
    {
        try
        {
            return File.ReadAllBytes(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException
            or NotSupportedException)
        {
            throw new UsageException($"{path}: {e.Message}");
        }
    }

    private void Read(string name, Func<string> value)
    {
        switch (name)
        {
            case "-u" or "--user":
                _user = value();
                break;
            case "-p" or "--password":
                _password = value();
                break;
            case "-n" or "--namespace":
                _namespace = value();
                break;
            case "-t" or "--transport":
                Transport = Syntax.ToLower(value()) switch
                {
                    "dcom" => Transport.Dcom,
                    "winrm" or "http" => Transport.WinRm,
                    "https" => Transport.Https,
                    "credssp" => Transport.CredSsp,
                    var other => throw new UsageException($"unknown transport {other}"),
                };
                break;
            case "--auth":
                Package = Syntax.ToLower(value()) switch
                {
                    "negotiate" => SecurityPackage.Negotiate,
                    "ntlm" => SecurityPackage.Ntlm,
                    "kerberos" => SecurityPackage.Kerberos,
                    var other => throw new UsageException($"unknown authentication package {other}"),
                };
                break;
            case "--sspi":
                Backend = Syntax.ToLower(value()) switch
                {
                    "auto" => SecurityBackend.Auto,
                    "sspi-rs" => SecurityBackend.Portable,
                    "system" => SecurityBackend.System,
                    var other => throw new UsageException($"--sspi is one of auto, sspi-rs, system, not {other}"),
                };
                break;
            case "--kdc":
                Kdc = value();
                break;
            case "--kdc-ca":
                KdcAuthority = ReadFile(value());
                break;
            case "--ca":
                Authority = ReadFile(value());
                break;
            case "--insecure":
                IsInsecure = true;
                break;
            case "--allow-ntlm-delegation":
                AllowsNtlmDelegation = true;
                break;
            case "--count":
                Count = Number(value()) ?? throw new UsageException("--count needs a number");
                break;
            case "--assoc-class":
                Association = Association with { AssociationClass = value() };
                break;
            case "--result-class":
                Association = Association with { ResultClass = value() };
                break;
            case "--role":
                Association = Association with { Role = value() };
                break;
            case "--result-role":
                Association = Association with { ResultRole = value() };
                break;
            case "--timeout":
                Timeout = Number(value()) is > 0 and var seconds
                    ? seconds
                    : throw new UsageException("--timeout needs a number of seconds");
                break;
            case "-v" or "--verbose":
                IsVerbose = true;
                break;
            case "--shallow":
                IsShallow = true;
                break;
            case "--json":
                IsJson = true;
                break;
            case "--context":
                AddContext(value());
                break;
            case "--arch":
                var bits = value() switch
                {
                    "32" => 32,
                    "64" => 64,
                    var other => throw new UsageException($"--arch is 32 or 64, not {other}"),
                };
                SetContext("__ProviderArchitecture", new ContextValue.I4(bits));
                SetContext("__RequiredArchitecture", new ContextValue.Bool(true));
                break;
            case "-h" or "--help":
                throw new UsageException();
            case ['-', _, ..]:
                throw new UsageException($"unknown option {NameOf(name)}");
            default:
                _positional.Add(name);
                break;
        }
    }

    private void AddContext(string argument)
    {
        (string Name, CimValue Value) property;
        try
        {
            property = Syntax.ParseValue(argument);
        }
        catch (FormatException e)
        {
            throw new UsageException(e.Message);
        }

        SetContext(property.Name, ContextValueOf(property.Name, property.Value));
    }

    private static ContextValue ContextValueOf(string name, CimValue value)
    {
        if (value is CimValue.Array array)
        {
            var items = array.Items.Select(item => ContextValueOf(name, item)).ToArray();
            return items.Select(item => item.GetType()).Distinct().Count() == 1
                ? new ContextValue.Array(items)
                : throw new UsageException($"--context {name}: an array holds one or more values of one type");
        }

        return value switch
        {
            CimValue.Sint64 { Value: >= int.MinValue and <= int.MaxValue and var number } =>
                new ContextValue.I4((int)number),
            CimValue.Boolean flag => new ContextValue.Bool(flag.Value),
            CimValue.String text => new ContextValue.Bstr(text.Value),
            var number => throw new UsageException(
                $"--context {name}: {Syntax.Show(number)} does not fit in 32 bits"),
        };
    }

    /// <summary>A property given again goes to the end, with its new value.</summary>
    private void SetContext(string name, ContextValue value)
    {
        _context.RemoveAll(p => Syntax.EqualsIgnoreCase(p.Name, name));
        _context.Add((name, value));
    }

    private void Complete(Func<string, string?> variable)
    {
        Command = _positional.Count > 0 ? _positional[0] : throw new UsageException("no command");
        Host = _positional.Count > 1 ? _positional[1] : throw new UsageException("no host");
        if (Transport == Transport.CredSsp && Package != SecurityPackage.Negotiate)
        {
            throw new UsageException("credssp always negotiates: leave --auth out");
        }

        if (Transport == Transport.CredSsp && Backend == SecurityBackend.System)
        {
            throw new UsageException("credssp works with --sspi sspi-rs only");
        }

        // Not somebody else than whom the password is for.
        if (_user is null && _password is not null)
        {
            throw new UsageException("--password needs --user");
        }

        if (_user is "")
        {
            throw new UsageException("--user is empty");
        }

        if (IsJson && ServerReport.Namespace(Command) is null)
        {
            throw new UsageException("--json is for the commands from overview to machines");
        }

        Rest = _positional[2..];
        var most = Command switch
        {
            "query" or "get" or "watch" or "associators" or "references" or "delete" or "classes" or "class" => 1,
            "identify" => 0,
            _ when ServerReport.Namespace(Command) is not null => 0,
            _ => int.MaxValue,
        };
        if (Rest.Count > most)
        {
            throw new UsageException("too many arguments: one with spaces needs quotes");
        }

        if (Command == "identify")
        {
            Transport = Transport == Transport.Dcom ? Transport.WinRm : Transport;
            if (_user is null)
            {
                return;
            }
        }

        if (_user is null && Backend == SecurityBackend.System)
        {
            IsCurrentUser = true;
            return;
        }

        var user = _user ?? throw new UsageException("--user is required");
        var password = _password ?? variable("IRONWMI_PASSWORD")
            ?? throw new UsageException("--password or $IRONWMI_PASSWORD is required");
        Credential = user.Split('\\', 2) is [var domain, var name]
            ? new NetworkCredential(name, password, domain)
            : new NetworkCredential(user, password);
    }
}
