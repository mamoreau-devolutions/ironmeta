using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;

namespace Devolutions.IronPosh.Cli;

/// <summary>The command line is wrong; without a message, the user asked for help.</summary>
internal sealed class UsageException(string message = "") : Exception(message);

/// <summary>The parsed command line.</summary>
internal sealed class Arguments
{
    public const string Usage = """
        Usage: ironposh run <script> [name=value ...] [options]
               ironposh file <path> [name=value ...] [options]
               ironposh shell [options]

        Commands:
          run      run a script, and print its output as PowerShell formats it
          file     run the script in a file of this computer
          shell    read commands from the standard input, a line each, and run them in one session

        A name=value is a parameter of the script. The value is a text, unless it is $true, $false, $null or an integer;
        'quotes' make it a text.

        Where it runs:
          -c, --computer <host[:port]>  a server, over WinRM; without it, the PowerShell of this computer
              --powershell <program>    without -c: pwsh or powershell (default: the first there is)
              --configuration <name>    the session configuration, such as PowerShell.7
              --no-profile              does not load the profile of the user

        Options:
          -u, --user <user>             DOMAIN\user, user@REALM or user
          -p, --password <password>     password (default: $IRONPOSH_PASSWORD)
              --current-user            Windows: signs in as the current user
              --auth <package>          negotiate (default), ntlm, kerberos, credssp or basic
              --sspi <library>          the security library: auto (default), sspi-rs, or system, that of Windows,
                                        which finds the KDC itself and has no credssp; auto is system for the current
                                        user, and sspi-rs for an account
              --kdc <url>               the KDC, such as tcp://dc.example.com:88, or a KDC proxy
              --https                   HTTPS, port 5986
              --ca <file>               HTTPS: trust this CA certificate (PEM or DER)
              --insecure                HTTPS: accept any certificate
              --allow-cleartext         basic: send the password without TLS
              --allow-ntlm-delegation   credssp: give the password after NTLM too, which does not prove the name of the
                                        server; by default only after Kerberos, or over HTTPS with a verified certificate
              --connections <n>         the most connections (default 3)
              --robust                  go on when a connection is lost
              --secret <name>=<var>     a SecureString parameter with the value of an environment variable
              --raw                     print objects as text instead of formatting them

        """;

    private readonly List<KeyValuePair<string, object?>> _parameters = [];

    private Arguments()
    {
    }

    public string Command { get; private set; } = "";

    /// <summary>The script, or the path of its file.</summary>
    public string Script { get; private set; } = "";

    public IReadOnlyList<KeyValuePair<string, object?>> Parameters => _parameters;

    public bool IsRaw { get; private set; }

    /// <summary>The server where the script runs; null for the PowerShell of this computer.</summary>
    public WinRmShellOptions? Server { get; private set; }

    /// <summary>Where the script runs.</summary>
    public Func<IPsrpTransport> Transport { get; private set; } = () => LocalPowerShell.Start();

    public static Arguments Parse(IReadOnlyList<string> args, Func<string, string?> variable)
    {
        var result = new Arguments();
        var positional = new List<string>();
        string? computer = null, user = null, password = null, program = null, configuration = null, kdc = null, ca = null;
        var (isCurrentUser, isHttps, isInsecure, allowsCleartext, noProfile, isRobust) = (false, false, false, false, false, false);
        var allowsNtlmDelegation = false;
        var connections = 3;
        var authentication = WinRmAuthentication.Negotiate;
        SecurityBackend? backend = null;
        for (var i = 0; i < args.Count; i++)
        {
            switch (args[i])
            {
                case "-h" or "--help":
                    throw new UsageException();
                case "-c" or "--computer":
                    computer = Value();
                    break;
                case "--powershell":
                    program = Value();
                    break;
                case "--configuration":
                    configuration = Value();
                    break;
                case "--no-profile":
                    noProfile = true;
                    break;
                case "-u" or "--user":
                    user = Value();
                    break;
                case "-p" or "--password":
                    password = Value();
                    break;
                case "--current-user":
                    isCurrentUser = true;
                    break;
                case "--auth":
                    authentication = Value() switch
                    {
                        "negotiate" => WinRmAuthentication.Negotiate,
                        "ntlm" => WinRmAuthentication.Ntlm,
                        "kerberos" => WinRmAuthentication.Kerberos,
                        "credssp" => WinRmAuthentication.CredSsp,
                        "basic" => WinRmAuthentication.Basic,
                        var other => throw new UsageException($"unknown authentication {other}"),
                    };
                    break;
                case "--sspi":
                    backend = Value() switch
                    {
                        "auto" => SecurityBackend.Auto,
                        "sspi-rs" => SecurityBackend.Portable,
                        "system" => SecurityBackend.System,
                        var other => throw new UsageException($"--sspi is one of auto, sspi-rs, system, not {other}"),
                    };
                    break;
                case "--kdc":
                    kdc = Value();
                    break;
                case "--https":
                    isHttps = true;
                    break;
                case "--ca":
                    ca = Value();
                    break;
                case "--insecure":
                    isInsecure = true;
                    break;
                case "--allow-cleartext":
                    allowsCleartext = true;
                    break;
                case "--allow-ntlm-delegation":
                    allowsNtlmDelegation = true;
                    break;
                case "--connections":
                    connections = int.TryParse(Value(), NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0
                        ? n
                        : throw new UsageException("--connections takes a number");
                    break;
                case "--robust":
                    isRobust = true;
                    break;
                case "--secret":
                    var (name, from) = Split(Value(), "--secret takes a <name>=<var>");
                    var secret = variable(from)
                        ?? throw new UsageException($"the environment has no variable for --secret {name}");
                    result._parameters.Add(new(name, PsSecureString.From(secret)));
                    break;
                case "--raw":
                    result.IsRaw = true;
                    break;

                // A script may begin with an operator, such as -join, but not with two dashes and a name.
                case ['-', _, ..] unknown when positional is not ["run"] || unknown is ['-', '-', >= 'a' and <= 'z', ..]:
                    throw new UsageException($"unknown option {NameOf(unknown)}");
                default:
                    positional.Add(args[i]);
                    break;
            }

            string Value() => ++i < args.Count ? args[i] : throw new UsageException($"{args[i - 1]} needs a value");
        }

        result.Command = positional.Count > 0 ? positional[0] : throw new UsageException();
        switch (result.Command)
        {
            case "run" or "file" when positional.Count < 2:
                throw new UsageException($"{result.Command} needs {(result.Command == "run" ? "a script" : "a path")}");
            case "run" or "file":
                result.Script = positional[1];
                result._parameters.AddRange(positional.Skip(2).Select(p => Split(p, "a parameter of the script is not a name=value")).Select(
                    p => new KeyValuePair<string, object?>(p.Name, ParseValue(p.Value))));
                break;
            case "shell" when positional.Count == 1:
                break;
            case "shell":
                throw new UsageException("shell takes no arguments");
            default:
                throw new UsageException("the command is not run, file or shell");
        }

        if (computer is null)
        {
            if (user is not null || isCurrentUser || isHttps || configuration is not null || backend is not null)
            {
                throw new UsageException("the options of a server need --computer");
            }

            result.Transport = () => LocalPowerShell.Start(program is null ? new() : new() { Executables = [program] });
            return result;
        }

        var options = new WinRmShellOptions
        {
            Connection = Connection(),
            NoProfile = noProfile,
            RobustConnections = isRobust,
        };
        if (configuration is not null)
        {
            options = options with { ConfigurationName = configuration };
        }

        result.Server = options;
        result.Transport = () => new WinRmShellTransport(options);
        return result;

        WinRmOptions Connection()
        {
            var (host, port) = HostAndPort(computer);
            if (!isCurrentUser && user is null)
            {
                throw new UsageException("a server needs --user or --current-user");
            }

            password ??= variable("IRONPOSH_PASSWORD");
            if (!isCurrentUser && password is null)
            {
                throw new UsageException("there is no password: use --password or $IRONPOSH_PASSWORD");
            }

            if (authentication == WinRmAuthentication.CredSsp && backend == SecurityBackend.System)
            {
                throw new UsageException("credssp works with --sspi sspi-rs only");
            }

            return new WinRmOptions
            {
                ServerName = host,
                Port = port,
                Authentication = authentication,
                Backend = backend ?? SecurityBackend.Auto,
                UseCurrentUser = isCurrentUser,
                Credential = isCurrentUser ? null : Credential(user!, password!),
                KdcUrl = kdc is null ? null : Uri.TryCreate(kdc, UriKind.Absolute, out var url)
                    ? url
                    : throw new UsageException("the value of --kdc is not a URL"),
                UseTls = isHttps,
                TlsOptions = new()
                {
                    TrustServerCertificate = isInsecure,
                    CertificateAuthorities = ca is null ? null : Certificates(ca),
                },
                AllowCleartextPassword = allowsCleartext,
                AllowNtlmDelegation = allowsNtlmDelegation,
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                MaxConnections = connections,
                UserAgent = "ironposh",
            };
        }
    }

    /// <summary>
    /// An unknown option as an error shows it: without a value that was put to it, as in <c>--password=secret</c> or
    /// <c>-psecret</c>. The other errors do not repeat what may be a password in the wrong place either.
    /// </summary>
    private static string NameOf(string option)
    {
        var end = option.StartsWith("--", StringComparison.Ordinal) ? option.IndexOf('=', StringComparison.Ordinal) : 2;
        return end >= 0 && end < option.Length ? $"{option[..end]}..." : option;
    }

    private static (string Name, string Value) Split(string text, string error) => text.IndexOf('=') is > 0 and var index
        ? (text[..index], text[(index + 1)..])
        : throw new UsageException(error);

    private static object? ParseValue(string text) => text switch
    {
        "$null" => null,
        _ when text.Equals("$true", StringComparison.OrdinalIgnoreCase) => true,
        _ when text.Equals("$false", StringComparison.OrdinalIgnoreCase) => false,
        ['\'', .. var quoted, '\''] => quoted,
        _ when int.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var small) => small,
        _ when long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var large) => large,
        _ => text,
    };

    private static (string Host, int? Port) HostAndPort(string text)
    {
        // An IPv6 address has its own colons, and brackets when there is a port.
        if (text.StartsWith('['))
        {
            var end = text.IndexOf(']');
            return end < 0 ? throw new UsageException("the value of --computer is not a host")
                : end == text.Length - 1 ? (text[1..end], null)
                : (text[1..end], Port(text[(end + 2)..]));
        }

        var colon = text.IndexOf(':');
        return colon < 0 || colon != text.LastIndexOf(':') ? (text, null) : (text[..colon], Port(text[(colon + 1)..]));

        static int Port(string port) =>
            ushort.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number > 0
                ? number
                : throw new UsageException("the port of --computer is not one");
    }

    private static NetworkCredential Credential(string user, string password) => user.IndexOf('\\') is >= 0 and var index
        ? new NetworkCredential(user[(index + 1)..], password, user[..index])
        : new NetworkCredential(user, password);

    private static X509Certificate2Collection Certificates(string path)
    {
        try
        {
            var file = File.ReadAllBytes(path);
            var result = new X509Certificate2Collection();
            if (file.AsSpan().IndexOf("-----BEGIN"u8) >= 0)
            {
                result.ImportFromPem(Encoding.UTF8.GetString(file));
            }
            else
            {
                result.Add(X509CertificateLoader.LoadCertificate(file));
            }

            return result;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException
            or System.Security.Cryptography.CryptographicException)
        {
            throw new UsageException($"{path}: {e.Message}");
        }
    }
}
