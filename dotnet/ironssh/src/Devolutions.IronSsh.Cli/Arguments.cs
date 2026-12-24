using System.Globalization;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSsh.Cli;

/// <summary>The command line is wrong. Without a message, the user asked for help.</summary>
internal sealed class UsageException(string message = "") : Exception(message);

/// <summary>What the command line says.</summary>
internal sealed class Arguments
{
    public const string Usage = """
        usage: ironssh <command> [options] [user@]host[:port] [arguments]

        commands:
          exec HOST COMMAND...     run a command, with its input, output and exit code
          shell HOST               open a shell
          sftp HOST ls [PATH]      list a directory
          sftp HOST get REMOTE [LOCAL]
          sftp HOST put LOCAL [REMOTE]
          sftp HOST rm|mkdir|rmdir PATH
          sftp HOST mv FROM TO
          forward HOST             keep the forwardings of -L, -R and -D open
          keyscan HOST             print the host key, as a line of known_hosts
          proxy HOST               let clients log in to HOST with the password $IRONSSH_PROXY_PASSWORD,
                                   and the credentials of this command line

        login:
          -l, --user USER          the user
          -p, --port PORT          the port
          -i, --identity FILE      a private key, OpenSSH, PEM or PuTTY (repeatable)
          -A, --agent              use the keys of the SSH agent
              --forward-agent      let the server use the SSH agent
              --kerberos           log in with Kerberos, with the password of the account
              --current-user       log in with Kerberos as the current Windows user
              --sspi LIBRARY       that of Kerberos: auto (default), sspi-rs or system (Windows', also with a password)
              --delegate           log in with Kerberos and let the server act as the user, with Windows' library
              --kdc URL            the KDC, tcp://host:port, or a KDC proxy, https://host/KdcProxy
              --kdc-ca FILE        certificates to trust for that KDC proxy, PEM or DER, besides the system's
          -F, --config FILE        an ssh_config file
              --legacy             also use the weak algorithms of old servers
              --timeout SECONDS    the time to connect (30)
          The password comes from $IRONSSH_PASSWORD, and the passphrase of the keys from $IRONSSH_PASSPHRASE.
          Without them, they are asked for on a terminal.

        host keys:
              --known-hosts FILE   the known hosts (~/.ssh/known_hosts)
              --fingerprint FP     accept this host key only, SHA256:...
              --accept-any-host-key

        sessions:
          -t, --tty                give the command a terminal
          -L [ADDRESS:]PORT:HOST:PORT   forward a local port
          -R [ADDRESS:]PORT:HOST:PORT   forward a port of the server
          -D [ADDRESS:]PORT             a SOCKS proxy

        proxy:
              --listen ADDRESS:PORT     where to listen (127.0.0.1:2222)
              --host-key FILE           the host key of the proxy; without it, a new one each time
              --deny TEXT               refuse the commands that contain it
              --record DIRECTORY        record the sessions, as asciicast files
              --read-only               let SFTP change nothing
              --no-forwarding           refuse the forwardings

        """;

    /// <summary>A forwarding: where to listen, and the destination, if it is fixed.</summary>
    public sealed record Forwarding(string Address, int Port, string Host, int HostPort)
    {
        public static Forwarding Parse(string option, string text, bool hasDestination)
        {
            var parts = Split(text);
            var count = hasDestination ? 3 : 1;
            if (parts.Count != count && parts.Count != count + 1)
            {
                throw new UsageException($"{option}: not a forwarding");
            }

            var address = parts.Count > count ? parts[0] : "127.0.0.1";
            parts = parts[^count..];
            return hasDestination
                ? new Forwarding(address, ParsePort(option, parts[0], 0), parts[1], ParsePort(option, parts[2], 1))
                : new Forwarding(address, ParsePort(option, parts[0], 0), "", 0);
        }

        /// <summary>The parts between colons, where brackets hold an IPv6 address together.</summary>
        private static List<string> Split(string text)
        {
            var parts = new List<string>();
            while (true)
            {
                var close = text.StartsWith('[') ? text.IndexOf(']') : -1;
                var colon = text.IndexOf(':', Math.Max(close, 0));
                var part = colon < 0 ? text : text[..colon];
                parts.Add(close > 0 && close == part.Length - 1 ? part[1..^1] : part);
                if (colon < 0)
                {
                    return parts;
                }

                text = text[(colon + 1)..];
            }
        }
    }

    public string Command { get; private set; } = "";

    public string Host { get; private set; } = "";

    public IReadOnlyList<string> Operands { get; private set; } = [];

    public string? User { get; private set; }

    public int? Port { get; private set; }

    public List<string> Identities { get; } = [];

    public bool UsesAgent { get; private set; }

    public bool ForwardsAgent { get; private set; }

    public bool UsesKerberos { get; private set; }

    public bool UsesCurrentUser { get; private set; }

    public SecurityBackend Backend { get; private set; }

    public bool Delegates { get; private set; }

    public Uri? Kdc { get; private set; }

    public string? KdcAuthorities { get; private set; }

    public string? ConfigFile { get; private set; }

    public bool AllowsLegacy { get; private set; }

    public TimeSpan? ConnectTimeout { get; private set; }

    public string? KnownHostsFile { get; private set; }

    public string? Fingerprint { get; private set; }

    public bool AcceptsAnyHostKey { get; private set; }

    public bool HasTerminal { get; private set; }

    public List<Forwarding> LocalForwardings { get; } = [];

    public List<Forwarding> RemoteForwardings { get; } = [];

    public List<Forwarding> DynamicForwardings { get; } = [];

    public Forwarding Listen { get; private set; } = new("127.0.0.1", 2222, "", 0);

    public string? HostKeyFile { get; private set; }

    public string? Deny { get; private set; }

    public string? RecordDirectory { get; private set; }

    public bool IsReadOnly { get; private set; }

    public bool RefusesForwardings { get; private set; }

    public static Arguments Parse(IReadOnlyList<string> args)
    {
        var result = new Arguments();
        var operands = new List<string>();
        for (var i = 0; i < args.Count; i++)
        {
            // The command of the server, and its options, come after the host.
            var isRemote = operands.Count >= 2 && (operands[0] is "exec" or "sftp");
            if (isRemote || !args[i].StartsWith('-') || args[i] == "-")
            {
                operands.Add(args[i]);
                continue;
            }

            var option = args[i];
            switch (option)
            {
                case "-h" or "--help":
                    throw new UsageException();
                case "-l" or "--user":
                    result.User = Next();
                    break;
                case "-p" or "--port":
                    result.Port = ParsePort(option, Next(), 1);
                    break;
                case "-i" or "--identity":
                    result.Identities.Add(Next());
                    break;
                case "-A" or "--agent":
                    result.UsesAgent = true;
                    break;
                case "--forward-agent":
                    result.ForwardsAgent = true;
                    break;
                case "--kerberos":
                    result.UsesKerberos = true;
                    break;
                case "--current-user":
                    result.UsesCurrentUser = true;
                    result.UsesKerberos = true;
                    break;
                case "--sspi":
                    result.Backend = ParseBackend(option, Next());
                    break;
                case "--delegate":
                    result.Delegates = true;
                    result.UsesKerberos = true;
                    break;
                case "--kdc":
                    result.Kdc = Uri.TryCreate(Next(), UriKind.Absolute, out var kdc)
                        ? kdc
                        : throw new UsageException("--kdc needs a URL");
                    result.UsesKerberos = true;
                    break;
                case "--kdc-ca":
                    result.KdcAuthorities = Next();
                    break;
                case "-F" or "--config":
                    result.ConfigFile = Next();
                    break;
                case "--legacy":
                    result.AllowsLegacy = true;
                    break;
                case "--timeout":
                    result.ConnectTimeout = TimeSpan.FromSeconds(ParseNumber(option, Next(), 1, 86400));
                    break;
                case "--known-hosts":
                    result.KnownHostsFile = Next();
                    break;
                case "--fingerprint":
                    result.Fingerprint = Next();
                    break;
                case "--accept-any-host-key":
                    result.AcceptsAnyHostKey = true;
                    break;
                case "-t" or "--tty":
                    result.HasTerminal = true;
                    break;
                case "-L":
                    result.LocalForwardings.Add(Forwarding.Parse(option, Next(), hasDestination: true));
                    break;
                case "-R":
                    result.RemoteForwardings.Add(Forwarding.Parse(option, Next(), hasDestination: true));
                    break;
                case "-D":
                    result.DynamicForwardings.Add(Forwarding.Parse(option, Next(), hasDestination: false));
                    break;
                case "--listen":
                    result.Listen = Forwarding.Parse(option, Next(), hasDestination: false);
                    break;
                case "--host-key":
                    result.HostKeyFile = Next();
                    break;
                case "--deny":
                    result.Deny = Next();
                    break;
                case "--record":
                    result.RecordDirectory = Next();
                    break;
                case "--read-only":
                    result.IsReadOnly = true;
                    break;
                case "--no-forwarding":
                    result.RefusesForwardings = true;
                    break;
                default:
                    throw new UsageException($"unknown option {NameOf(option)}");
            }

            string Next() => ++i < args.Count ? args[i] : throw new UsageException($"{option} needs a value");
        }

        if (operands.Count == 0)
        {
            throw new UsageException();
        }

        result.Command = operands[0];
        if (operands.Count == 1)
        {
            throw new UsageException($"{result.Command} needs a host");
        }

        if (result.Command == "exec" && operands.Count > 2 && operands[2].StartsWith('-'))
        {
            // The server would get it as a command, and it may hold a password.
            throw new UsageException("the options come before the host");
        }

        result.ParseHost(operands[1]);
        result.Operands = operands[2..];
        return result;
    }

    /// <summary>
    /// An unknown option as an error shows it: without a value that was put to it, as in <c>--password=secret</c> or
    /// <c>-psecret</c>.
    /// </summary>
    private static string NameOf(string option)
    {
        var end = option.StartsWith("--", StringComparison.Ordinal) ? option.IndexOf('=', StringComparison.Ordinal) : 2;
        return end >= 0 && end < option.Length ? $"{option[..end]}..." : option;
    }

    private static SecurityBackend ParseBackend(string option, string value) => value.ToLowerInvariant() switch
    {
        "auto" => SecurityBackend.Auto,
        "sspi-rs" => SecurityBackend.Portable,
        "system" => SecurityBackend.System,
        _ => throw new UsageException($"{option} is one of auto, sspi-rs, system"),
    };

    /// <summary>Reads <c>user@host:port</c>. A user name may hold an <c>@</c>, and an IPv6 address is in brackets.</summary>
    private void ParseHost(string text)
    {
        if (text.Contains("://", StringComparison.Ordinal))
        {
            throw new UsageException("the host is not a URL");
        }

        var at = text.LastIndexOf('@');
        if (at >= 0)
        {
            User ??= text[..at];
            text = text[(at + 1)..];
        }

        var close = text.StartsWith('[') ? text.IndexOf(']') : -1;
        var colon = text.IndexOf(':', Math.Max(close, 0));
        if (colon >= 0 && (close > 0 || colon == text.LastIndexOf(':')))
        {
            var port = ParsePort("the port", text[(colon + 1)..], 1);
            Port ??= port;
            text = text[..colon];
        }

        Host = close > 0 ? text.Trim('[', ']') : text;
        if (Host.Length == 0)
        {
            throw new UsageException("the host is empty");
        }
    }

    private static int ParsePort(string option, string text, int minimum) => ParseNumber(option, text, minimum, 65535);

    /// <summary>The error does not show the text: it may be a password, in the wrong place.</summary>
    private static int ParseNumber(string option, string text, int minimum, int maximum) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            && number >= minimum && number <= maximum
            ? number
            : throw new UsageException($"{option}: not a number between {minimum} and {maximum}");
}
