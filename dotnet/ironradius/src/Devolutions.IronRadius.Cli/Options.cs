using System.Globalization;
using System.Net;
using Devolutions.IronRadius.Pdu;

namespace Devolutions.IronRadius.Cli;

/// <summary>What the command line says is wrong.</summary>
internal sealed class UsageException(string message) : Exception(message);

/// <summary>The command line, taken apart.</summary>
internal sealed class Options
{
    public const string Usage = """
        Usage: ironradius <command> [options]

        Commands:
          login <user>            log in, and ask for what the server wants to know
          account <start|stop|update> <session>
                                  tell the server about a session
          status                  ask whether the server is there
          proxy                   forward the requests of clients to the server
          serve                   a test server, with the users of --user

        The server:
          -s, --server HOST[:PORT]  repeatable: the next one is for when the one before does not answer
          -t, --transport KIND      udp (default), tcp or tls
              --old-server          accept answers without Message-Authenticator: without TLS, who can change the
                                    traffic can then turn a refused login into an accepted one (CVE-2024-3596)
              --timeout SECONDS     how long to wait for a server (30)
              --ca FILE             trust this issuer, and no other
              --server-name NAME    the name in the server's certificate
              --cert FILE --key FILE  the client's certificate and key; for proxy and serve with --listen-tls, the
                                    certificate of this side

        login and account:
          -m, --method METHOD       pap (default), chap or mschapv2
          -a, --attribute NAME=VALUE  repeatable: text, a number, or 0x and hexadecimal digits

        proxy and serve:
          -v, --verbose                  tell what happens to the packets
          -l, --listen ADDRESS:PORT      UDP, repeatable
              --listen-tls ADDRESS:PORT  TLS, repeatable
              --client-ca FILE           TLS clients need a certificate of this issuer
              --client NETWORK           who may send requests, such as 10.0.0.0/8; repeatable
              --allow-user NAME          proxy: only these users; repeatable
              --user NAME                serve: with the password in IRONRADIUS_PASSWORD; repeatable
              --code CODE                serve: ask for this code after the password

        Environment:
          IRONRADIUS_SECRET         the secret shared with the server
          IRONRADIUS_CLIENT_SECRET  proxy and serve: the secret shared with the clients
          IRONRADIUS_PASSWORD       the password; login asks for it without it
        """;

    public List<string> Words { get; } = [];

    public List<string> Servers { get; } = [];

    public string Transport { get; private set; } = "udp";

    public bool IsOldServer { get; private set; }

    public TimeSpan? Timeout { get; private set; }

    public string? Ca { get; private set; }

    public string? ServerName { get; private set; }

    public string? Cert { get; private set; }

    public string? Key { get; private set; }

    public string Method { get; private set; } = "pap";

    public List<RadiusAttribute> Attributes { get; } = [];

    public List<IPEndPoint> Listen { get; } = [];

    public List<IPEndPoint> ListenTls { get; } = [];

    public string? ClientCa { get; private set; }

    public List<IPNetwork> Clients { get; } = [];

    public List<string> AllowedUsers { get; } = [];

    public List<string> Users { get; } = [];

    public string? Code { get; private set; }

    public bool IsVerbose { get; private set; }

    public static Options Parse(IReadOnlyList<string> args)
    {
        var options = new Options();
        for (var i = 0; i < args.Count; i++)
        {
            var name = args[i];
            string Value() => ++i < args.Count ? args[i] : throw new UsageException($"{name} needs a value");
            try
            {
                options.Read(name, Value);
            }
            catch (Exception e) when (e is FormatException or ArgumentException or OverflowException)
            {
                throw new UsageException($"{name}: {e.Message}");
            }
        }

        return options;
    }

    /// <summary><c>host</c>, <c>host:port</c>, <c>[address]:port</c> or an IPv6 address.</summary>
    public static (string Host, int? Port) SplitPort(string text)
    {
        var colon = text.LastIndexOf(':');
        if (colon < 0 || (text[..colon].Contains(':') && text[colon - 1] != ']'))
        {
            return (text, null);
        }

        return ushort.TryParse(text.AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            ? (text[..colon], port)
            : throw new UsageException($"`{text}` has a wrong port");
    }

    private static RadiusAttribute ParseAttribute(string text)
    {
        var equals = text.IndexOf('=');
        if (equals < 0)
        {
            throw new FormatException("an attribute is NAME=VALUE");
        }

        var value = text[(equals + 1)..];
        if (!AttributeKind.TryParse(text[..equals], out var kind))
        {
            throw new FormatException($"unknown attribute {text[..equals]}");
        }

        if (value.StartsWith("0x", StringComparison.Ordinal))
        {
            return new RadiusAttribute(kind, Convert.FromHexString(value.AsSpan(2)));
        }

        return !kind.IsText && uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            ? new RadiusAttribute(kind, number)
            : new RadiusAttribute(kind, value);
    }

    private void Read(string name, Func<string> value)
    {
        switch (name)
        {
            case "-s" or "--server":
                Servers.Add(value());
                break;
            case "-t" or "--transport":
                Transport = value();
                break;
            case "--old-server":
                IsOldServer = true;
                break;
            case "--timeout":
                Timeout = TimeSpan.FromSeconds((double)uint.Parse(value(), CultureInfo.InvariantCulture));
                break;
            case "--ca":
                Ca = value();
                break;
            case "--server-name":
                ServerName = value();
                break;
            case "--cert":
                Cert = value();
                break;
            case "--key":
                Key = value();
                break;
            case "-m" or "--method":
                Method = value();
                break;
            case "-a" or "--attribute":
                Attributes.Add(ParseAttribute(value()));
                break;
            case "-l" or "--listen":
                Listen.Add(IPEndPoint.Parse(value()));
                break;
            case "--listen-tls":
                ListenTls.Add(IPEndPoint.Parse(value()));
                break;
            case "--client-ca":
                ClientCa = value();
                break;
            case "--client":
                Clients.Add(RadiusPeerOptions.ParseNetwork(value()));
                break;
            case "--allow-user":
                AllowedUsers.Add(value());
                break;
            case "--user":
                Users.Add(value());
                break;
            case "--code":
                Code = value();
                break;
            case "-v" or "--verbose":
                IsVerbose = true;
                break;
            case ['-', ..]:
                throw new UsageException($"unknown option {name}");
            default:
                Words.Add(name);
                break;
        }
    }
}
