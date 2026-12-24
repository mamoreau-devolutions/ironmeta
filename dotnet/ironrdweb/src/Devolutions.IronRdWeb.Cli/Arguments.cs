using Devolutions.IronMeta.Security;

namespace Devolutions.IronRdWeb.Cli;

/// <summary>The command line is wrong.</summary>
internal sealed class UsageException(string message) : Exception(message);

/// <summary>The command line.</summary>
internal sealed class Arguments
{
    public const string Usage = """
        Usage: ironrdweb <command> [options]

        Commands:
          list <server | URL>             the resources of a feed
          rdp <server | URL> <resource>   the .rdp file of a resource, by its name, alias or ID, on standard output
          find <e-mail address> [TXT]     the DNS name with the feed of an address, or the feed in the text of that record
          serve                           a test server on 127.0.0.1, with a resource of each kind

        list and rdp:
          -u, --user NAME        with the password in IRONRDWEB_PASSWORD; without it, the current Windows user
          -d, --domain NAME
              --package NAME     negotiate (default), ntlm or kerberos
              --kdc URL          tcp://HOST:88, or https://HOST/KdcProxy
              --ca FILE          trust this certificate too
              --allow-http       http:// URLs: anybody on the way can read and change what comes
              --gateway HOST     rdp: go through this RD gateway, which takes out the signature of the file

        serve:
          -u, --user NAME        the user, with the password in IRONRDWEB_PASSWORD

        Environment:
          IRONRDWEB_PASSWORD     the password
        """;

    public List<string> Words { get; } = [];

    public string? User { get; private set; }

    public string Domain { get; private set; } = string.Empty;

    public SecurityPackage Package { get; private set; } = SecurityPackage.Negotiate;

    public Uri? Kdc { get; private set; }

    public string? Authority { get; private set; }

    public string? Gateway { get; private set; }

    public bool AllowHttp { get; private set; }

    public static Arguments Parse(string[] args)
    {
        var parsed = new Arguments();
        for (var i = 0; i < args.Length; i++)
        {
            var option = args[i];
            string Value() => ++i < args.Length ? args[i] : throw new UsageException($"{option} needs a value");
            switch (option)
            {
                case "-u" or "--user":
                    parsed.User = Value();
                    break;
                case "-d" or "--domain":
                    parsed.Domain = Value();
                    break;
                case "--package":
                    parsed.Package = Value() switch
                    {
                        "negotiate" => SecurityPackage.Negotiate,
                        "ntlm" => SecurityPackage.Ntlm,
                        "kerberos" => SecurityPackage.Kerberos,
                        var other => throw new UsageException($"unknown package {other}"),
                    };
                    break;
                case "--kdc":
                    parsed.Kdc = Uri.TryCreate(Value(), UriKind.Absolute, out var kdc)
                        ? kdc
                        : throw new UsageException("the KDC is not a URL");
                    break;
                case "--ca":
                    parsed.Authority = Value();
                    break;
                case "--gateway":
                    parsed.Gateway = Value();
                    break;
                case "--allow-http":
                    parsed.AllowHttp = true;
                    break;
                default:
                    if (option.StartsWith('-'))
                    {
                        throw new UsageException($"unknown option {option}");
                    }

                    parsed.Words.Add(option);
                    break;
            }
        }

        return parsed;
    }
}
