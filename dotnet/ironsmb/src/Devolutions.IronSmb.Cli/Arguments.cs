using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Cli;

/// <summary>The command line is wrong; without a message, it asks for help.</summary>
internal sealed class UsageException(string message = "") : Exception(message);

/// <summary>What the command line asks for.</summary>
internal sealed class Arguments
{
    public const string Usage = """
        Usage: ironsmb <command> <\\server[:port]\share[\path]> [path] [options]

        Commands:
          info                 negotiate, authenticate and connect; print what was negotiated
          shares               list the shares of the server (\\server is enough)
          resolve              follow the DFS links of a path and print where it lives
          ls                   list a directory
          stat                 show the metadata of a file or directory
          cat                  print a file to stdout
          get <local>          download a file
          put <local>          upload a file
          mkdir                create a directory (and its parents)
          rm                   delete a file
          rmdir                delete an empty directory
          mv <new-path>        rename within the share (new path relative to the share)
          watch                print changes in a directory and its subdirectories until interrupted

        Options:
          -u, --user <user>         user name (DOMAIN\user or user@REALM)
          -p, --password <pass>     password (default: $IRONSMB_PASSWORD)
              --current-user        authenticate as the current user, with Windows' own packages
              --sspi <library>      auto (default), sspi-rs or system (Windows', also for --user)
              --anonymous           authenticate as nobody, where the server allows it
              --package <name>      negotiate (default), ntlm or kerberos
              --spn <name>          service principal name (default: cifs/<server>)
              --kdc <url>           KDC URL, such as tcp://dc.example.com:88 or a KDC proxy
                                    (https://gateway.example.com/KdcProxy), whose certificate the system must trust
              --kdc-ca <file>       extra trusted CA certificate (PEM or DER) for a KDC proxy; may be repeated
              --host <host>         connect to this host or address instead of the server's name
              --min <dialect>       lowest dialect to offer (2.0.2)
              --max <dialect>       highest dialect to offer (3.1.1)
              --encrypt <mode>      auto (default), required or disabled
              --sign                require signing
              --compress            compress reads and writes on every share (SMB 3.1.1)
              --no-compression      do not negotiate compression
          -h, --help                print this help

        """;

    public required string Command { get; init; }

    /// <summary>The path as it was given.</summary>
    public required string Target { get; init; }

    public required UncPath Path { get; init; }

    /// <summary>The local path, or the new one, of the commands that take one.</summary>
    public string? SecondPath { get; private init; }

    public required SmbCredential Credential { get; init; }

    public required SmbClientOptions Options { get; init; }

    /// <param name="args">The command line.</param>
    /// <param name="variable">Reads an environment variable.</param>
    public static Arguments Parse(IReadOnlyList<string> args, Func<string, string?> variable)
    {
        var positional = new List<string>();
        string? user = null, password = null, spn = null;
        var isCurrentUser = false;
        var isAnonymous = false;
        var package = SecurityPackage.Negotiate;
        var backend = SecurityBackend.Auto;
        Uri? kdc = null;
        X509Certificate2Collection? authorities = null;
        var (minimum, maximum) = (Dialect.Smb202, Dialect.Smb311);
        var options = new SmbClientOptions();
        for (var index = 0; index < args.Count; index++)
        {
            var name = args[index];
            string Value() => ++index < args.Count ? args[index] : throw new UsageException($"{name} needs a value");
            switch (name)
            {
                case "-u" or "--user":
                    user = Value();
                    break;
                case "-p" or "--password":
                    password = Value();
                    break;
                case "--current-user":
                    isCurrentUser = true;
                    break;
                case "--anonymous":
                    isAnonymous = true;
                    break;
                case "--package":
                    package = ParseEnum<SecurityPackage>(name, Value());
                    break;
                case "--sspi":
                    backend = ParseBackend(name, Value());
                    break;
                case "--spn":
                    spn = Value();
                    break;
                case "--kdc":
                    kdc = Uri.TryCreate(Value(), UriKind.Absolute, out var url)
                        ? url
                        : throw new UsageException($"{name} needs a URL");
                    break;
                case "--kdc-ca":
                    authorities ??= [];
                    authorities.Add(LoadCertificate(Value()));
                    break;
                case "--host":
                    options = options with { Host = Value() };
                    break;
                case "--min":
                    minimum = ParseDialect(name, Value());
                    break;
                case "--max":
                    maximum = ParseDialect(name, Value());
                    break;
                case "--encrypt":
                    options = options with { Encryption = ParseEnum<EncryptionMode>(name, Value()) };
                    break;
                case "--sign":
                    options = options with { RequireSigning = true };
                    break;
                case "--compress":
                    options = options with { CompressData = true };
                    break;
                case "--no-compression":
                    options = options with { Compression = [] };
                    break;
                case "-h" or "--help":
                    throw new UsageException();
                case ['-', _, ..]:
                    throw new UsageException($"unknown option {NameOf(name)}");
                default:
                    positional.Add(name);
                    break;
            }
        }

        if (positional.Count == 0)
        {
            throw new UsageException("missing command");
        }

        var command = positional[0];
        var takesSecond = command switch
        {
            "get" or "put" or "mv" or "rename" => true,
            "info" or "shares" or "resolve" or "ls" or "dir" or "stat" or "cat" or "mkdir" or "rm" or "del" or "rmdir"
                or "watch" => false,
            _ => throw new UsageException($"unknown command {command}"),
        };
        if (positional.Count != (takesSecond ? 3 : 2))
        {
            throw new UsageException(
                positional.Count < 2 ? @"missing \\server\share path"
                : positional.Count == 2 ? $"{command} needs a second path"
                : "one argument too many");
        }

        if (!UncPath.TryParse(positional[1], out var path))
        {
            throw new UsageException($@"{positional[1]} is not a \\server\share path");
        }

        if (minimum > maximum)
        {
            throw new UsageException("--min is above --max");
        }

        // Nothing but the options means the current user or nobody: a script whose variable is empty must not sign in
        // as either.
        if (new[] { user is not null, isCurrentUser, isAnonymous }.Count(chosen => chosen) != 1
            || (user is null && password is not null)
            || user is { Length: 0 })
        {
            throw new UsageException("one of --user (with a password), --current-user and --anonymous is needed");
        }

        if (user is null && kdc is not null)
        {
            throw new UsageException("--kdc is for --user: Windows finds the KDC of the current user itself");
        }

        var credential = isAnonymous ? SmbCredential.Anonymous
            : isCurrentUser ? SmbCredential.CurrentUser
            : new SmbCredential(new NetworkCredential(user, password ?? variable("IRONSMB_PASSWORD")));
        return new Arguments
        {
            Command = command,
            Target = positional[1],
            Path = path,
            SecondPath = takesSecond ? positional[2] : null,
            Credential = credential with
            {
                Package = package,
                Backend = backend,
                KdcUrl = kdc,
                KdcCertificateAuthorities = authorities,
                ServicePrincipalName = spn,
            },
            Options = options.WithDialectRange(minimum, maximum) with
            {
                Port = path.Port ?? SmbClientOptions.DefaultPort,
            },
        };
    }

    private static T ParseEnum<T>(string option, string value)
        where T : struct, Enum => Enum.GetNames<T>().Contains(value, StringComparer.OrdinalIgnoreCase)
        ? Enum.Parse<T>(value, ignoreCase: true)
        : throw new UsageException(
            $"{option} is one of {string.Join(", ", Enum.GetNames<T>()).ToLowerInvariant()}, not {value}");

    /// <summary>
    /// An unknown option as an error shows it: without a value that was put to it, as in <c>--password=secret</c> or
    /// <c>-psecret</c>.
    /// </summary>
    private static string NameOf(string option)
    {
        var end = option.StartsWith("--", StringComparison.Ordinal) ? option.IndexOf('=', StringComparison.Ordinal) : 2;
        return end >= 0 && end < option.Length ? $"{option[..end]}..." : option;
    }

    /// <summary>The names of the Rust tool.</summary>
    private static SecurityBackend ParseBackend(string option, string value) => value.ToLowerInvariant() switch
    {
        "auto" => SecurityBackend.Auto,
        "sspi-rs" => SecurityBackend.Portable,
        "system" => SecurityBackend.System,
        _ => throw new UsageException($"{option} is one of auto, sspi-rs, system, not {value}"),
    };

    private static X509Certificate2 LoadCertificate(string file)
    {
        try
        {
            return X509CertificateLoader.LoadCertificateFromFile(file);
        }
        catch (CryptographicException e)
        {
            throw new UsageException($"cannot read {file}: {e.Message}");
        }
    }

    private static Dialect ParseDialect(string option, string value) => Dialects.TryParse(value, out var dialect)
        ? dialect
        : throw new UsageException($"{option} is a dialect such as 3.1.1, not {value}");
}
