using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;

namespace Devolutions.IronSsh.Cli;

/// <summary>The login, from the command line, the environment, an <c>ssh_config</c> file and the terminal.</summary>
internal sealed partial class Tool
{
    /// <summary>Everything that a login needs.</summary>
    private sealed record Login(string Host, int Port, SshClientOptions Options);

    private const string NotDelegated = "delegation was not given, so the server cannot act as the user: Credential Guard on this "
        + "computer is the usual reason, or the domain does not trust the server for it";

    private async Task<SshClient> ConnectAsync(Arguments args, CancellationToken cancellationToken)
    {
        var login = await PrepareLoginAsync(args, cancellationToken);
        try
        {
            var client = await SshClient.ConnectAsync(login.Host, login.Port, login.Options, cancellationToken);
            if (args.Delegates && !client.IsDelegated)
            {
                await ReportAsync(NotDelegated);
            }

            return client;
        }
        catch (SshException e) when (e.Error == SshError.HostKeyRejected
            && e.Details is { HostKeyStatus: KnownHostStatus.Changed, HostKey: { } key })
        {
            throw new ToolException(
                $"the host key of {login.Host} is not the known one: it may be another server. It has {Describe(key)}", e);
        }
    }

    private async Task<Login> PrepareLoginAsync(Arguments args, CancellationToken cancellationToken)
    {
        var host = args.ConfigFile is { } path ? await ReadConfigAsync(path, args) : new HostConfig { HostName = args.Host };
        if (host.ProxyJump.Count != 0)
        {
            throw new ToolException("ProxyJump is not supported by this tool");
        }

        var port = args.Port ?? host.Port ?? 22;
        var user = args.User ?? host.User ?? SshConfigFile.LocalUser;
        var password = Variable("IRONSSH_PASSWORD");
        if (args.UsesKerberos && !args.UsesCurrentUser)
        {
            password ??= Terminal?.Ask($"Password of {Printable(user)}: ", echo: false)
                ?? throw new ToolException("--kerberos needs $IRONSSH_PASSWORD");
        }

        var credentials = new ClientCredentials(user)
        {
            Password = password,
            PrivateKeys =
            [
                .. args.Identities.Select(file => ReadKey(file, isRequired: true)).OfType<UserKey>(),
                .. host.IdentityFiles.Select(file => ReadKey(SshConfigFile.ExpandHome(file), isRequired: false)).OfType<UserKey>(),
            ],
        };
        var config = host.Apply(new ClientConfig(credentials, GetHostKeyPolicy(args, host, port))
        {
            Algorithms = args.AllowsLegacy ? NativeAlgorithms.Default.WithLegacy() : NativeAlgorithms.Default,
        });
        if (args.UsesKerberos)
        {
            config = config with { AuthMethods = [AuthMethodKind.GssapiWithMic, .. config.AuthMethods] };
        }

        SshAgent? agent = args.UsesAgent ? await SshAgent.ConnectAsync(cancellationToken: cancellationToken) : null;
        return new Login(host.HostName, port, new SshClientOptions(config)
        {
            ConnectTimeout = args.ConnectTimeout
                ?? (host.ConnectTimeout is { } seconds and > 0 and < 86400
                    ? TimeSpan.FromSeconds(seconds)
                    : TimeSpan.FromSeconds(30)),
            Agent = agent,
            Kerberos = args.UsesKerberos
                ? new SshKerberosOptions(args.UsesCurrentUser ? null : new NetworkCredential(user, password), host.HostName)
                {
                    UseCurrentUser = args.UsesCurrentUser,
                    Backend = args.Backend,
                    Delegate = args.Delegates,
                    KdcUrl = args.Kdc,
                    KdcCertificateAuthorities = args.KdcAuthorities is { } file ? LoadCertificates(file) : null,
                }
                : null,
            HostKeyCallback = config.HostKeyPolicy is HostKeyPolicy.Ask
                ? (question, _) => new(ConfirmHostKeyAsync(GetKnownHostsFiles(args, host).FirstOrDefault(), question))
                : null,

            // Without a terminal, only the password of the environment counts.
            PasswordCallback = Terminal is null
                ? null
                : (_, _) => ValueTask.FromResult(Terminal.Ask($"Password of {Printable(user)}@{Printable(args.Host)}: ", echo: false)),
            PromptCallback = Terminal is null || password is not null
                ? null
                : (question, _) => ValueTask.FromResult(Answer(question)),
            BannerCallback = text =>
            {
                var banner = System.Text.Encoding.UTF8.GetBytes(Printable(text, keepsLines: true));
                ErrorOutput.Write(banner);
            },
        });
    }

    private async Task<HostConfig> ReadConfigAsync(string path, Arguments args)
    {
        var config = SshConfigFile.Load(SshConfigFile.ExpandHome(path), out var warnings);
        foreach (var warning in warnings)
        {
            await ReportAsync($"{path}:{warning.Line}: {warning.Message}");
        }

        return config.Resolve(args.Host, new MatchContext { User = args.User, LocalUser = SshConfigFile.LocalUser });
    }

    /// <summary>
    /// Reads a private key. One of a configuration may be missing, or need a passphrase that no one gives: it is left out, as by
    /// OpenSSH.
    /// </summary>
    private UserKey? ReadKey(string path, bool isRequired)
    {
        if (!isRequired && !File.Exists(path))
        {
            return null;
        }

        var text = File.ReadAllText(path);
        try
        {
            return UserKey.Parse(text, Variable("IRONSSH_PASSPHRASE"), NativeAlgorithms.Default);
        }
        catch (SshCryptoException e) when (Variable("IRONSSH_PASSPHRASE") is null && e.Message.Contains("passphrase", StringComparison.Ordinal))
        {
            var passphrase = Terminal?.Ask($"Passphrase of {path}: ", echo: false);
            return passphrase is { Length: > 0 }
                ? UserKey.Parse(text, passphrase, NativeAlgorithms.Default)
                : isRequired ? throw new ToolException($"{path}: {e.Message}: set $IRONSSH_PASSPHRASE", e) : null;
        }
        catch (SshCryptoException e)
        {
            throw new ToolException($"{path}: {e.Message}", e);
        }
    }

    private HostKeyPolicy GetHostKeyPolicy(Arguments args, HostConfig host, int port)
    {
        if (args.AcceptsAnyHostKey)
        {
            return new HostKeyPolicy.AcceptAny();
        }

        if (args.Fingerprint is not null)
        {
            return new HostKeyPolicy.Fingerprints([args.Fingerprint]);
        }

        var known = KnownHosts.Parse("");
        foreach (var path in GetKnownHostsFiles(args, host))
        {
            if (File.Exists(path))
            {
                known.Add(KnownHosts.Parse(File.ReadAllText(path), NativeAlgorithms.Default));
            }
        }

        return Terminal is null
            ? new HostKeyPolicy.Known(known, host.HostName, port)
            : new HostKeyPolicy.Ask(known, host.HostName, port);
    }

    private const string DefaultKnownHosts = "~/.ssh/known_hosts";

    /// <summary>The files to read the known hosts from. A new one goes to the first.</summary>
    private static List<string> GetKnownHostsFiles(Arguments args, HostConfig host)
    {
        IReadOnlyList<string> files = args.KnownHostsFile is { } chosen ? [chosen]
            : host.UserKnownHostsFiles.Count == 0 ? [DefaultKnownHosts]
            : [.. host.UserKnownHostsFiles.Where(file => !file.Equals("none", StringComparison.OrdinalIgnoreCase))];
        return [.. files.Select(SshConfigFile.ExpandHome)];
    }

    /// <param name="path">Where to remember the key; null for nowhere.</param>
    /// <param name="question">The key.</param>
    private async Task<bool> ConfirmHostKeyAsync(string? path, HostKeyQuestion question)
    {
        // A key that changed may be an attack: it takes an edit of the file to accept it.
        if (question.Status != KnownHostStatus.Unknown)
        {
            return false;
        }

        await ReportAsync($"The host key of {KnownHosts.HostName(question.Host, question.Port)} is not known: {Describe(question.Key)}");
        if (Terminal!.Ask(path is null ? "Connect? (yes/no) " : "Connect, and remember it? (yes/no) ", echo: true)?.Trim().ToLowerInvariant() is not "yes")
        {
            return false;
        }

        if (path is null)
        {
            return true;
        }

        if (Path.GetDirectoryName(path) is { Length: > 0 } directory)
        {
            Directory.CreateDirectory(directory);
        }

        var line = KnownHosts.FormatLine(KnownHosts.HostName(question.Host, question.Port), question.Key);
        var needsNewLine = File.Exists(path) && File.ReadAllText(path) is { Length: > 0 } text && !text.EndsWith('\n');
        await File.AppendAllTextAsync(path, (needsNewLine ? "\n" : "") + line.TrimEnd('\n') + "\n");
        return true;
    }

    private IReadOnlyList<string>? Answer(PromptQuestion question)
    {
        // The terminal says which side asks.
        if (question.Name.Length + question.Instruction.Length != 0)
        {
            ErrorOutput.Write(System.Text.Encoding.UTF8.GetBytes(
                Printable($"{question.Name}\n{question.Instruction}\n", keepsLines: true)));
        }

        var answers = new List<string>();
        foreach (var prompt in question.Prompts)
        {
            if (Terminal!.Ask($"(server) {Printable(prompt.Text)}", prompt.Echo) is not { } answer)
            {
                return null;
            }

            answers.Add(answer);
        }

        return answers;
    }

    private static string Describe(HostKey key) => $"{key.KeyType} {key.Fingerprint}";

    /// <summary>The certificates of a file: PEM, or one in DER.</summary>
    private static X509Certificate2Collection LoadCertificates(string path)
    {
        var bytes = File.ReadAllBytes(path);
        var certificates = new X509Certificate2Collection();
        try
        {
            if (bytes.AsSpan().StartsWith("0"u8))
            {
                certificates.Add(X509CertificateLoader.LoadCertificate(bytes));
            }
            else
            {
                certificates.ImportFromPem(Encoding.UTF8.GetString(bytes));
            }
        }
        catch (CryptographicException e)
        {
            throw new ToolException($"{path}: {e.Message}", e);
        }

        return certificates.Count != 0 ? certificates : throw new ToolException($"{path}: no certificate");
    }

    /// <summary>Connects as far as the host key, and refuses it.</summary>
    private async Task<int> PrintHostKeyAsync(Arguments args, CancellationToken cancellationToken)
    {
        var port = args.Port ?? 22;
        HostKey? key = null;
        var options = new SshClientOptions(
            new ClientCredentials("-"), new HostKeyPolicy.Ask(KnownHosts.Parse(""), args.Host, port))
        {
            ConnectTimeout = args.ConnectTimeout ?? TimeSpan.FromSeconds(30),
            HostKeyCallback = (question, _) =>
            {
                key = question.Key;
                return ValueTask.FromResult(false);
            },
        };
        try
        {
            using var client = await SshClient.ConnectAsync(args.Host, port, options, cancellationToken);
        }
        catch (SshException e) when (e.Error == SshError.HostKeyRejected && key is not null)
        {
        }

        await PrintAsync(KnownHosts.FormatLine(KnownHosts.HostName(args.Host, port), key!).TrimEnd('\n'));
        await ReportAsync(Describe(key!));
        return 0;
    }
}
