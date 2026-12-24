using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronRadius.Pdu;
using Devolutions.IronRadius.Proxy;
using Devolutions.IronRadius.Server;

namespace Devolutions.IronRadius.Cli;

/// <summary>The commands of <c>ironradius</c>.</summary>
internal sealed class Tool
{
    /// <summary>The server refused.</summary>
    private const int Refused = 2;

    public required TextReader Input { get; init; }

    public required TextWriter Output { get; init; }

    public required TextWriter Error { get; init; }

    public required Func<string, string?> Variable { get; init; }

    /// <returns>The exit code: 0, 2 when the server refused, or 1 for an error.</returns>
    public async Task<int> RunAsync(string[] args, CancellationToken cancellationToken)
    {
        if (args.Length == 0 || args.Contains("--help") || args.Contains("-h"))
        {
            await Output.WriteLineAsync(Options.Usage);
            return 0;
        }

        try
        {
            return await RunAsync(Options.Parse(args), cancellationToken) ? 0 : Refused;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return 0;
        }
        catch (Exception e) when (e is UsageException or IOException or SocketException or RadiusException
            or ArgumentException or CryptographicException or UnauthorizedAccessException or AuthenticationException)
        {
            await Error.WriteLineAsync($"error: {e.Message}");
            return 1;
        }
    }

    private static X509Certificate2Collection LoadCertificates(string path)
    {
        var bytes = File.ReadAllBytes(path);
        var certificates = new X509Certificate2Collection();
        if (bytes.AsSpan().IndexOf("-----BEGIN"u8) < 0)
        {
            certificates.Add(X509CertificateLoader.LoadCertificate(bytes));
        }
        else
        {
            certificates.ImportFromPem(Encoding.UTF8.GetString(bytes));
        }

        return certificates.Count > 0 ? certificates : throw new UsageException($"{path}: no certificate");
    }

    /// <summary>The certificates of a file, the first with its private key from another file.</summary>
    private static X509Certificate2Collection LoadCertificates(string path, string keyPath)
    {
        var certificates = LoadCertificates(path);
        var key = File.ReadAllBytes(keyPath);
        var pem = key.AsSpan().StartsWith("0"u8)
            ? PemEncoding.WriteString("PRIVATE KEY", key)
            : Encoding.UTF8.GetString(key);
        CryptographicOperations.ZeroMemory(key);
        using var withKey = X509Certificate2.CreateFromPem(certificates[0].ExportCertificatePem(), pem);

        // The TLS of Windows needs a key that is not only in memory.
        certificates[0] = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null);
        return certificates;
    }

    private async Task<bool> RunAsync(Options options, CancellationToken cancellationToken)
    {
        switch (options.Words)
        {
            case ["login", var user]:
                return await LogInAsync(options, user, cancellationToken);
            case ["account", var word, var session]:
                var status = word switch
                {
                    "start" => AccountingStatus.Start,
                    "stop" => AccountingStatus.Stop,
                    "update" => AccountingStatus.InterimUpdate,
                    _ => throw new UsageException($"unknown status {word}"),
                };
                await using (var client = CreateClient(options))
                {
                    await client.AccountAsync(status, session, options.Attributes, cancellationToken);
                }

                await Output.WriteLineAsync(RadiusCode.AccountingResponse.GetName());
                return true;
            case ["status"]:
                await using (var client = CreateClient(options))
                {
                    for (var i = 0; i < options.Servers.Count; i++)
                    {
                        var response = await client.GetStatusAsync(i, cancellationToken);
                        await Output.WriteLineAsync($"{options.Servers[i]}: {response.Code.GetName()}");
                    }
                }

                return true;
            case ["proxy"]:
                await using (var client = CreateClient(options))
                {
                    var policy = new RadiusPolicy { Users = options.AllowedUsers is { Count: > 0 } users ? users : null };
                    await ListenAsync(options, new RadiusProxy(client, policy) { Log = LogOf(options) }, cancellationToken);
                }

                return true;
            case ["serve"]:
                var password = Get("IRONRADIUS_PASSWORD");
                TestQuestion[] questions = options.Code is { } code ? [new TestQuestion("Code:", code)] : [];
                var known = options.Users.Distinct().Select(name => new TestUser(name, password) { Questions = questions });
                await ListenAsync(options, new TestServer(known), cancellationToken);
                return true;
            default:
                throw new UsageException("unknown command: see ironradius --help");
        }
    }

    private Secret Get(string name) => Variable(name) ?? throw new UsageException($"{name} is not set");

    private Action<string>? LogOf(Options options) => options.IsVerbose ? TextWriter.Synchronized(Error).WriteLine : null;

    private RadiusClient CreateClient(Options options)
    {
        var servers = new List<RadiusServer>();
        foreach (var text in options.Servers)
        {
            var (host, port) = Options.SplitPort(text);
            var server = options.Transport switch
            {
                "udp" => RadiusServer.OverUdp(host, Get("IRONRADIUS_SECRET")),
                "tcp" => RadiusServer.OverTcp(host, Get("IRONRADIUS_SECRET")),
                "tls" => RadiusServer.OverTls(host, CreateTls(options)),
                _ => throw new UsageException($"unknown transport {options.Transport}"),
            };
            if (port is { } given)
            {
                server = server with
                {
                    Port = given,
                    AccountingPort = server.Transport == RadiusTransport.Tls ? given : given + 1,
                };
            }

            servers.Add(server with
            {
                MessageAuthenticator = options.IsOldServer
                    ? MessageAuthenticatorPolicy.Optional
                    : MessageAuthenticatorPolicy.Required,
            });
        }

        if (servers.Count == 0)
        {
            throw new UsageException("--server is missing");
        }

        var retry = new RetryPolicy();
        return new RadiusClient(new RadiusClientOptions
        {
            Servers = servers,
            Retry = options.Timeout is { } timeout ? retry with { MaxDuration = timeout } : retry,
            Log = LogOf(options),
        });
    }

    private static RadiusTlsOptions CreateTls(Options options) => new()
    {
        CertificateAuthorities = options.Ca is { } ca ? LoadCertificates(ca) : null,
        ExcludeSystemRoots = options.Ca is not null,
        ServerName = options.ServerName,
        ClientCertificate = options is { Cert: { } cert, Key: { } key, ListenTls.Count: 0 }
            ? LoadCertificates(cert, key)[0]
            : null,
    };

    /// <summary>A line from the user.</summary>
    private async Task<Secret> AskAsync(string question, CancellationToken cancellationToken)
    {
        await Error.WriteAsync($"{question} ");
        await Error.FlushAsync(cancellationToken);
        return await Input.ReadLineAsync(cancellationToken) ?? throw new UsageException("no answer");
    }

    private async Task PrintAsync(RadiusResponse response)
    {
        await Output.WriteLineAsync(response.Code.GetName());
        foreach (var attribute in response.Attributes)
        {
            await Output.WriteLineAsync($"  {attribute}");
        }

        foreach (var value in response.Protected)
        {
            await Output.WriteLineAsync($"  {value}");
        }
    }

    private async Task<bool> LogInAsync(Options options, string user, CancellationToken cancellationToken)
    {
        await using var client = CreateClient(options);
        var password = Variable("IRONRADIUS_PASSWORD") is { } given
            ? given
            : await AskAsync("Password (shown as you type):", cancellationToken);
        var credential = options.Method switch
        {
            "pap" => RadiusCredential.Password(password),
            "chap" => RadiusCredential.Chap(password),
            "mschapv2" => RadiusCredential.MsChap2(password),
            _ => throw new UsageException($"unknown method {options.Method}"),
        };
        var outcome = await client.AuthenticateAsync(user, credential, options.Attributes, cancellationToken);
        while (outcome is RadiusOutcome.Challenged challenge)
        {
            var answer = await AskAsync(challenge.Response.ReplyMessage ?? "Code:", cancellationToken);
            outcome = await client.AnswerAsync(challenge, RadiusCredential.Password(answer), cancellationToken);
        }

        await PrintAsync(outcome.Response);
        if (outcome is RadiusOutcome.Rejected && outcome.Response.MsChapError is { } error)
        {
            await Output.WriteLineAsync($"  MS-CHAP-Error={error}");
        }

        return outcome is RadiusOutcome.Accepted;
    }

    private async Task ListenAsync(Options options, IRadiusHandler handler, CancellationToken cancellationToken)
    {
        if (options.Clients.Count == 0)
        {
            throw new UsageException("--client is missing");
        }

        if (options.Listen.Count + options.ListenTls.Count == 0)
        {
            throw new UsageException("--listen or --listen-tls is missing");
        }

        Secret secret = options.Listen.Count == 0 ? "not used over TLS" : Get("IRONRADIUS_CLIENT_SECRET");
        if (secret.IsEmpty)
        {
            throw new UsageException("IRONRADIUS_CLIENT_SECRET is empty");
        }

        var peers = options.Clients.Select(network => new RadiusPeerOptions(network.ToString(), network, secret));
        var listener = new RadiusListener([.. peers], handler) { Log = LogOf(options) };
        using var ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var tasks = new List<Task>();
        try
        {
            foreach (var address in options.Listen)
            {
                var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                socket.Bind(address);
                await Error.WriteLineAsync($"RADIUS on {socket.LocalEndPoint}");
                tasks.Add(listener.ServeUdpAsync(socket, RadiusService.Both, ending.Token));
            }

            if (options.ListenTls.Count > 0)
            {
                if (options is not { Cert: { } cert, Key: { } key })
                {
                    throw new UsageException("--listen-tls needs --cert and --key");
                }

                // Without the root, which clients have: on Windows, .NET installs what it gets in the user's store.
                var chain = LoadCertificates(cert, key);
                var certificate = SslStreamCertificateContext.Create(
                    chain[0],
                    [.. chain.Skip(1).Where(c => !c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData))],
                    offline: true);
                var clientCa = options.ClientCa is { } path ? LoadCertificates(path) : null;
                foreach (var address in options.ListenTls)
                {
                    var tcp = new TcpListener(address);
                    tcp.Start();
                    await Error.WriteLineAsync($"RADIUS over TLS on {tcp.LocalEndpoint}");
                    tasks.Add(listener.ServeTlsAsync(tcp, certificate, clientCa, RadiusService.Both, ending.Token));
                }
            }

            await await Task.WhenAny(tasks);
        }
        finally
        {
            await ending.CancelAsync();
            await Task.WhenAll(tasks).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }
}
