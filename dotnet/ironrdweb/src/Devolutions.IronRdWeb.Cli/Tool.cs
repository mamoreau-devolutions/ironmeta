using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronRdWeb.Pdu;
using Devolutions.IronRdWeb.Server;

namespace Devolutions.IronRdWeb.Cli;

/// <summary>The commands of <c>ironrdweb</c>.</summary>
internal sealed class Tool
{
    public required Stream Output { get; init; }

    public required TextWriter Error { get; init; }

    public required Func<string, string?> Variable { get; init; }

    /// <returns>The exit code: 0, or 1 for an error.</returns>
    public async Task<int> RunAsync(string[] args, CancellationToken cancellationToken)
    {
        if (args.Length == 0 || args.Contains("--help") || args.Contains("-h"))
        {
            await WriteLineAsync(Arguments.Usage);
            return 0;
        }

        try
        {
            await RunAsync(Arguments.Parse(args), cancellationToken);
            return 0;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return 0;
        }
        catch (Exception e) when (e is UsageException or FeedException or IOException or SocketException
            or HttpRequestException or AuthenticationException or TimeoutException or ArgumentException
            or CryptographicException or UnauthorizedAccessException or NotSupportedException)
        {
            await Error.WriteLineAsync($"error: {e.Message}");
            return 1;
        }
    }

    /// <summary>The names come from the server, and a terminal obeys control characters.</summary>
    private static string Printable(string text) => string.Concat(text.Select(c => char.IsControl(c) ? '\uFFFD' : c));

    private async Task RunAsync(Arguments arguments, CancellationToken cancellationToken)
    {
        switch (arguments.Words)
        {
            case ["list", var server]:
                using (var http = Connect(arguments))
                {
                    await ListAsync(Client(http, server, arguments), cancellationToken);
                }

                break;
            case ["rdp", var server, var name]:
                using (var http = Connect(arguments))
                {
                    await RdpAsync(Client(http, server, arguments), name, arguments.Gateway, cancellationToken);
                }

                break;
            case ["find", var address]:
                await WriteLineAsync(FeedDiscovery.TxtName(address));
                break;
            case ["find", _, var record]:
                await WriteLineAsync(FeedDiscovery.UrlFromTxt(record).AbsoluteUri);
                break;
            case ["serve"]:
                await ServeAsync(arguments.User ?? "user", cancellationToken);
                break;
            default:
                throw new UsageException("no such command: see --help");
        }
    }

    private FeedHttpClient Connect(Arguments arguments) => new(new FeedHttpOptions
    {
        Credential = arguments.User is { } user ? new NetworkCredential(user, Password(), arguments.Domain) : null,
        UseCurrentUser = arguments.User is null,
        Package = arguments.Package,
        KdcUrl = arguments.Kdc,
        Tls = new FeedTlsOptions
        {
            CertificateAuthorities = arguments.Authority is { } file
                ? [X509CertificateLoader.LoadCertificateFromFile(file)]
                : null,
        },
    });

    private static FeedClient Client(FeedHttpClient http, string server, Arguments arguments)
    {
        var url = !server.Contains("://", StringComparison.Ordinal) ? FeedDiscovery.FeedUrl(server)
            : Uri.TryCreate(server, UriKind.Absolute, out var given) ? given
            : throw new UsageException("the server is not a URL");
        return new FeedClient(http, url, new FeedOptions { AllowHttp = arguments.AllowHttp });
    }

    private string Password() =>
        Variable("IRONRDWEB_PASSWORD") ?? throw new UsageException("set IRONRDWEB_PASSWORD");

    private async Task ListAsync(FeedClient client, CancellationToken cancellationToken)
    {
        var workspace = await client.GetFeedAsync(cancellationToken);
        foreach (var publisher in workspace.Feed.Publishers)
        {
            await WriteLineAsync($"{Printable(publisher.Name)} ({Printable(publisher.Id)})");
            foreach (var resource in publisher.Resources)
            {
                var kind = resource.Kind switch
                {
                    FeedResource.RemoteApp => "app",
                    FeedResource.Desktop => "desktop",
                    _ => "other",
                };
                var folders = Printable(string.Join(", ", resource.Folders));
                await WriteLineAsync($"  {kind,-8} {Printable(resource.Name)}  [{Printable(resource.Id)}]  {folders}");
            }
        }
    }

    private async Task RdpAsync(FeedClient client, string name, string? gateway, CancellationToken cancellationToken)
    {
        var workspace = await client.GetFeedAsync(cancellationToken);
        var resource = workspace.Feed.Resources.FirstOrDefault(r => r.Id == name
                || r.Name.Equals(name, StringComparison.OrdinalIgnoreCase)
                || r.Alias.Equals(name, StringComparison.OrdinalIgnoreCase))
            ?? throw new UsageException("no such resource");
        var link = resource.RdpFile ?? throw new UsageException("the resource has no .rdp file");
        var file = await client.GetRdpFileAsync(workspace, link, cancellationToken);
        if (gateway is not null)
        {
            new RdpGatewayRewrite { Host = gateway }.Apply(file);
        }

        await Error.WriteLineAsync(file.IsSigned ? "signed (not checked)" : "not signed");
        await Output.WriteAsync(file.ToArray(), cancellationToken);
        await Output.FlushAsync(cancellationToken);
    }

    private async Task ServeAsync(string user, CancellationToken cancellationToken)
    {
        var files = new Dictionary<string, byte[]>();
        FeedResource Add(string id, string title, string kind)
        {
            var file = new RdpFile();
            file.Set("full address", "rds.example.com");
            if (kind == FeedResource.RemoteApp)
            {
                file.Set("remoteapplicationmode", 1);
                file.Set("remoteapplicationprogram", $"||{id}");
            }

            var path = $"/RDWeb/Pages/rdp/{id}.rdp";
            files[path] = file.ToArray();
            return new FeedResource
            {
                Id = id,
                Title = title,
                Kind = kind,
                Hosts = [new FeedHost("farm", FeedFile.Rdp(path))],
            };
        }

        var publisher = new FeedPublisher
        {
            Id = "rds.example.com",
            Name = "Test",
            Resources =
            [
                Add("notepad", "Notepad", FeedResource.RemoteApp),
                Add("desktop", "Desktop", FeedResource.Desktop),
            ],
        };
        await using var server = FeedTestServer.Start(new FeedServerOptions
        {
            Accounts = [new NetworkCredential(user, Password())],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Feed = new Feed { Version = SchemaVersion.V2_0, Publishers = [publisher] },
            Files = files,
        });
        await WriteLineAsync(server.FeedUrl.AbsoluteUri);
        await Task.Delay(Timeout.Infinite, cancellationToken);
    }

    private async Task WriteLineAsync(string line)
    {
        await Output.WriteAsync(Encoding.UTF8.GetBytes(line + Environment.NewLine));
        await Output.FlushAsync();
    }
}
