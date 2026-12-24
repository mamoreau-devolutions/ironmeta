using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronRdWeb.Pdu;

namespace Devolutions.IronRdWeb.Server;

/// <summary>
/// An RD Web Access in memory, on a port of 127.0.0.1, until it is disposed of. It is for tests, not to protect anything.
/// </summary>
public sealed class FeedTestServer : IAsyncDisposable
{
    /// <summary>Where the login is.</summary>
    public const string LoginPath = "/RDWeb/FeedLogin/WebFeedLogin.aspx";

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _ending = new();
    private readonly Task _task;
    private readonly bool _isTls;
    private List<FeedServerRequest> _asked = [];

    private FeedTestServer(FeedServerOptions options)
    {
        Options = options;
        _isTls = options.Certificate is not null;
        _listener.Start();
        _task = AcceptAsync();
    }

    /// <summary>What the server has: it can change while it runs. The certificate stays.</summary>
    public FeedServerOptions Options { get; set; }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public Uri FeedUrl => Url(FeedDiscovery.FeedPath);

    /// <summary>The users of the cookies.</summary>
    internal Dictionary<string, string> Cookies { get; } = [];

    public static FeedTestServer Start(FeedServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new FeedTestServer(options);
    }

    /// <summary>
    /// The URL of <paramref name="path"/>, on <c>localhost</c> over TLS: certificates have names.
    /// </summary>
    public Uri Url(string path) =>
        new(FormattableString.Invariant($"{(_isTls ? "https://localhost" : "http://127.0.0.1")}:{Port}{path}"));

    /// <summary>The cookies are too old from now on.</summary>
    public void ForgetCookies()
    {
        lock (Cookies)
        {
            Cookies.Clear();
        }
    }

    /// <summary>What clients asked for since the last call.</summary>
    public IReadOnlyList<FeedServerRequest> TakeRequests() => Interlocked.Exchange(ref _asked, []);

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await _ending.CancelAsync().ConfigureAwait(false);
        _listener.Stop();
        await _task.ConfigureAwait(false);
        _ending.Dispose();
    }

    internal void Record(FeedServerRequest request)
    {
        lock (Cookies)
        {
            _asked.Add(request);
        }
    }

    private async Task AcceptAsync()
    {
        var connections = new List<Task>();
        try
        {
            for (var index = 0; ; index++)
            {
                var client = await _listener.AcceptTcpClientAsync(_ending.Token).ConfigureAwait(false);
                connections.Add(ServeAsync(client, index));
            }
        }
        catch (Exception e) when (e is OperationCanceledException or SocketException or ObjectDisposedException)
        {
            await Task.WhenAll(connections).ConfigureAwait(false);
        }
    }

    private async Task ServeAsync(TcpClient client, int index)
    {
        using var ownedClient = client;
        client.NoDelay = true;
        try
        {
            if (Options.Certificate is not { } certificate)
            {
                using var plain = new ServerConnection(this, client.GetStream(), index, null);
                await plain.RunAsync(_ending.Token).ConfigureAwait(false);
                return;
            }

            var tls = new TlsStream(client.GetStream());
            await using (tls.ConfigureAwait(false))
            {
                var settings = new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = certificate,
                    AllowTlsResume = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                };
                await tls.AuthenticateAsServerAsync(settings, _ending.Token).ConfigureAwait(false);
                var binding = ChannelBindings.TlsServerEndPoint(certificate.TargetCertificate);
                using var connection = new ServerConnection(this, tls, index, binding);
                await connection.RunAsync(_ending.Token).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is IOException or SocketException or AuthenticationException
            or OperationCanceledException or ObjectDisposedException)
        {
            // A client that goes away is no error of the server.
        }
    }
}
