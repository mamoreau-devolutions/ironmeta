using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Tests.Server;
using ClientIdentity = Devolutions.IronMsrpc.Proxy.ClientIdentity;

namespace Devolutions.IronWmi.Tests.Proxy;

/// <summary>
/// A <see cref="WmiDcomProxy"/> whose clients authenticate as bob. It is their connector: each connection goes to the proxy,
/// with the port it was for.
/// </summary>
internal sealed class DcomProxyHost : IStreamConnector, IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentBag<Task> _running = [];
    private readonly List<TcpListener> _listeners = [];

    public DcomProxyHost(DcomUpstream upstream, IDcomPolicy? policy = null)
        : this((_, _) => ValueTask.FromResult<DcomUpstream?>(upstream), policy)
    {
    }

    /// <param name="upstream">The server and the credentials.</param>
    /// <param name="policy">What clients may do.</param>
    /// <param name="minimum">The authentication level that they need.</param>
    /// <param name="kerberosKey">For clients of Kerberos.</param>
    /// <param name="account">The only account; <see cref="Bob"/> by default.</param>
    public DcomProxyHost(
        SelectDcomUpstream upstream,
        IDcomPolicy? policy = null,
        AuthLevel minimum = AuthLevel.None,
        KerberosServiceKey? kerberosKey = null,
        NetworkCredential? account = null) =>
        Proxy = new WmiDcomProxy(
            (client, token) =>
            {
                Clients.Enqueue(client);
                return upstream(client, token);
            },
            new RpcServerOptions
            {
                Accounts = [account ?? Bob],
                KerberosKey = kerberosKey,
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                MinimumAuthLevel = minimum,
                OnFailure = Failures.Enqueue,
            },
            policy)
        {
            OnDenied = (_, call, reason) => Denials.Enqueue((call, reason)),
        };

    public static NetworkCredential Bob { get; } = new("bob", "bob secret", "TEST");

    public WmiDcomProxy Proxy { get; }

    /// <summary>The clients that got a connection to the server.</summary>
    public ConcurrentQueue<ClientIdentity> Clients { get; } = [];

    public ConcurrentQueue<(WmiCall? Call, string Reason)> Denials { get; } = [];

    public ConcurrentQueue<Exception> Failures { get; } = [];

    /// <summary>The ports that clients asked for.</summary>
    public ConcurrentQueue<int> Ports { get; } = [];

    /// <summary>A test server, with its own account.</summary>
    public static DcomUpstream To(DcomHost host, string password = TestServer.Password) => To(host.Port, host, password);

    /// <summary>A test server of another process.</summary>
    public static DcomUpstream To(int port) => To(port, TcpStreamConnector.Instance, TestServer.Password);

    private static DcomUpstream To(int port, IStreamConnector connector, string password) => new(
        "127.0.0.1",
        new RpcConnectionOptions
        {
            Credential = new("alice", password, "TEST"),
            Package = SecurityPackage.Ntlm,
            TargetName = "host/testserver",
            Connector = new Redirect(port, connector),
        });

    /// <summary>For a client that goes through the proxy.</summary>
    public WmiClientOptions Client(int resolverPort) => new()
    {
        ServerName = "testserver",
        Host = "127.0.0.1",
        ResolverPort = resolverPort,
        Authentication = SecurityPackage.Ntlm,
        Credential = Bob,
        Connector = this,
    };

    public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        Ports.Enqueue(port);
        var (client, server) = Duplex.Create();
        _running.Add(ServeAsync(server, port));
        return ValueTask.FromResult(new ConnectedStream(client));
    }

    /// <summary>
    /// Listens on another loopback address and the port of a test server, for the clients that have no connector: they find
    /// the objects on that port too.
    /// </summary>
    /// <returns>The address.</returns>
    public string Listen(int port)
    {
        var address = IPAddress.Parse("127.0.0.2");
        var listener = new TcpListener(address, port);
        listener.Start();
        _listeners.Add(listener);
        _running.Add(Proxy.ListenAsync(listener, port, _stop.Token));
        return $"{address}";
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        try
        {
            await Task.WhenAll(_running).WaitAsync(TimeSpan.FromMinutes(1));
        }
        catch (OperationCanceledException)
        {
        }

        _listeners.ForEach(l => l.Dispose());
        _stop.Dispose();
    }

    private async Task ServeAsync(Stream stream, int port)
    {
        try
        {
            await Proxy.ServeAsync(new StreamTransport(stream), port, _stop.Token);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Failures.Enqueue(e);
        }
    }

    /// <summary>Checks the port that the proxy goes to.</summary>
    private sealed class Redirect(int expected, IStreamConnector connector) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
            port == expected
                ? connector.ConnectAsync(host, port, cancellationToken)
                : throw new IOException($"the proxy connects to port {port}");
    }
}
