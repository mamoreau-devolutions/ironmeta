using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Proxy;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Server;

namespace Devolutions.IronSql.Tests.Proxy;

/// <summary>What the server got to log in with.</summary>
internal sealed record SeenLogin(LoginRequest Request)
{
    public Login7 Login => Request.Login;

    public string? UserName => (Request.Credentials as LoginCredentials.SqlLogin)?.UserName;
}

/// <summary>A server that answers a batch with its text, and a call with the name of the procedure.</summary>
internal sealed class EchoServer : IAsyncDisposable
{
    public const string UserName = "app";
    public const string Password = "Server-Passw0rd";

    private readonly ConcurrentQueue<SeenLogin> _logins = new();

    private readonly Listener? _memory;

    /// <param name="overSockets">On TCP, rather than on <see cref="MemoryNetwork"/>.</param>
    public EchoServer(AcceptorOptions? acceptor = null, X509Certificate2? certificate = null, bool overSockets = false)
    {
        var handler = new DelegateHandler((session, query) =>
        [
            Reply.Scalar("v", query.Sql switch
            {
                "RECOVERED" => session.Recovered is null ? "no" : "yes",
                "RESETS" => session.Resets.ToString(),
                _ => query.Sql,
            }),
        ])
        {
            OnLogin = request =>
            {
                _logins.Enqueue(new SeenLogin(request));
                return request.Credentials is LoginCredentials.AccessToken or
                    LoginCredentials.SqlLogin { UserName: UserName, Password: Password }
                    ? new LoginDecision.Accept()
                    : new LoginDecision.Reject(18456, "Login failed for this user.");
            },
            OnCall = (_, call) => [Reply.Scalar("v", call.Name)],
        };
        var options = new SqlServerOptions
        {
            Acceptor = acceptor ?? new(),
            Certificate = certificate ?? TestTdsClient.Certificate,
        };
        if (overSockets)
        {
            Server = SqlServer.Start(handler, options);
            return;
        }

        Server = new SqlServer(handler, options);
        _memory = new Listener(Server.ServeAsync);
    }

    public SqlServer Server { get; }

    public IPEndPoint Address => _memory?.Address ?? Server.LocalEndPoint;

    public bool HasLogins => !_logins.IsEmpty;

    /// <summary>The last login since the last call.</summary>
    public SeenLogin TakeLogin()
    {
        var last = _logins.Last();
        _logins.Clear();
        return last;
    }

    public async ValueTask DisposeAsync()
    {
        if (_memory is not null)
        {
            await _memory.DisposeAsync();
        }

        await Server.DisposeAsync();
    }
}

/// <summary>
/// Addresses whose connections stay in memory, so that tests do not depend on the network of the computer. Any other address
/// is one of TCP.
/// </summary>
internal sealed class MemoryNetwork : IStreamConnector
{
    private static readonly IPAddress Host = IPAddress.Parse("127.77.0.1");

    private readonly ConcurrentDictionary<IPEndPoint, MemoryListener> _listeners = new();
    private int _ports;

    public static MemoryNetwork Instance { get; } = new();

    public IPEndPoint Add(MemoryListener listener)
    {
        var address = new IPEndPoint(Host, Interlocked.Increment(ref _ports));
        _listeners[address] = listener;
        return address;
    }

    public void Remove(IPEndPoint address) => _listeners.TryRemove(address, out _);

    public Stream Connect(IPEndPoint address) => _listeners.TryGetValue(address, out var listener)
        ? listener.Connect()
        : throw new SocketException((int)SocketError.ConnectionRefused);

    public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
        IPAddress.TryParse(host, out var ip) && Host.Equals(ip)
            ? new(new ConnectedStream(Connect(new(ip, port))))
            : TcpStreamConnector.Instance.ConnectAsync(host, port, cancellationToken);
}

/// <summary>Serves each connection to an address, such as with a proxy.</summary>
internal sealed class Listener : IAsyncDisposable
{
    private readonly MemoryListener _memory;
    private readonly TcpListener? _sockets;
    private readonly Task _accepting = Task.CompletedTask;

    /// <param name="overSockets">On TCP, rather than on <see cref="MemoryNetwork"/>.</param>
    public Listener(Func<Stream, CancellationToken, Task> serve, bool overSockets = false)
    {
        _memory = new MemoryListener(serve);
        if (!overSockets)
        {
            Address = MemoryNetwork.Instance.Add(_memory);
            return;
        }

        _sockets = new TcpListener(IPAddress.Loopback, 0);
        _sockets.Start();
        Address = (IPEndPoint)_sockets.LocalEndpoint;
        _accepting = AcceptAsync(_sockets);
    }

    public IPEndPoint Address { get; }

    /// <summary>How the connections ended, in the order they came.</summary>
    public IReadOnlyCollection<Task> Connections => _memory.Connections;

    public async ValueTask DisposeAsync()
    {
        MemoryNetwork.Instance.Remove(Address);
        _sockets?.Stop();
        await _accepting.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await _memory.DisposeAsync();
    }

    private async Task AcceptAsync(TcpListener sockets)
    {
        while (true)
        {
            var client = await sockets.AcceptTcpClientAsync();
            client.NoDelay = true;
            _memory.Serve(client.GetStream());
        }
    }
}

/// <summary>What the tests of the proxy share.</summary>
internal static class ProxyFixture
{
    public const string ProxyUser = "alice";
    public const string ProxyPassword = "Proxy-Passw0rd";

    public static readonly TimeSpan Limit = TimeSpan.FromSeconds(20);

    public static LoginAccounts Accounts { get; } = new()
    {
        SqlLogins = [new NetworkCredential(ProxyUser, ProxyPassword)],
    };

    public static ServerMessage Denied { get; } = Reply.CreateMessage(50001, 16, "Statement denied by the proxy.");

    public static SqlConfig Config(IPEndPoint address, EncryptionMode encryption, string user, string password) => new()
    {
        Host = address.Address.ToString(),
        Port = address.Port,
        Encryption = encryption,
        TrustServerCertificate = true,
        ConnectRetryCount = 0,
        Credentials = new SqlCredentials.Login(user, password),
    };

    /// <summary>What a client of a terminating proxy uses.</summary>
    public static SqlConfig ClientConfig(IPEndPoint address, EncryptionMode encryption = EncryptionMode.On) =>
        Config(address, encryption, ProxyUser, ProxyPassword);

    public static SqlConfig UpstreamConfig(IPEndPoint address, EncryptionMode encryption = EncryptionMode.On) =>
        Config(address, encryption, EchoServer.UserName, EchoServer.Password);

    public static Task<Client> ConnectAsync(SqlConfig config) => Client.ConnectAsync(config, TrustAnyCertificate).WaitAsync(Limit);

    /// <summary>TDS 8.0 ignores <see cref="SqlConfig.TrustServerCertificate"/>.</summary>
    public static ClientOptions TrustAnyCertificate { get; } = new()
    {
        CertificateValidation = (_, _, _, _) => true,
        StreamConnector = MemoryNetwork.Instance,
    };

    /// <summary>
    /// Waits until <paramref name="client"/> can tell that its connection is closed: the end of a connection takes its time to
    /// get to the other side.
    /// </summary>
    public static async Task UntilClosedAsync(Client client)
    {
        for (var waited = Stopwatch.StartNew(); client.IsAlive(); await Task.Delay(10))
        {
            Xunit.Assert.True(waited.Elapsed < TimeSpan.FromMinutes(1), "the client does not see the end of its connection");
        }
    }

    public static async Task<string> ScalarAsync(Client client, string sql) =>
        (await (await client.QueryAsync(sql)).ToListAsync().WaitAsync(Limit))[0][0][0].AsString();

    public static async Task<string> CallAsync(Client client, RpcCall call) =>
        (await (await client.CallAsync(call)).ToListAsync().WaitAsync(Limit))[0][0][0].AsString();

    /// <summary>The number of the error that <paramref name="action"/> fails with.</summary>
    public static async Task<int> ErrorAsync(Func<Task> action) =>
        (await Xunit.Assert.ThrowsAsync<SqlException>(action)).Number;

    /// <summary>A relay in front of <paramref name="server"/>, with the filter of the tests.</summary>
    public static Listener Relay(IPEndPoint server, ConcurrentQueue<string> log, RelayOptions? messages = null)
    {
        var proxy = new SqlProxy(new SqlProxyOptions
        {
            Upstream = UpstreamConfig(server),
            Client = TrustAnyCertificate,
            Messages = messages ?? new(),
        });
        return new Listener((client, token) => proxy.RelayAsync(client, new TestFilter(log), token));
    }

    /// <summary>A terminating proxy that logs in as the user of the server.</summary>
    public static Listener Terminate(
        SqlProxyOptions options,
        IMessageFilter? filter = null,
        LoginAccounts? accounts = null,
        bool overSockets = false)
    {
        var proxy = new SqlProxy(options with
        {
            Certificate = options.Certificate ?? TestTdsClient.Certificate,
            Client = options.Client with
            {
                CertificateValidation = options.Client.CertificateValidation ?? ((_, _, _, _) => true),
                StreamConnector = options.Client.StreamConnector ?? MemoryNetwork.Instance,
            },
        });
        return new Listener(async (client, token) =>
        {
            using var authenticator = new LoginAuthenticator(accounts ?? Accounts);
            await proxy.TerminateAsync(client, authenticator, filter, token);
        }, overSockets);
    }

    public static Listener Terminate(IPEndPoint server, IMessageFilter? filter = null) =>
        Terminate(new SqlProxyOptions { Upstream = UpstreamConfig(server) }, filter);

    /// <summary>Forwards connections to <paramref name="target"/>, and keeps what the clients send.</summary>
    public static Listener Tap(IPEndPoint target, MemoryStream sent) => new(async (client, token) =>
    {
        await using var stream = MemoryNetwork.Instance.Connect(target);
        await using (client)
        {
            await Task.WhenAny(UpAsync(), stream.CopyToAsync(client, token));
        }

        async Task UpAsync()
        {
            var buffer = new byte[4096];
            while (await client.ReadAsync(buffer, token) is var length and > 0)
            {
                lock (sent)
                {
                    sent.Write(buffer, 0, length);
                }

                await stream.WriteAsync(buffer.AsMemory(0, length), token);
            }
        }
    });

    /// <summary>Whether <paramref name="sent"/> holds a text as TDS sends it, in UTF-16.</summary>
    public static bool Holds(MemoryStream sent, string text)
    {
        lock (sent)
        {
            return sent.GetBuffer().AsSpan(0, (int)sent.Length).IndexOf(Encoding.Unicode.GetBytes(text)) >= 0;
        }
    }
}

/// <summary>
/// Logs what it sees, turns <c>SELECT 'old'</c> into <c>SELECT 'new'</c> and <c>dbo.old_name</c> into
/// <c>dbo.new_name</c>, denies <c>DROP</c>, and renames the application of a login.
/// </summary>
internal sealed class TestFilter(ConcurrentQueue<string> log) : IMessageFilter
{
    public Verdict Filter(Direction direction, TdsMessage message, MessageContent content)
    {
        log.Enqueue($"{(direction == Direction.ClientToServer ? '>' : '<')} {content.GetType().Name}");
        switch (content)
        {
            case MessageContent.Login login:
                login.Value.AppName = "rewritten by the proxy";
                return new Verdict.Rewrite(message with { Payload = login.Value.Encode() });
            case MessageContent.Batch batch when batch.Value.Sql.Contains("DROP", StringComparison.Ordinal):
                return new Verdict.Deny(ProxyFixture.Denied);
            case MessageContent.Batch { Value.Sql: "SELECT 'old'" } batch:
                return new Verdict.Rewrite(message with { Payload = (batch.Value with { Sql = "SELECT 'new'" }).Encode() });
            case MessageContent.Rpc rpc:
                var calls = rpc.Value.Calls.Select(call =>
                    call.Name == "dbo.old_name" ? new RpcCall("dbo.new_name", [.. call.Parameters]) : call);
                return new Verdict.Rewrite(message with { Payload = (rpc.Value with { Calls = [.. calls] }).Encode() });
            default:
                return new Verdict.Forward();
        }
    }
}
