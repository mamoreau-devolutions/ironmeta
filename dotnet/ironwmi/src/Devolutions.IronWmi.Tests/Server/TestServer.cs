using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>A <see cref="WinRmServer"/> on a free port of the loopback interface.</summary>
internal sealed class TestServer : IAsyncDisposable
{
    public const string Password = "s3cret!";

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _running;

    public TestServer(IWinRmService service, WinRmServerOptions? options = null)
    {
        options ??= Options();
        Server = new WinRmServer(options, service);
        UsesTls = options.Certificate is not null;
        _listener.Start();
        _running = Server.ListenAsync(_listener, UsesTls, _stop.Token);
    }

    public WinRmServer Server { get; }

    public bool UsesTls { get; }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>For one account, of the domain <c>TEST</c>.</summary>
    public static WinRmServerOptions Options(string user = "alice", string password = Password) => new()
    {
        Accounts = [new NetworkCredential(user, password, "TEST")],
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    };

    /// <summary>For a client of this server.</summary>
    public WinRmOptions Client(string user = "alice", string password = Password, string domain = "") => new()
    {
        ServerName = "localhost",
        Host = "127.0.0.1",
        Port = Port,
        UseTls = UsesTls,
        Authentication = WinRmAuthentication.Ntlm,
        Credential = new NetworkCredential(user, password, domain),
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    };

    public async Task<Stream> ConnectAsync()
    {
        var client = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, Port);
        return new NetworkStream(client, ownsSocket: true);
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        try
        {
            await _running.WaitAsync(TimeSpan.FromMinutes(1));
        }
        catch (OperationCanceledException)
        {
        }

        _listener.Dispose();
        _stop.Dispose();
    }
}

/// <summary>A service that answers with a function, and records its sessions.</summary>
internal sealed class ScriptedService(Func<string, CancellationToken, Task<string>> respond) : IWinRmService
{
    public ConcurrentQueue<ClientIdentity> Clients { get; } = new();

    public int Closed;

    public IWinRmSession OpenSession(ClientIdentity identity)
    {
        Clients.Enqueue(identity);
        return new Session(this, respond);
    }

    private sealed class Session(ScriptedService service, Func<string, CancellationToken, Task<string>> respond)
        : IWinRmSession
    {
        public Task<string> RespondAsync(string envelope, CancellationToken cancellationToken) =>
            respond(envelope, cancellationToken);

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref service.Closed);
            return ValueTask.CompletedTask;
        }
    }
}
