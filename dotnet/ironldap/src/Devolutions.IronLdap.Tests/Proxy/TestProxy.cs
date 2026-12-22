using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Proxy;

/// <summary>A proxy on TCP ports, in front of a test server.</summary>
internal sealed class TestProxy : IAsyncDisposable
{
    public const string Gateway = "CN=Gateway";
    public const string Reader = $"CN=Reader,{TestServer.Base}";
    public const string ReaderPassword = "Re@der-pw";

    private readonly CancellationTokenSource _stop = new();
    private readonly List<TcpListener> _listeners = [];
    private readonly List<Task> _serving = [];
    private readonly Func<Stream, bool, CancellationToken, Task> _serve;
    private readonly LdapProxy _proxy;

    private TestProxy(LdapProxyOptions options, Func<LdapProxy, Stream, bool, CancellationToken, Task> serve)
    {
        _proxy = new LdapProxy(options);
        _serve = (stream, isLdaps, token) => serve(_proxy, stream, isLdaps, token);
        Port = Listen();
    }

    public int Port { get; }

    /// <summary>What a test server has, and entries for the filter.</summary>
    public static LdapDirectory Directory() => TestServer.Directory()
        .Put(
            Reader,
            new("objectClass", "user"),
            new("sAMAccountName", "reader"),
            new("userPassword", ReaderPassword))
        .Put($"CN=Public,{TestServer.Base}", new("objectClass", "contact"), new("telephoneNumber", "555-0101"))
        .Put($"CN=Secret,{TestServer.Base}", new PartialAttribute("objectClass", "contact"));

    public static TestProxy Relay(LdapProxyOptions options, IMessageFilter? filter = null) => new(
        options,
        (proxy, stream, isLdaps, token) => proxy.RelayAsync(stream, filter, isLdaps, token));

    public static TestProxy Terminate(
        LdapProxyOptions options,
        IMessageFilter? filter = null,
        LdapProxyAuthenticator? authenticator = null) => new(
        options,
        (proxy, stream, isLdaps, token) =>
            proxy.TerminateAsync(stream, authenticator ?? new Authenticator(), filter, isLdaps, token));

    public static LdapAuthentication Token(string password = "token") =>
        LdapAuthentication.Simple(Gateway, password);

    /// <summary>NTLM with an account of the proxy.</summary>
    public static LdapCredentials Account(string user, string? password = null, string domain = "GATEWAY") => new()
    {
        Credential = new NetworkCredential(user, password ?? $"{user}-secret", domain),
        Package = IronMeta.Security.SecurityPackage.Ntlm,
        SecurityContextFactory = IronMeta.Security.SspiSecurityContextFactory.Instance,
    };

    public int Listen(bool isLdaps = false) => TestServer.Listen(
        listener => _proxy.ListenAsync(listener, (stream, token) => _serve(stream, isLdaps, token), _stop.Token),
        _listeners,
        _serving);

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        foreach (var serving in _serving)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => serving.WaitAsync(TimeSpan.FromSeconds(20)));
        }

        _listeners.ForEach(listener => listener.Dispose());
        _stop.Dispose();
    }
}

/// <summary>Sees the messages; refuses deletes, hides an entry and an attribute.</summary>
internal sealed class RecordingFilter : IMessageFilter
{
    private readonly List<string> _seen = [];

    public IReadOnlyList<string> Seen
    {
        get
        {
            lock (_seen)
            {
                return [.. _seen];
            }
        }
    }

    public Verdict Filter(Direction direction, LdapMessage message)
    {
        lock (_seen)
        {
            _seen.Add(message.ProtocolOp.Name);
        }

        return message.ProtocolOp switch
        {
            DelRequest => new Verdict.Deny(
                new LdapResult(ResultCode.InsufficientAccessRights, "the proxy does not allow deletes")),
            SearchResultEntry { ObjectName: var name } when name.StartsWith("CN=Secret", StringComparison.Ordinal) =>
                Verdict.Drop,
            SearchResultEntry entry => new Verdict.Rewrite(message with
            {
                ProtocolOp = entry with
                {
                    Attributes = [.. entry.Attributes.Where(a => a.AttributeType != "telephoneNumber")],
                },
            }),
            _ => Verdict.Forward,
        };
    }

    /// <summary>Has a client, bound as the administrator, do what the filter acts on.</summary>
    public async Task CheckAsync(LdapClient client)
    {
        Assert.Equal($"dn:{TestServer.Admin}", await client.WhoAmIAsync());
        var found = await client.FindAsync(TestServer.Base, SearchScope.WholeSubtree, "(objectClass=*)");
        Assert.Contains($"CN=Public,{TestServer.Base}", found.Names());
        Assert.DoesNotContain($"CN=Secret,{TestServer.Base}", found.Names());
        Assert.DoesNotContain(
            found.Entries.SelectMany(e => e.Attributes),
            a => a.AttributeType == "telephoneNumber");
        await client.DeleteAsync($"CN=Public,{TestServer.Base}")
            .AssertFailsAsync(ResultCode.InsufficientAccessRights);
        string[] expected =
            ["BindRequest", "ExtendedRequest", "ExtendedResponse", "SearchResultEntry", "DelRequest"];
        Assert.Empty(expected.Except(Seen));
    }
}

/// <summary>
/// Accepts the gateway's token, and picks the credentials for the server by the client's identity, which it records.
/// </summary>
internal class Authenticator : LdapProxyAuthenticator
{
    public List<ClientIdentity> Identities { get; } = [];

    public override ValueTask AuthenticateAsync(
        string name,
        ReadOnlyMemory<byte> password,
        CancellationToken cancellationToken) =>
        name == TestProxy.Gateway && Encoding.UTF8.GetString(password.Span) == "token"
            ? default
            : throw Refuse(ResultCode.InvalidCredentials, "wrong gateway token");

    public override ValueTask<string> AuthenticateCertificateAsync(
        X509Certificate2 certificate,
        string authorizationId,
        CancellationToken cancellationToken) => new(authorizationId switch
        {
            "" => "operator",
            "u:viewer" => "viewer",
            _ => throw Refuse(ResultCode.InsufficientAccessRights, "not allowed"),
        });

    public override ValueTask AuthenticateAccountAsync(ClientIdentity identity, CancellationToken cancellationToken) =>
        identity switch
        {
            { Method: ClientAuthenticationMethod.Ntlm, Domain: not "GATEWAY" } => throw Refuse(ResultCode.InvalidCredentials, "unknown domain"),
            { Name: "barred" } => throw Refuse(ResultCode.UnwillingToPerform, "barred"),
            _ => default,
        };

    public override ValueTask<LdapAuthentication?> GetUpstreamAuthenticationAsync(
        ClientIdentity identity,
        CancellationToken cancellationToken)
    {
        lock (Identities)
        {
            Identities.Add(identity);
        }

        return new(identity.Name switch
        {
            TestProxy.Gateway => null,
            "operator" => TestServer.Ntlm(),
            "viewer" => LdapAuthentication.Simple(TestProxy.Reader, TestProxy.ReaderPassword),
            _ => throw Refuse(ResultCode.InsufficientAccessRights, "no server credentials for this client"),
        });
    }
}

/// <summary>Forwards TCP connections to a server; counts them, and delays them.</summary>
internal sealed class Forwarder : IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly List<TcpListener> _listeners = [];
    private readonly List<Task> _serving = [];
    private readonly List<Stream> _streams = [];
    private int _connections;

    public Forwarder(int target, TimeSpan delay = default) => Port = TestServer.Listen(
        listener => new LdapProxy(new LdapProxyOptions { Upstream = new() { ServerName = "none" } }).ListenAsync(
            listener,
            async (client, token) =>
            {
                Interlocked.Increment(ref _connections);
                await Task.Delay(delay, token);
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, target, token);
                var server = tcp.GetStream();
                lock (_streams)
                {
                    _streams.AddRange([client, server]);
                }

                await Task.WhenAny(client.CopyToAsync(server, token), server.CopyToAsync(client, token));
            },
            _stop.Token),
        _listeners,
        _serving);

    public int Port { get; }

    public int Connections => Volatile.Read(ref _connections);

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        lock (_streams)
        {
            _streams.ForEach(stream => stream.Dispose());
        }

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => _serving[0]);
        _listeners.ForEach(listener => listener.Dispose());
        _stop.Dispose();
    }
}

/// <summary>Connects to a test server in memory, and cuts the last connection.</summary>
internal sealed class CuttingConnector(TestServer server) : IStreamConnector
{
    private (Duplex Client, Duplex Server) _last;

    public int Connections { get; private set; }

    public ValueTask<ConnectedStream> ConnectAsync(
        string host,
        int port,
        CancellationToken cancellationToken = default)
    {
        _last = Duplex.Create();
        _ = server.Server.ServeAsync(_last.Server, cancellationToken: CancellationToken.None);
        Connections++;
        return new(new ConnectedStream(_last.Client));
    }

    /// <summary>The server closes the connection. Waits until its user has closed it too.</summary>
    public async Task CutAsync()
    {
        var (client, end) = _last;
        await end.DisposeAsync();
        await client.Disposed.WaitAsync(ScriptedServer.Patience);
    }

    /// <summary>The same, but its user learns it only as it sends something, which is lost.</summary>
    public void CutUnnoticed() => _last.Client.Lose(_last.Server);
}
