using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Proxy;

/// <summary>A proxy in memory, between clients and an <see cref="RpcServer"/> with two services.</summary>
internal sealed class ProxyFixture
{
    /// <summary>The account of the proxy, which the server does not know.</summary>
    public static readonly NetworkCredential Bob = new("bob", "S3cret!", "GATEWAY");

    public ProxyFixture() => Server = new RpcServer(
        [Echo, new EchoService(EchoService.Second)],
        new RpcServerOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        });

    public EchoService Echo { get; } = new(EchoService.First);

    public RpcServer Server { get; }

    public RecordingFilter Filter { get; init; } = new();

    /// <summary>What each connection of the terminating proxy to the server was asked for.</summary>
    public ConcurrentQueue<(ClientIdentity? Client, IReadOnlyList<SyntaxId> Interfaces)> Connections { get; } = [];

    /// <summary>What the proxy authenticates with to the server; not at all if null.</summary>
    public NetworkCredential? Target { get; init; } = EchoService.Alice;

    /// <summary>The level that it authenticates at.</summary>
    public AuthLevel TargetLevel { get; init; } = AuthLevel.PacketPrivacy;

    public RpcServerOptions Options { get; init; } = new()
    {
        Accounts = [Bob],
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    };

    /// <summary>The failures that the proxy reported.</summary>
    public ConcurrentQueue<Exception> Failures { get; } = [];

    /// <summary>The last connection that the server accepted.</summary>
    public IRpcTransport? Accepted { get; private set; }

    public static BindConfig Config(AuthLevel level, params SyntaxId[] interfaces) => new(interfaces)
    {
        AuthLevel = level,

        // Calls span several fragments, each protected on its own.
        MaxTransmitFragment = Bind.MinMaxFragment,
        MaxReceiveFragment = Bind.MinMaxFragment,
    };

    /// <summary>A binder that authenticates, unless the level is <see cref="AuthLevel.None"/>.</summary>
    public static Binder BinderFor(NetworkCredential credential, AuthLevel level, params SyntaxId[] interfaces) =>
        level == AuthLevel.None
            ? new Binder(Config(level, interfaces))
            : TestServer.Authenticated(Config(level, interfaces), credential: credential);

    /// <summary>A connection in memory to the server.</summary>
    public IRpcTransport ConnectServer()
    {
        var (client, server) = DuplexStream.Create();
        Accepted = new StreamTransport(server);
        _ = Server.ServeAsync(Accepted).ContinueWith(
            t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
        return new StreamTransport(client);
    }

    /// <summary>A client through the relay, which authenticates to the server.</summary>
    public async Task<RpcClient> RelayAsync(AuthLevel level, params SyntaxId[] interfaces)
    {
        var (client, proxy) = DuplexStream.Create();
        _ = RpcProxy.RelayAsync(new StreamTransport(proxy), ConnectServer(), new Relay(Filter, keepsResponses: true))
            .ContinueWith(
                t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
        return await RpcClient.BindAsync(new StreamTransport(client), BinderFor(EchoService.Alice, level, interfaces))
            .WaitAsync(EchoService.Limit);
    }

    /// <summary>Serves a client that the proxy terminates.</summary>
    public Task TerminateAsync(IRpcTransport client, CancellationToken cancellationToken = default) => RpcProxy.TerminateAsync(
        client, ConnectAsync, Options with { OnFailure = Failures.Enqueue }, Filter, cancellationToken);

    /// <summary>A client of the terminating proxy, which it authenticates to.</summary>
    public async Task<RpcClient> TerminateAsync(Binder binder)
    {
        var (client, proxy) = DuplexStream.Create();
        _ = TerminateAsync(new StreamTransport(proxy)).ContinueWith(
            t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
        return await RpcClient.BindAsync(new StreamTransport(client), binder).WaitAsync(EchoService.Limit);
    }

    public Task<RpcClient> TerminateAsync(AuthLevel level, params SyntaxId[] interfaces) =>
        TerminateAsync(BinderFor(Bob, level, interfaces));

    private Task<RpcClient> ConnectAsync(
        ClientIdentity? client, IReadOnlyList<SyntaxId> interfaces, CancellationToken cancellationToken)
    {
        Connections.Enqueue((client, interfaces));
        var config = Config(Target is null ? AuthLevel.None : TargetLevel, [.. interfaces]) with { Ndr64 = false };
        return RpcClient.BindAsync(
            ConnectServer(),
            Target is null ? new Binder(config) : TestServer.Authenticated(config, credential: Target),
            cancellationToken);
    }
}

/// <summary>
/// Records what it sees. It denies <see cref="Denied"/>, and turns <c>secret</c> into <c>public</c> in
/// <see cref="Rewritten"/>.
/// </summary>
internal sealed class RecordingFilter : RpcFilter
{
    public const ushort Denied = EchoService.Verified;
    public const ushort Rewritten = EchoService.EchoAgain;

    public bool AllowsClient { get; init; } = true;

    /// <summary>The operations whose stubs it wants.</summary>
    public HashSet<ushort> Wanted { get; init; } = [EchoService.Echo, Rewritten];

    /// <summary>An interface that may not be bound.</summary>
    public SyntaxId? Forbidden { get; init; }

    public ConcurrentQueue<BindInfo> Binds { get; } = [];

    public ConcurrentQueue<ClientIdentity?> Clients { get; } = [];

    public ConcurrentQueue<(RequestInfo Info, byte[]? Stub)> Requests { get; } = [];

    public ConcurrentQueue<(RequestInfo Info, uint? Status, byte[]? Stub)> Responses { get; } = [];

    public override bool OnBind(BindInfo bind)
    {
        Binds.Enqueue(bind);
        return Forbidden is not { } forbidden || !bind.Interfaces.Contains(forbidden);
    }

    public override bool OnClient(ClientIdentity? client)
    {
        Clients.Enqueue(client);
        return AllowsClient;
    }

    public override bool WantsStub(RequestInfo request) => Wanted.Contains(request.Opnum);

    public override Verdict OnRequest(RequestInfo request, ReadOnlyMemory<byte>? stub)
    {
        Requests.Enqueue((request, stub?.ToArray()));
        return request.Opnum switch
        {
            Denied => Verdict.Deny,
            Rewritten => Verdict.Rewrite(stub is { } bytes
                ? Encoding.ASCII.GetBytes(
                    Encoding.ASCII.GetString(bytes.Span).Replace("secret", "public", StringComparison.Ordinal))
                : "public"u8.ToArray()),
            _ => Verdict.Allow,
        };
    }

    public override void OnResponse(RequestInfo request, uint? status, ReadOnlyMemory<byte>? stub) =>
        Responses.Enqueue((request, status, stub?.ToArray()));
}
