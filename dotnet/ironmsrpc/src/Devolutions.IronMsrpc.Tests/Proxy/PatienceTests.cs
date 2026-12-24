using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Proxy;

/// <summary>A side that accepts the connection and then does nothing does not hold the proxy for ever.</summary>
public sealed class PatienceTests
{
    private static readonly TimeSpan Hour = TimeSpan.FromHours(1);

    private readonly ManualClock _clock = new();

    /// <summary>The server does not answer the bind, or its connection never comes and does not heed the token.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AServerThatDoesNotAnswer(bool isDeaf)
    {
        var failures = new List<Exception>();
        var late = new TaskCompletionSource<RpcClient>();
        var options = new RpcServerOptions
        {
            LoginTimeout = Timeout.InfiniteTimeSpan,
            Clock = _clock,
            OnFailure = failures.Add,
        };
        var (client, near) = DuplexStream.Create();
        var (far, server) = DuplexStream.Create();
        await using var ofServer = server;
        _ = RpcProxy.TerminateAsync(
            new StreamTransport(near),
            (_, interfaces, token) => isDeaf
                ? late.Task
                : RpcClient.BindAsync(new StreamTransport(far), BinderFor([.. interfaces]), token),
            options,
            new RpcFilter());
        await using var rpc = await BindAsync(client);
        await FailsAsync(rpc);

        // At once.
        await UnavailableAsync(CallAsync(rpc)).WaitAsync(EchoService.Limit);
        Assert.IsType<TimeoutException>(Assert.Single(failures));
        if (isDeaf)
        {
            // Nobody wants the connection any more.
            var (one, other) = DuplexStream.Create();
            var binding = BindAsync(one);
            await using var transport = new StreamTransport(other);
            await AcceptAsync(transport);
            late.SetResult(await binding);
            Assert.Null(await transport.ReceiveAsync().AsTask().WaitAsync(EchoService.Limit));
        }
    }

    /// <summary>The association is there, but not the interface of the call, which takes an alter_context.</summary>
    [Fact]
    public async Task AServerThatDoesNotAnswerAnAlterContext()
    {
        var options = new RpcServerOptions { LoginTimeout = Timeout.InfiniteTimeSpan, Clock = _clock };
        var (client, near) = DuplexStream.Create();
        var (far, other) = DuplexStream.Create();
        await using var server = new StreamTransport(other);
        var accepting = AcceptAsync(server);
        var outbound = await RpcClient.BindAsync(new StreamTransport(far), BinderFor(EchoService.Second));
        await accepting;
        _ = RpcProxy.TerminateAsync(
            new StreamTransport(near), (_, _, _) => Task.FromResult(outbound), options, new RpcFilter());
        await using var rpc = await BindAsync(client);
        await FailsAsync(rpc);
    }

    /// <summary>A server alone gives up such a client too.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AClientThatDoesNotLogIn(bool isProxy)
    {
        // Nothing at all.
        var (client, near) = DuplexStream.Create();
        await using var silent = client;
        await IsGivenUpAsync(ServeAsync(isProxy, near, new RpcServerOptions()));

        // Half of a login.
        await using var halfway = await SendAsync(new RpcServerOptions(), await AuthenticatedBindAsync());

        // None, where one is needed.
        using var binder = BinderFor(EchoService.First);
        await using var anonymous = await SendAsync(
            new RpcServerOptions { MinimumAuthLevel = AuthLevel.PacketPrivacy }, await binder.StartAsync());

        async Task<StreamTransport> SendAsync(RpcServerOptions options, byte[] bind)
        {
            var (one, other) = DuplexStream.Create();
            var serving = ServeAsync(isProxy, other, options);
            var transport = new StreamTransport(one);
            await transport.SendAsync(bind);
            var answer = await transport.ReceiveAsync().AsTask().WaitAsync(EchoService.Limit);
            Assert.IsType<BindAck>(RpcPdu.Decode(answer!).Body);
            await IsGivenUpAsync(serving);
            return transport;
        }
    }

    /// <summary>A client may keep an association that it does not use.</summary>
    [Theory]
    [InlineData(true, AuthLevel.None)]
    [InlineData(true, AuthLevel.PacketPrivacy)]
    [InlineData(false, AuthLevel.None)]
    [InlineData(false, AuthLevel.PacketPrivacy)]
    public async Task AnIdleClientStays(bool isProxy, AuthLevel level)
    {
        var (client, near) = DuplexStream.Create();
        var serving = ServeAsync(isProxy, near, new RpcServerOptions { MinimumAuthLevel = level });
        await using var rpc = await RpcClient.BindAsync(
            new StreamTransport(client), ProxyFixture.BinderFor(ProxyFixture.Bob, level, EchoService.First));

        // The last leg of a login has no answer, but a call does.
        await Assert.ThrowsAsync<RpcException>(() => CallAsync(rpc));
        _clock.Advance(Hour);
        await Assert.ThrowsAsync<RpcException>(() => CallAsync(rpc).WaitAsync(EchoService.Limit));
        Assert.False(serving.IsCompleted);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task ARelayedLoginThatNeverComes(bool isBinding, bool isAnswered)
    {
        var (client, server, relaying) = Relay();
        await using var ofClient = client;
        await using var ofServer = server;
        if (isBinding)
        {
            await client.SendAsync(await AuthenticatedBindAsync());
        }

        if (isAnswered)
        {
            await AcceptAsync(server);
            await client.ReceiveAsync().AsTask().WaitAsync(EchoService.Limit);
        }

        await IsGivenUpAsync(relaying);
    }

    /// <summary>
    /// Without a login, with one whose last leg is the client's, and with one that ends with the server's answer.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData(AuthType.WinNt)]
    [InlineData(AuthType.Netlogon)]
    public async Task AnIdleRelayedClientStays(AuthType? type)
    {
        var (client, server, relaying) = Relay();
        await using var ofClient = client;
        await using var ofServer = server;
        using var binder = BinderFor(EchoService.First);
        var bind = RpcPdu.Decode(type is null ? await binder.StartAsync() : await AuthenticatedBindAsync());
        var auth = type is null
            ? null
            : new AuthVerifier
            {
                AuthType = type.Value,
                AuthLevel = bind.Auth!.AuthLevel,
                ContextId = bind.Auth.ContextId,
                Token = bind.Auth.Token,
            };
        await client.SendAsync(new RpcPdu(1, bind.Body) { Auth = auth }.Encode());
        await AcceptAsync(server);
        await client.ReceiveAsync().AsTask().WaitAsync(EchoService.Limit);
        if (type == AuthType.WinNt)
        {
            await client.SendAsync(new RpcPdu(1, new EmptyBody(PacketType.Auth3)) { Auth = auth }.Encode());
            Assert.NotNull(await server.ReceiveAsync().AsTask().WaitAsync(EchoService.Limit));
        }

        _clock.Advance(Hour);
        await client.SendAsync(new RpcPdu(7, new EmptyBody(PacketType.Orphaned)).Encode());
        Assert.NotNull(await server.ReceiveAsync().AsTask().WaitAsync(EchoService.Limit));
        Assert.False(relaying.IsCompleted);
    }

    private static Binder BinderFor(params SyntaxId[] interfaces) => new(new BindConfig(interfaces) { Ndr64 = false });

    private static Task<RpcClient> BindAsync(Stream stream) =>
        RpcClient.BindAsync(new StreamTransport(stream), BinderFor(EchoService.First)).WaitAsync(EchoService.Limit);

    /// <summary>The first leg of a login.</summary>
    private static async Task<byte[]> AuthenticatedBindAsync()
    {
        using var binder = ProxyFixture.BinderFor(ProxyFixture.Bob, AuthLevel.PacketPrivacy, EchoService.First);
        return await binder.StartAsync();
    }

    /// <summary>Answers a bind, accepting all it offers.</summary>
    private static async Task AcceptAsync(StreamTransport server)
    {
        var pdu = RpcPdu.Decode((await server.ReceiveAsync().AsTask().WaitAsync(EchoService.Limit))!);
        var results = Assert.IsType<Bind>(pdu.Body).Contexts.Select(_ => ContextResult.Accepted(SyntaxId.Ndr20));
        await server.SendAsync(new RpcPdu(pdu.CallId, new BindAck { Results = [.. results] }).Encode());
    }

    private static Task<byte[]> CallAsync(RpcClient rpc) => rpc.CallAsync(EchoService.First, EchoService.Echo, new byte[4]);

    private static async Task UnavailableAsync(Task call) =>
        Assert.Equal(RpcStatus.RpcSServerUnavailable, (await Assert.ThrowsAsync<RpcException>(() => call)).Status);

    private async Task FailsAsync(RpcClient rpc)
    {
        var call = UnavailableAsync(CallAsync(rpc));
        await _clock.AdvancePausesUntilAsync(call, 1);
        await call;
    }

    private async Task IsGivenUpAsync(Task serving)
    {
        await _clock.AdvancePausesUntilAsync(serving, 1);
        await Assert.ThrowsAsync<TimeoutException>(() => serving);
    }

    private Task ServeAsync(bool isProxy, Stream client, RpcServerOptions options)
    {
        options = options with
        {
            Clock = _clock,
            Accounts = [ProxyFixture.Bob],
            SecurityContextFactory = Devolutions.IronMeta.Security.SspiSecurityContextFactory.Instance,
        };
        var transport = new StreamTransport(client);
        return isProxy
            ? RpcProxy.TerminateAsync(transport, (_, _, _) => throw new IOException("no server"), options, new RpcFilter())
            : new RpcServer([], options with { AcceptAnyInterface = true }).ServeAsync(transport);
    }

    private (StreamTransport Client, StreamTransport Server, Task Relaying) Relay()
    {
        var (client, near) = DuplexStream.Create();
        var (far, server) = DuplexStream.Create();
        var relaying = RpcProxy.RelayAsync(
            new StreamTransport(near), new StreamTransport(far), new Relay(new RpcFilter()) { Clock = _clock });
        return (new StreamTransport(client), new StreamTransport(server), relaying);
    }
}
