using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Proxy;

/// <summary>A client, a proxy and a server.</summary>
public class RpcProxyTests
{
    private const uint AccessDenied = RpcStatus.ErrorAccessDenied;

    private static readonly SyntaxId First = EchoService.First;
    private static readonly SyntaxId Second = EchoService.Second;

    /// <summary>The relay at each level: what the filter sees, and what it can do.</summary>
    [Theory]
    [InlineData(AuthLevel.None, StubVisibility.Clear)]
    [InlineData(AuthLevel.Connect, StubVisibility.Clear)]
    [InlineData(AuthLevel.PacketIntegrity, StubVisibility.Signed)]
    [InlineData(AuthLevel.PacketPrivacy, StubVisibility.Sealed)]
    public async Task RelayAtEachLevel(AuthLevel level, StubVisibility visibility)
    {
        var fixture = new ProxyFixture();
        var isClear = visibility == StubVisibility.Clear;
        var big = Pattern(20_000);
        await using (var rpc = await fixture.RelayAsync(level, First))
        {
            Assert.Equal(big, await CallAsync(rpc, EchoService.Echo, big));
            Assert.Equal(
                level == AuthLevel.None ? "" : @"example\alice", await WhoAmIAsync(rpc), ignoreCase: true);

            // The proxy answers it, and the server does not see it. A protected connection then ends, as the numbers of its
            // packets no longer match.
            await ThrowsAsync(AccessDenied, CallAsync(rpc, RecordingFilter.Denied, big));
            if (isClear)
            {
                Assert.Equal([1], await CallAsync(rpc, EchoService.Echo, [1]));
            }
            else
            {
                await Assert.ThrowsAnyAsync<Exception>(() => CallAsync(rpc, EchoService.Echo, [1]));
            }
        }

        // Rewritten when the stub is in the clear, and cut into fragments again.
        await using (var rpc = await fixture.RelayAsync(level, First))
        {
            var secret = string.Concat(Enumerable.Repeat("the secret word is secret", 200));
            var rewriting = CallAsync(rpc, RecordingFilter.Rewritten, Encoding.ASCII.GetBytes(secret));
            if (isClear)
            {
                Assert.Equal(secret.Replace("secret", "public"), Encoding.ASCII.GetString(await rewriting));
            }
            else
            {
                await ThrowsAsync(AccessDenied, rewriting);
            }
        }

        var bind = fixture.Filter.Binds.First();
        Assert.Equal([First], bind.Interfaces);
        Assert.Equal(level == AuthLevel.None ? null : (AuthType.WinNt, level), bind.Auth);
        Assert.All(fixture.Filter.Requests, r => Assert.Equal((First, visibility), (r.Info.Interface, r.Info.Visibility)));
        var (first, stub) = fixture.Filter.Requests.First();
        Assert.Equal(EchoService.Echo, first.Opnum);
        Assert.Equal(visibility == StubVisibility.Sealed ? null : big, stub);
        Assert.Equal(stub, fixture.Filter.Responses.First().Stub);
        Assert.Empty(fixture.Filter.Clients);
    }

    [Fact]
    public async Task BindsAreFiltered()
    {
        var fixture = new ProxyFixture { Filter = new RecordingFilter { Forbidden = Second } };
        var refused = await Assert.ThrowsAsync<RpcException>(() => fixture.RelayAsync(AuthLevel.None, Second));
        Assert.Equal(RpcError.BindRejected, refused.Error);

        // An alter_context gets a fault, and the association goes on: these PDUs are not numbered.
        await using var rpc = await fixture.RelayAsync(AuthLevel.PacketPrivacy, First);
        await ThrowsAsync(AccessDenied, rpc.AlterContextAsync(Second));
        Assert.Equal([1, 2, 3, 4], await CallAsync(rpc, EchoService.Echo, [1, 2, 3, 4]));
    }

    /// <summary>Either side that leaves takes the other with it.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheRelayEndsWithEitherSide(bool isClient)
    {
        var fixture = new ProxyFixture();
        var (client, proxy) = DuplexStream.Create();
        var relaying = RpcProxy.RelayAsync(
            new StreamTransport(proxy), fixture.ConnectServer(), new Relay(new RpcFilter()));
        await using var rpc = await RpcClient.BindAsync(new StreamTransport(client), new Binder(new BindConfig(First)));
        Assert.Equal([1], await CallAsync(rpc, EchoService.Echo, [1]));
        await (isClient ? rpc.DisposeAsync() : fixture.Accepted!.DisposeAsync());
        await relaying.WaitAsync(EchoService.Limit);
        await Assert.ThrowsAnyAsync<Exception>(() => CallAsync(rpc, EchoService.Echo, [1]));
    }

    /// <summary>
    /// Credential injection, with each package and level: the client and the server have a security context each, and accounts
    /// that the other does not know.
    /// </summary>
    [Theory]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.Connect)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketIntegrity)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketPrivacy)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.Connect)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketIntegrity)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketPrivacy)]
    public async Task CredentialsAreInjected(SecurityPackage package, AuthLevel level)
    {
        var fixture = new ProxyFixture { TargetLevel = level };
        var binder = TestServer.Authenticated(
            ProxyFixture.Config(level, First, EchoService.Unknown), package, ProxyFixture.Bob);
        await using var rpc = await fixture.TerminateAsync(binder);

        // The proxy does not authenticate to the server for a client that only binds.
        Assert.Empty(fixture.Connections);
        Assert.Equal(@"example\alice", await WhoAmIAsync(rpc), ignoreCase: true);
        Assert.Equal([0, (byte)level], await CallAsync(rpc, EchoService.Describe));
        var big = Pattern(70_000);
        Assert.Equal(big, await CallAsync(rpc, EchoService.Echo, big));

        // In the clear for the filter, although both sides seal.
        Assert.Equal("a public", Encoding.ASCII.GetString(
            await CallAsync(rpc, RecordingFilter.Rewritten, "a secret"u8.ToArray())));
        await ThrowsAsync(AccessDenied, CallAsync(rpc, RecordingFilter.Denied, big));

        // The server's answers: a fault, and an interface that it does not have.
        await ThrowsAsync(EchoService.Failure, CallAsync(rpc, EchoService.Fail));
        await ThrowsAsync(RpcStatus.NcaSUnkIf, rpc.CallAsync(EchoService.Unknown, EchoService.Echo, new byte[4]));

        // A later interface reaches the server, too.
        await rpc.AlterContextAsync(Second);
        Assert.Equal([1, 2, 3, 4], await rpc.CallAsync(Second, EchoService.Echo, new byte[] { 1, 2, 3, 4 }));

        var client = Assert.IsType<ClientIdentity>(Assert.Single(fixture.Filter.Clients));
        Assert.Equal(@"gateway\bob", client.Name, ignoreCase: true);
        Assert.Equal((BindConfig.AuthTypeOf(package), level), (client.AuthType, client.AuthLevel));
        var (connected, interfaces) = Assert.Single(fixture.Connections);
        Assert.Equal(client, connected);
        Assert.Equal([First, EchoService.Unknown], interfaces);
        Assert.All(fixture.Filter.Requests, r =>
        {
            Assert.Equal((StubVisibility.Clear, level), (r.Info.Visibility, r.Info.AuthLevel));
            Assert.Equal(r.Info.Opnum is EchoService.Echo or RecordingFilter.Rewritten, r.Stub is not null);
        });
        Assert.Contains(fixture.Filter.Responses, r => r.Status == EchoService.Failure);
        Assert.Contains(fixture.Filter.Responses, r => r.Stub?.SequenceEqual(big) == true);
        Assert.Empty(fixture.Failures);
    }

    /// <summary>
    /// The proxy never connects to the server for a client that does not authenticate as it asks, or that the filter refuses.
    /// </summary>
    [Fact]
    public async Task RefusedClientsNeverReachTheServer()
    {
        var fixture = new ProxyFixture
        {
            Options = new RpcServerOptions
            {
                Accounts = [ProxyFixture.Bob],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                MinimumAuthLevel = AuthLevel.PacketPrivacy,
            },
        };

        // NTLM's last leg has no answer: the first call shows the failure.
        var wrong = new NetworkCredential("bob", "wrong", "GATEWAY");
        foreach (var credential in new[] { wrong, EchoService.Alice })
        {
            await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using var rpc = await fixture.TerminateAsync(
                    ProxyFixture.BinderFor(credential, AuthLevel.PacketPrivacy, First));
                await CallAsync(rpc, EchoService.Echo, [1]);
            });
        }

        foreach (var level in new[] { AuthLevel.None, AuthLevel.PacketIntegrity })
        {
            await using var rpc = await fixture.TerminateAsync(level, First);
            await ThrowsAsync(AccessDenied, CallAsync(rpc, EchoService.Echo, [1]));
        }

        Assert.Empty(fixture.Connections);
        Assert.Empty(fixture.Filter.Requests);

        var refusing = new ProxyFixture { Filter = new RecordingFilter { AllowsClient = false } };
        await using var refused = await refusing.TerminateAsync(AuthLevel.PacketPrivacy, First);
        await ThrowsAsync(AccessDenied, CallAsync(refused, EchoService.Echo, [1]));
        await ThrowsAsync(AccessDenied, CallAsync(refused, EchoService.WhoAmI, Pattern(10_000)));
        Assert.Single(refusing.Filter.Clients);
        Assert.Empty(refusing.Filter.Requests);
        Assert.Empty(refusing.Connections);
    }

    /// <summary>The level that a policy requires applies to a client that the proxy itself does not authenticate.</summary>
    [Fact]
    public async Task APolicyRequiresItsLevel()
    {
        var policy = new RpcPolicy().AllowInterface(First).RequireAuthLevel(AuthLevel.PacketIntegrity);
        var hasConnected = false;
        var (client, proxy) = DuplexStream.Create();
        _ = RpcProxy.TerminateAsync(
            new StreamTransport(proxy),
            (_, _, _) =>
            {
                hasConnected = true;
                throw new InvalidOperationException();
            },
            new RpcServerOptions(),
            policy.CreateFilter());
        await using var rpc = await RpcClient.BindAsync(new StreamTransport(client), new Binder(new BindConfig(First)));
        await ThrowsAsync(AccessDenied, CallAsync(rpc, EchoService.Echo, [1]));
        Assert.False(hasConnected);
    }

    /// <summary>The proxy tries once to connect, and every call fails after that.</summary>
    [Fact]
    public async Task TheServerCannotBeReached()
    {
        var attempts = 0;
        var failures = new List<Exception>();
        var (client, proxy) = DuplexStream.Create();
        _ = RpcProxy.TerminateAsync(
            new StreamTransport(proxy),
            async (_, _, _) =>
            {
                attempts++;
                await Task.Yield();
                throw new IOException("no route to the server");
            },
            new RpcServerOptions { OnFailure = failures.Add },
            new RpcFilter());
        await using var rpc = await RpcClient.BindAsync(new StreamTransport(client), new Binder(new BindConfig(First)));
        await ThrowsAsync(RpcStatus.RpcSServerUnavailable, CallAsync(rpc, EchoService.Echo, Pattern(20_000)));
        await ThrowsAsync(RpcStatus.RpcSServerUnavailable, CallAsync(rpc, EchoService.WhoAmI));
        Assert.Equal(1, attempts);
        Assert.IsType<IOException>(Assert.Single(failures));

        // With a wrong password, the server answers for itself.
        var wrong = new ProxyFixture { Target = new NetworkCredential("alice", "wrong", "EXAMPLE") };
        await using var refused = await wrong.TerminateAsync(AuthLevel.PacketPrivacy, First);
        await ThrowsAsync(AccessDenied, CallAsync(refused, EchoService.WhoAmI));
    }

    /// <summary>The client gets the reason why the proxy has no association, as a status only.</summary>
    [Theory]
    [InlineData(SecurityError.LogonDenied, RpcStatus.ErrorAccessDenied)]
    [InlineData(SecurityError.UnknownTarget, RpcStatus.ErrorAccessDenied)]
    [InlineData(SecurityError.NoAuthority, RpcStatus.RpcSServerUnavailable)]
    public async Task TheServerRefusesTheAccount(SecurityError error, uint status)
    {
        var (client, proxy) = DuplexStream.Create();
        _ = RpcProxy.TerminateAsync(
            new StreamTransport(proxy),
            (_, _, _) => throw new SecurityContextException(error, "alice may not log on"),
            new RpcServerOptions(),
            new RpcFilter());
        await using var rpc = await RpcClient.BindAsync(new StreamTransport(client), new Binder(new BindConfig(First)));
        for (var i = 0; i < 2; i++)
        {
            var refused = await Assert.ThrowsAsync<RpcException>(() => CallAsync(rpc, EchoService.WhoAmI));
            Assert.Equal((RpcError.Fault, status), (refused.Error, refused.Status));
            Assert.DoesNotContain("alice", refused.ToString(), StringComparison.Ordinal);
        }
    }

    /// <summary>An interface that the server does not have, alone or before one that it has.</summary>
    [Fact]
    public async Task TheServerDoesNotHaveTheInterface()
    {
        var fixture = new ProxyFixture();
        await using (var rpc = await fixture.TerminateAsync(AuthLevel.PacketPrivacy, EchoService.Unknown))
        {
            for (var i = 0; i < 2; i++)
            {
                await ThrowsAsync(
                    RpcStatus.NcaSUnkIf, rpc.CallAsync(EchoService.Unknown, EchoService.Echo, new byte[4]));
            }
        }

        await using var both = await fixture.TerminateAsync(AuthLevel.PacketPrivacy, EchoService.Unknown, First);
        Assert.Equal([1, 2, 3, 4], await CallAsync(both, EchoService.Echo, [1, 2, 3, 4]));
        await ThrowsAsync(RpcStatus.NcaSUnkIf, both.CallAsync(EchoService.Unknown, EchoService.Echo, new byte[4]));
    }

    /// <summary>A request whose stub the filter does not want reaches the server before its end, and the answer the client.</summary>
    [Fact]
    public async Task CallsStreamThroughTheProxy()
    {
        var fixture = new ProxyFixture();
        await using var rpc = await fixture.TerminateAsync(AuthLevel.PacketPrivacy, First);

        // Scale(2, chunks): the server answers each chunk as it comes.
        await using (var call = await rpc.StartCallAsync(First, EchoService.Scale))
        {
            const int Count = 1000;
            var chunk = new byte[4 + (Count * 4)];
            BitConverter.TryWriteBytes(chunk, Count);
            BitConverter.TryWriteBytes(chunk.AsSpan(4), 21);
            await call.SendAsync(BitConverter.GetBytes(2));
            var response = new List<byte>();
            for (var i = 0; i < 20; i++)
            {
                await call.SendAsync(chunk);

                // Each hop holds the end of what it has until it fills a fragment.
                while (response.Count < (i - 4) * chunk.Length)
                {
                    response.AddRange(Assert.IsType<byte[]>(await call.ReadAsync().WaitAsync(EchoService.Limit)));
                }
            }

            Assert.True(fixture.Echo.HasRespondedEarly);
            await call.FinishAsync(new byte[4]);
            response.AddRange(await call.ReadToEndAsync().WaitAsync(EchoService.Limit));

            // The server cuts the chunks where the fragments do.
            var decoder = new NdrStreamDecoder(NdrSyntax.Ndr20);
            decoder.Feed([.. response]);
            var values = new List<uint>();
            while (decoder.ReadPipeChunk(NdrType.U32, out var scaled) == NdrPipeRead.Chunk)
            {
                values.AddRange(scaled);
            }

            Assert.True(decoder.TryReadValue(NdrType.U32, out var count));
            Assert.Equal((20u * Count, 20 * Count), (count, values.Count));
            Assert.Equal((42u, 0u), (values[0], values[1]));
        }

        // Abandoned halfway, then a call on the same connection.
        await using (var call = await rpc.StartCallAsync(First, EchoService.EchoStream))
        {
            await call.SendAsync(Pattern(100_000));
        }

        Assert.Equal("after", Encoding.ASCII.GetString(
            await CallAsync(rpc, EchoService.EchoStream, "after"u8.ToArray())).TrimEnd('\0'));

        // A denied one fails after its request.
        await using (var call = await rpc.StartCallAsync(First, RecordingFilter.Denied))
        {
            await call.SendAsync(Pattern(100_000));
            await call.FinishAsync();
            await ThrowsAsync(AccessDenied, call.ReadToEndAsync().WaitAsync(EchoService.Limit));
        }

        Assert.Equal([1, 2, 3, 4], await CallAsync(rpc, EchoService.Echo, [1, 2, 3, 4]));
        Assert.Empty(fixture.Failures);
    }

    /// <summary>A client that leaves ends the call that streams to it, on the server too.</summary>
    [Fact]
    public async Task AnAbandonedDownloadEndsOnTheServer()
    {
        var fixture = new ProxyFixture();
        var rpc = await fixture.TerminateAsync(AuthLevel.PacketPrivacy, First);
        var call = await rpc.StartCallAsync(First, EchoService.Endless);
        await call.FinishAsync();
        Assert.NotNull(await call.ReadAsync().WaitAsync(EchoService.Limit));
        await rpc.DisposeAsync();
        await fixture.Echo.Left.Task.WaitAsync(EchoService.Limit);
    }

    [Fact]
    public async Task OverRpcOverHttp()
    {
        using var stop = new CancellationTokenSource();
        var fixture = new ProxyFixture();
        var target = TestServer.Listen(listener => fixture.Server.ListenHttpAsync(listener, stop.Token));
        var channels = new HttpChannels();
        var users = new List<string?>();
        var proxies = new HttpProxyChannels(new HttpProxyChannelsOptions
        {
            Accounts = [ProxyFixture.Bob],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        });

        // Straight to the proxy, terminated; then through it as an RPC proxy, relayed.
        var direct = Listen(async stream =>
        {
            if (await channels.OfferAsync(stream) is { } client)
            {
                await fixture.TerminateAsync(client);
            }
        });
        var relayed = Listen(async stream =>
        {
            if (await proxies.OfferAsync(stream) is { } connection)
            {
                // The proxy decides where its clients go.
                users.Add($"{connection.User}@{connection.Server}:{connection.Port}");
                await RpcProxy.RelayAsync(
                    connection.Transport,
                    await HttpTransport.ConnectDirectAsync("127.0.0.1", target),
                    new Relay(fixture.Filter));
            }
        });
        var big = Pattern(200_000);
        await using (var rpc = await RpcClient.BindAsync(
            await HttpTransport.ConnectDirectAsync("127.0.0.1", direct),
            ProxyFixture.BinderFor(ProxyFixture.Bob, AuthLevel.PacketIntegrity, First)))
        {
            Assert.Equal(@"example\alice", await WhoAmIAsync(rpc), ignoreCase: true);
            Assert.Equal(big, await CallAsync(rpc, EchoService.Echo, big));
        }

        var options = new HttpProxyOptions
        {
            Proxy = new Uri($"http://127.0.0.1:{relayed}"),
            Server = "server.example.com",
            Credential = ProxyFixture.Bob,
        };
        await using (var rpc = await RpcClient.BindAsync(
            await HttpTransport.ConnectProxyAsync(options),
            ProxyFixture.BinderFor(EchoService.Alice, AuthLevel.PacketPrivacy, First)))
        {
            Assert.Equal(@"example\alice", await WhoAmIAsync(rpc), ignoreCase: true);
            Assert.Equal(big, await CallAsync(rpc, EchoService.Echo, big));
            Assert.Equal(StubVisibility.Sealed, fixture.Filter.Requests.Last().Info.Visibility);
        }

        Assert.Equal(@"gateway\bob@server.example.com:593", Assert.Single(users), ignoreCase: true);
        await stop.CancelAsync();

        int Listen(Func<Stream, Task> serve) => TestServer.Listen(async listener =>
        {
            while (true)
            {
                var tcp = await listener.AcceptTcpClientAsync(stop.Token);
                _ = serve(tcp.GetStream());
            }
        });
    }

    /// <summary>A named pipe of an SMB server that hands its bytes to the proxy.</summary>
    [Fact]
    public async Task OverANamedPipe()
    {
        var fixture = new ProxyFixture();
        var pipe = new PipeServer(fixture.TerminateAsync);
        await using var rpc = await RpcClient.BindAsync(
            new TestServer.PipeTransport(pipe), ProxyFixture.BinderFor(ProxyFixture.Bob, AuthLevel.PacketPrivacy, First));
        Assert.Equal(@"example\alice", await WhoAmIAsync(rpc), ignoreCase: true);
        var big = Pattern(30_000);
        Assert.Equal(big, await CallAsync(rpc, EchoService.Echo, big));
    }

    private static byte[] Pattern(int length) => [.. Enumerable.Range(0, length).Select(i => (byte)(i % 251))];

    private static async Task<byte[]> CallAsync(RpcClient rpc, ushort opnum, params byte[] stub) =>
        await rpc.CallAsync(First, opnum, stub).WaitAsync(EchoService.Limit);

    private static async Task<string> WhoAmIAsync(RpcClient rpc) =>
        Encoding.UTF8.GetString(await CallAsync(rpc, EchoService.WhoAmI));

    private static async Task ThrowsAsync(uint status, Task call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(() => call);
        Assert.Equal((RpcError.Fault, status), (error.Error, error.Status));
    }
}
