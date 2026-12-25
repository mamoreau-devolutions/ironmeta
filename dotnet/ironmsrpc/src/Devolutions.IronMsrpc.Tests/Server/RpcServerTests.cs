using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Tests.Server;

/// <summary>The client against the server.</summary>
public class RpcServerTests
{
    private static readonly RpcServerOptions Authenticating = new()
    {
        Accounts = [EchoService.Alice],
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    };

    private readonly EchoService _echo = new(EchoService.First);

    [Fact]
    public async Task UnauthenticatedCalls()
    {
        var failures = new List<Exception>();
        await using var rpc = await TestServer.ConnectAsync(
            new RpcServer([_echo], new RpcServerOptions { OnFailure = failures.Add }), EchoService.First);
        Assert.Equal("hello"u8.ToArray(), await CallAsync(rpc, EchoService.Echo, "hello"u8.ToArray()));
        Assert.Empty(await CallAsync(rpc, EchoService.WhoAmI));

        // NDR64 is preferred when both sides support it.
        Assert.Equal([1, (byte)AuthLevel.None], await CallAsync(rpc, EchoService.Describe));
        await ThrowsAsync(EchoService.Failure, CallAsync(rpc, EchoService.Fail));
        await ThrowsAsync(RpcStatus.NcaSOpRngError, CallAsync(rpc, 99));
        Assert.Empty(failures);
        await ThrowsAsync(RpcStatus.NcaSFaultUnspec, CallAsync(rpc, EchoService.Broken));
        Assert.IsType<InvalidOperationException>(Assert.Single(failures));
        Assert.Equal([1], await CallAsync(rpc, EchoService.Echo, [1]));
    }

    [Fact]
    public void AccountsNeedASecurityContextFactory()
    {
        Assert.Throws<ArgumentException>(
            () => new RpcServer([_echo], new RpcServerOptions { Accounts = [EchoService.Alice] }));
        Assert.Throws<ArgumentException>(
            () => new HttpProxyChannels(new HttpProxyChannelsOptions { Accounts = [EchoService.Alice] }));
    }

    /// <summary>Over TCP, to test the listener of the server: what it does with a port, and how it stops.</summary>
    [Fact]
    public async Task TheEndpointMapperAnswersOverTcp()
    {
        using var stop = new CancellationTokenSource();
        var mapper = new EndpointMapper();
        var server = new RpcServer([mapper, _echo]);
        var port = TestServer.Listen(listener => server.ListenAsync(listener, stop.Token));
        var hidden = Guid.NewGuid();
        mapper.Add(EchoService.First, new IPEndPoint(IPAddress.Loopback, port))
            .Add(EchoService.First, @"\PIPE\echo", @"\\TEST")
            .Add(EchoService.Second, new IPEndPoint(IPAddress.Loopback, 1234), hidden);
        await using (var rpc = await RpcConnection.ConnectAsync(
            "127.0.0.1", port, Epm.Interface, new RpcConnectionOptions()))
        {
            Assert.Equal(port.ToString(), rpc.SecondaryAddress);
            Assert.Equal(port, await RpcConnection.MapTcpAsync(rpc, EchoService.First));
            await NotFoundAsync(EchoService.Unknown);

            // Registered with an object UUID.
            await NotFoundAsync(EchoService.Second);
            Assert.Equal(1234, await RpcConnection.MapTcpAsync(rpc, EchoService.Second, hidden));

            var syntax = rpc.Context(Epm.Interface).Syntax;
            var request = new EptMapRequest(Tower.OverNamedPipe(EchoService.First)).Encode(syntax);
            var response = EptMapResponse.Decode(syntax, await rpc.CallAsync(Epm.Interface, Epm.OpnumMap, request));
            var tower = Assert.Single(response.Towers);
            Assert.Equal((@"\PIPE\echo", @"\\TEST"), (tower.PipeName, tower.NetBiosName));
            await ThrowsAsync(RpcStatus.RpcXBadStubData, rpc.CallAsync(Epm.Interface, Epm.OpnumMap, new byte[3]));

            async Task NotFoundAsync(SyntaxId syntax) => Assert.Equal(
                RpcError.EndpointNotFound,
                (await Assert.ThrowsAsync<RpcException>(() => RpcConnection.MapTcpAsync(rpc, syntax))).Error);
        }

        // Stopping ends the connections, too.
        var open = await RpcConnection.ConnectAsync(
            "127.0.0.1", port, EchoService.First, new RpcConnectionOptions());
        Assert.Equal([1], await CallAsync(open, EchoService.Echo, [1]));
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => CallAsync(open, EchoService.Gated, _echo.CreateGate().Stub));
        await open.DisposeAsync();
    }

    [Fact]
    public async Task AlterContextAndTransferSyntaxes()
    {
        var server = new RpcServer([_echo, new EchoService(EchoService.Second)]);
        await using var rpc = await TestServer.ConnectAsync(
            server, new Binder(new BindConfig(EchoService.First) { Ndr64 = false }));
        Assert.Equal(NdrSyntax.Ndr20, rpc.Context(EchoService.First).Syntax);
        Assert.Equal(0, (await CallAsync(rpc, EchoService.Describe))[0]);
        var other = await rpc.AlterContextAsync(EchoService.Second);
        Assert.Equal(NdrSyntax.Ndr64, other.Syntax);
        Assert.Equal(1, (await rpc.CallAsync(EchoService.Second, EchoService.Describe, default))[0]);
        await Assert.ThrowsAsync<RpcException>(() => rpc.AlterContextAsync(EchoService.Unknown));
        var unbound = await Assert.ThrowsAsync<RpcException>(
            () => rpc.CallAsync(EchoService.Unknown, EchoService.Echo, default));
        Assert.Equal(RpcError.InterfaceNotBound, unbound.Error);
        Assert.Equal([1], await CallAsync(rpc, EchoService.Echo, [1]));
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.Connect)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketIntegrity)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketPrivacy)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketIntegrity)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketPrivacy)]
    public async Task AuthenticatedCalls(SecurityPackage package, AuthLevel level)
    {
        // Small fragments both ways: the stubs below span many of them.
        var config = new BindConfig(EchoService.First, EchoService.Second)
        {
            AuthLevel = level,
            MaxTransmitFragment = Bind.MinMaxFragment,
            MaxReceiveFragment = Bind.MinMaxFragment,
        };
        var server = new RpcServer([_echo, new EchoService(EchoService.Second)], Authenticating);
        await using var rpc = await TestServer.ConnectAsync(server, TestServer.Authenticated(config, package));
        Assert.Equal(level, rpc.AuthLevel);
        Assert.Equal(
            @"EXAMPLE\alice", Encoding.UTF8.GetString(await CallAsync(rpc, EchoService.WhoAmI)), ignoreCase: true);
        Assert.Equal((byte)level, (await CallAsync(rpc, EchoService.Describe))[1]);
        var big = Bytes(100_000);
        Assert.Equal(big, await CallAsync(rpc, EchoService.Echo, big));

        // The verification trailer of the first request of the second interface is removed.
        Assert.Equal([1, 2, 3, 4], await rpc.CallAsync(EchoService.Second, EchoService.Echo, new byte[] { 1, 2, 3, 4 }));
        await Task.WhenAll(Enumerable.Range(0, 8).Select(async i =>
        {
            var stub = Bytes(3000 + i);
            Assert.Equal(stub, await CallAsync(rpc, EchoService.Echo, stub));
        })).WaitAsync(EchoService.Limit);
        await ThrowsAsync(EchoService.Failure, CallAsync(rpc, EchoService.Fail));
        Assert.Equal([1], await CallAsync(rpc, EchoService.Echo, [1]));
    }

    /// <summary>
    /// The domain, the user, the password, and whether the server takes them. Of the two users named bob, one without a domain
    /// is the first.
    /// </summary>
    public static TheoryData<string, string, string, bool> Logins => new()
    {
        { "EXAMPLE", "alice", "Passw0rd!", true },
        { "", "alice", "Passw0rd!", true },
        { "", "alice", "wrong", false },
        { "OTHER", "alice", "Passw0rd!", false },
        { "", "nobody", "Passw0rd!", false },
        { "EXAMPLE", "bob", "first", true },
        { "OTHER", "bob", "second", true },
        { "", "bob", "first", true },
        { "EXAMPLE", "bob", "second", false },
        { "OTHER", "bob", "first", false },
        { "", "bob", "second", false },
    };

    [Theory]
    [MemberData(nameof(Logins))]
    public async Task NtlmClientsMayLeaveTheirDomainOut(string domain, string user, string password, bool isTaken)
    {
        var options = Authenticating with
        {
            Accounts = [EchoService.Alice, new("bob", "first", "EXAMPLE"), new("bob", "second", "OTHER")],
        };
        var expected = domain.Length == 0 ? user : $@"{domain}\{user}";
        foreach (var package in new[] { SecurityPackage.Ntlm, SecurityPackage.Negotiate })
        {
            var binder = TestServer.Authenticated(
                new BindConfig(EchoService.First), package, new NetworkCredential(user, password, domain));
            if (isTaken)
            {
                Assert.Equal(expected, await WhoAmIAsync(binder), ignoreCase: true);
            }
            else
            {
                await Assert.ThrowsAsync<RpcException>(() => WhoAmIAsync(binder));
            }
        }

        async Task<string> WhoAmIAsync(Binder binder)
        {
            await using var rpc = await TestServer.ConnectAsync(new RpcServer([_echo], options), binder);
            return Encoding.UTF8.GetString(await CallAsync(rpc, EchoService.WhoAmI));
        }
    }

    /// <summary>Which calls carry a verification trailer that the server checks.</summary>
    [Theory]
    [InlineData(AuthLevel.PacketPrivacy, true, new byte[] { 1, 0, 1, 0 })]
    [InlineData(AuthLevel.PacketIntegrity, false, new byte[] { 1, 1, 1, 1 })]
    [InlineData(AuthLevel.Connect, true, new byte[] { 0, 0, 0, 0 })]
    public async Task VerificationTrailers(AuthLevel level, bool headerSigning, byte[] expected)
    {
        var config = new BindConfig(EchoService.First, EchoService.Second)
        {
            AuthLevel = level,
            HeaderSigning = headerSigning,
        };
        var server = new RpcServer([_echo, new EchoService(EchoService.Second)], Authenticating);
        await using var rpc = await TestServer.ConnectAsync(server, TestServer.Authenticated(config));
        var verified = new List<byte>();
        foreach (var syntax in new[] { EchoService.First, EchoService.First, EchoService.Second, EchoService.Second })
        {
            verified.AddRange(await rpc.CallAsync(syntax, EchoService.Verified, default));
        }

        Assert.Equal(expected, verified);
    }

    [Fact]
    public async Task VerificationTrailerMismatches()
    {
        // A client that adds no trailers of its own: the test writes them into the stub.
        var config = new BindConfig(EchoService.First) { VerificationTrailer = false, HeaderSigning = false };
        await using var rpc = await TestServer.ConnectAsync(
            new RpcServer([_echo], Authenticating), TestServer.Authenticated(config));
        byte[] stub = [1, 2, 3, 4];
        var right = With(new() { PresentationContext = (EchoService.First, SyntaxId.Ndr64) });
        Assert.Equal(stub, await CallAsync(rpc, EchoService.Echo, right));
        Assert.Equal([1], await CallAsync(rpc, EchoService.Verified, right));
        await DeniedAsync(With(new() { PresentationContext = (EchoService.Second, SyntaxId.Ndr64) }));
        await DeniedAsync(With(new() { PresentationContext = (EchoService.First, SyntaxId.Ndr20) }));

        // The bind arrived without the header signing offer.
        await DeniedAsync(With(new() { Bitmask = VerificationTrailer.ClientSupportHeaderSigning }));

        // The client's calls so far: 2 to 6.
        Assert.Equal(stub, await CallAsync(rpc, EchoService.Echo, WithHeader(7, EchoService.Echo)));
        await DeniedAsync(WithHeader(8, EchoService.Fail));

        // An unknown command that the server must process.
        await DeniedAsync([.. stub, .. VerificationTrailer.Signature, 0xFF, 0xC0, 0, 0]);
        Assert.Equal([5], await CallAsync(rpc, EchoService.Echo, [5]));

        byte[] With(VerificationTrailer trailer) => trailer.AppendTo(stub);

        byte[] WithHeader(uint callId, ushort opnum) => With(new()
        {
            Header = new VerificationHeader(0, 0x10, callId, rpc.Context(EchoService.First).ContextId, opnum),
        });

        Task DeniedAsync(byte[] request) =>
            ThrowsAsync(RpcStatus.ErrorAccessDenied, CallAsync(rpc, EchoService.Echo, request));
    }

    /// <summary>
    /// The connection stays in step after calls that were given up, and the next ones get their own answers. Sealed, so that a
    /// lost or extra PDU would break the sequence numbers.
    /// </summary>
    [Fact]
    public async Task AbandonedCalls()
    {
        await using var rpc = await TestServer.ConnectAsync(
            new RpcServer([_echo], Authenticating), TestServer.Authenticated(new BindConfig(EchoService.First)));
        for (var i = 0; i < 3; i++)
        {
            var (number, stub) = _echo.CreateGate(Bytes(50_000));
            using var cancellation = new CancellationTokenSource(50);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => rpc.CallAsync(EchoService.First, EchoService.Gated, stub, null, cancellation.Token));
            _echo.Open(number);
            Assert.Equal(0, rpc.OutstandingCalls);
            Assert.Equal([1], await CallAsync(rpc, EchoService.Echo, [1]));
        }
    }

    /// <summary>A service that blocks its thread holds up its own connection only.</summary>
    [Fact]
    public async Task ABlockingServiceHoldsItsConnectionOnly()
    {
        var server = new RpcServer([_echo]);
        await using var blocked = await TestServer.ConnectAsync(server, EchoService.First);
        await using var other = await TestServer.ConnectAsync(server, EchoService.First);
        var (number, stub) = _echo.CreateGate();
        var blocking = CallAsync(blocked, EchoService.Blocking, stub);
        Assert.Equal([1], await CallAsync(other, EchoService.Echo, [1]));
        Assert.False(blocking.IsCompleted);
        _echo.Open(number);
        Assert.Equal(stub, await blocking);
    }

    /// <summary>An alter_context given up before its answer: the next one waits for that answer.</summary>
    /// <summary>An operation that waits went on for ever after its client left, and the connection with it.</summary>
    [Fact]
    public async Task AWaitingOperationLearnsThatTheClientLeft()
    {
        var (client, other) = DuplexStream.Create();
        var serving = new RpcServer([_echo]).ServeAsync(new StreamTransport(other));
        var rpc = await RpcClient.BindAsync(
            new StreamTransport(client), new Binder(new BindConfig(EchoService.First))).WaitAsync(EchoService.Limit);
        var call = CallAsync(rpc, EchoService.Waiting);
        await _echo.Waits.Task.WaitAsync(EchoService.Limit);
        await rpc.DisposeAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => call);
        await _echo.Left.Task.WaitAsync(EchoService.Limit);
        await serving.WaitAsync(EchoService.Limit);
    }

    /// <summary>One whose client gave up the call held up the next calls of the connection for ever.</summary>
    [Fact]
    public async Task AWaitingOperationLearnsThatItsAnswerIsNotWanted()
    {
        await using var rpc = await TestServer.ConnectAsync(new RpcServer([_echo]), EchoService.First);
        using var cancellation = new CancellationTokenSource();
        var call = rpc.CallAsync(EchoService.First, EchoService.Waiting, default, null, cancellation.Token);
        await _echo.Waits.Task.WaitAsync(EchoService.Limit);
        var next = CallAsync(rpc, EchoService.Echo, [1]);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
        await _echo.Left.Task.WaitAsync(EchoService.Limit);
        Assert.Equal([1], await next.WaitAsync(EchoService.Limit));
    }

    [Fact]
    public async Task AbandonedAlterContext()
    {
        var server = new RpcServer([_echo, new EchoService(EchoService.Second)]);
        await using var rpc = await TestServer.ConnectAsync(server, EchoService.First);
        var (number, stub) = _echo.CreateGate();
        var busy = CallAsync(rpc, EchoService.Gated, stub);
        using var cancellation = new CancellationTokenSource(100);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => rpc.AlterContextAsync(EchoService.Second, cancellationToken: cancellation.Token));
        var altering = rpc.AlterContextAsync(EchoService.Second);
        await Task.Delay(50);
        _echo.Open(number);
        await altering.WaitAsync(EchoService.Limit);
        Assert.Equal(stub, await busy);
        Assert.Equal([1], await rpc.CallAsync(EchoService.Second, EchoService.Echo, new byte[] { 1 }));
    }

    [Fact]
    public async Task WrongPassword()
    {
        var server = new RpcServer([_echo], Authenticating);
        var wrong = new NetworkCredential(EchoService.Alice.UserName, "wrong", EchoService.Alice.Domain);
        var config = new BindConfig(EchoService.First);

        // NTLM: the auth3 is not answered, so the bind succeeds and the calls are denied.
        await using var rpc = await TestServer.ConnectAsync(
            server, TestServer.Authenticated(config, SecurityPackage.Ntlm, wrong));
        await ThrowsAsync(RpcStatus.ErrorAccessDenied, CallAsync(rpc, EchoService.Echo));

        // SPNEGO: the alter_context that carries the last leg fails.
        await Assert.ThrowsAnyAsync<Exception>(() => TestServer.ConnectAsync(
            server, TestServer.Authenticated(config, SecurityPackage.Negotiate, wrong)));

        // A server without accounts takes no authentication.
        var refused = await Assert.ThrowsAsync<RpcException>(
            () => TestServer.ConnectAsync(new RpcServer([_echo]), TestServer.Authenticated(config)));
        Assert.Equal(RejectReason.AuthenticationTypeNotRecognized, refused.RejectReason);
    }

    [Fact]
    public async Task MinimumAuthenticationLevel()
    {
        var server = new RpcServer([_echo], Authenticating with { MinimumAuthLevel = AuthLevel.PacketPrivacy });
        await using var anonymous = await TestServer.ConnectAsync(server, EchoService.First);
        await ThrowsAsync(RpcStatus.ErrorAccessDenied, CallAsync(anonymous, EchoService.Echo, Bytes(20_000)));
        await using var sealing = await TestServer.ConnectAsync(
            server, TestServer.Authenticated(new BindConfig(EchoService.First)));
        Assert.Equal([1, 2, 3, 4], await CallAsync(sealing, EchoService.Echo, [1, 2, 3, 4]));
    }

    /// <summary>Over TCP, to test the two listeners for RPC over HTTP. The other tests of it run in memory.</summary>
    [Fact]
    public async Task TheListenersOfRpcOverHttp()
    {
        using var stop = new CancellationTokenSource();
        var server = new RpcServer([_echo]);
        var direct = TestServer.Listen(listener => server.ListenHttpAsync(listener, stop.Token));
        var proxy = TestServer.Listen(
            listener => server.ListenHttpProxyAsync(listener, new HttpProxyChannels(), stop.Token));
        var options = new HttpProxyOptions { Proxy = new Uri($"http://127.0.0.1:{proxy}"), Server = "server.example.com" };
        foreach (var connect in new[]
        {
            () => HttpTransport.ConnectDirectAsync("127.0.0.1", direct),
            () => HttpTransport.ConnectProxyAsync(options),
        })
        {
            await using var rpc = await RpcClient.BindAsync(
                await connect(), new Binder(new BindConfig(EchoService.First)));
            Assert.Equal([1], await CallAsync(rpc, EchoService.Echo, [1]));
        }

        await stop.CancelAsync();
    }

    [Theory]
    [InlineData(AuthLevel.None)]
    [InlineData(AuthLevel.PacketPrivacy)]
    public async Task RpcOverHttp(AuthLevel level)
    {
        var server = new RpcServer([_echo, new EchoService(EchoService.Second)], Authenticating);
        var config = new BindConfig(EchoService.First, EchoService.Second)
        {
            AuthLevel = level,
            MaxTransmitFragment = Bind.MinMaxFragment,
            MaxReceiveFragment = Bind.MinMaxFragment,
        };
        await using var rpc = await RpcClient.BindAsync(
            await HttpTransport.ConnectDirectAsync("server", 593, MemoryConnector.ToHttp(server)),
            level == AuthLevel.None ? new Binder(config) : TestServer.Authenticated(config));

        // Enough for the client to acknowledge the OUT channel several times.
        var big = Bytes(300_000);
        Assert.Equal(big, await CallAsync(rpc, EchoService.Echo, big));

        // Its verification trailer is removed, but not the padding that aligned it.
        Assert.Equal(
            level == AuthLevel.None ? "other" : "other\0\0\0",
            Encoding.ASCII.GetString(
                await rpc.CallAsync(EchoService.Second, EchoService.Echo, "other"u8.ToArray())));
    }

    [Theory]
    [InlineData(HttpChannelRecycling.SameProxy, HttpProxyAuthentication.Ntlm)]
    [InlineData(HttpChannelRecycling.OtherProxy, HttpProxyAuthentication.Negotiate)]
    public async Task RpcOverHttpThroughAProxy(HttpChannelRecycling recycling, HttpProxyAuthentication authentication)
    {
        var channels = new HttpProxyChannels(new HttpProxyChannelsOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            OutChannelLifetime = 100_000,
            Recycling = recycling,
        });
        var options = new HttpProxyOptions
        {
            Proxy = new Uri("http://proxy.example.com"),
            Server = "server.example.com",
            Connector = MemoryConnector.ToHttpProxy(new RpcServer([_echo], Authenticating), channels),
            Credential = EchoService.Alice,
            Authentication = authentication,
            KdcUrl = TestServer.AbsentKdc,
            ChannelLifetime = 128 * 1024,
        };
        await using (var rpc = await RpcClient.BindAsync(
            await HttpTransport.ConnectProxyAsync(options),
            TestServer.Authenticated(new BindConfig(EchoService.First))))
        {
            // About 1.2 MB each way, within the receive windows of both ends. A sender left waiting for an acknowledgment
            // would take 30 s.
            var big = Bytes(300_000);
            for (var i = 0; i < 4; i++)
            {
                Assert.Equal(big, await CallAsync(rpc, EchoService.Echo, big));
            }

            await Task.WhenAll(Enumerable.Range(0, 8).Select(async i =>
            {
                var stub = Bytes(50_000 + i);
                Assert.Equal(stub, await CallAsync(rpc, EchoService.Echo, [.. stub]));
            })).WaitAsync(EchoService.Limit);
        }

        await TestServer.RecycledAsync(channels, 8, 10);
        var wrong = new NetworkCredential(EchoService.Alice.UserName, "wrong", EchoService.Alice.Domain);
        foreach (var credential in new[] { null, wrong })
        {
            await Assert.ThrowsAsync<HttpRequestException>(
                () => HttpTransport.ConnectProxyAsync(options with { Credential = credential }));
        }
    }

    /// <summary>
    /// Large responses to small requests: the acknowledgments alone use the IN channel up, which then recycles.
    /// </summary>
    [Fact]
    public async Task DownloadsRecycleTheInChannel()
    {
        var channels = new HttpProxyChannels();
        await using var rpc = await RpcClient.BindAsync(
            await HttpTransport.ConnectProxyAsync(new HttpProxyOptions
            {
                Proxy = new Uri("http://proxy.example.com"),
                Server = "server.example.com",
                Connector = MemoryConnector.ToHttpProxy(new RpcServer([_echo]), channels),
                ChannelLifetime = 128 * 1024,
            }),
            new Binder(new BindConfig(EchoService.First)));

        // Leaves the IN channel some 7 KB: room for the request, not for the 128 acknowledgments of 4 MiB.
        await CallAsync(rpc, EchoService.Echo, new byte[120_000]);
        Assert.Equal(0, channels.Recycled.In);
        const int Size = 4 * 1024 * 1024;
        for (var i = 0; i < 2; i++)
        {
            Assert.Equal(Size, (await CallAsync(rpc, EchoService.Download, BitConverter.GetBytes(Size))).Length);
        }

        await TestServer.RecycledAsync(channels, 1, 0);
        Assert.Equal(1, channels.Recycled.In);
    }

    /// <summary>
    /// Pipes streamed across fragments, sealed: other calls wait for the end of the request, and the response is decoded chunk
    /// by chunk as its fragments come.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StreamingPipes(bool ndr64)
    {
        await using var rpc = await TestServer.ConnectAsync(
            new RpcServer([_echo], Authenticating),
            TestServer.Authenticated(new BindConfig(EchoService.First) { Ndr64 = ndr64 }));
        var syntax = rpc.Context(EchoService.First).Syntax;
        var encoder = new NdrEncoder(syntax);
        Task<byte[]> other;
        await using (var call = await rpc.StartCallAsync(EchoService.First, EchoService.Scale))
        {
            encoder.WriteValue(U32, 3u);
            other = CallAsync(rpc, EchoService.Echo, [1]);
            for (var chunk = 0u; chunk < 50; chunk++)
            {
                encoder.WritePipeChunk(U32, [.. Enumerable.Range(0, 1000).Select(i => (chunk * 1000) + (uint)i)]);
                await call.SendAsync(encoder.TakeWritten());
            }

            encoder.WritePipeEnd(U32);
            await call.FinishAsync(encoder.ToArray());
            var decoder = new NdrStreamDecoder(syntax);
            var scaled = new List<uint>();
            var parts = 0;
            NdrPipeRead read;
            while ((read = decoder.ReadPipeChunk(U32, out var items)) != NdrPipeRead.End)
            {
                if (read == NdrPipeRead.NeedMore)
                {
                    decoder.Feed((await call.ReadAsync().WaitAsync(EchoService.Limit))!);
                    parts++;
                }
                else
                {
                    scaled.AddRange(items);
                }
            }

            decoder.Feed(await call.ReadToEndAsync());
            Assert.True(decoder.TryReadValue(U32, out var count));
            Assert.Equal(50_000u, count);
            Assert.True(parts > 10, $"{parts} fragments");
            Assert.Equal(Enumerable.Range(0, 50_000).Select(v => (uint)v * 3), scaled);
        }

        Assert.Equal([1], await other);
        Assert.True(_echo.HasRespondedEarly);

        // A request given up halfway: the connection goes on.
        await using (var cut = await rpc.StartCallAsync(EchoService.First, EchoService.Scale))
        {
            await cut.SendAsync(new byte[20_000]);
        }

        Assert.Equal([2], await CallAsync(rpc, EchoService.Echo, [2]));

        // A response left unread holds the client's reader up, until it is given up.
        await using (var unread = await rpc.StartCallAsync(EchoService.First, EchoService.EchoStream))
        {
            await unread.FinishAsync(new byte[200_000]);
            var held = CallAsync(rpc, EchoService.Echo, [3]);
            await Task.Delay(200);
            Assert.False(held.IsCompleted);
            await unread.DisposeAsync();
            Assert.Equal([3], await held);
        }

        await using var failing = await rpc.StartCallAsync(EchoService.First, EchoService.Fail);
        await failing.FinishAsync();
        await ThrowsAsync(EchoService.Failure, failing.ReadToEndAsync());
    }

    /// <summary>The operations of an interface, described once, serve the client and the server.</summary>
    [Fact]
    public async Task TypedOperations()
    {
        var add = new RpcOperation<(uint, uint), (uint Sum, string? Text)>(
            EchoService.First, 7, "Add", Parameters(U32, U32), Parameters(U32, Unique(WideString)));
        var service = new RpcService(EchoService.First)
            .Serve(add, (_, request) => (request.Item1 + request.Item2, $"{request.Item1}+{request.Item2}"));
        await using var rpc = await TestServer.ConnectAsync(service);
        Assert.Equal((5u, "2+3"), await rpc.CallAsync(add, (2u, 3u)));
        await ThrowsAsync(RpcStatus.RpcXBadStubData, rpc.CallAsync(EchoService.First, 7, new byte[2]));
        await ThrowsAsync(RpcStatus.NcaSOpRngError, rpc.CallAsync(EchoService.First, 8, default));
    }

    [Fact]
    public async Task OverANamedPipe()
    {
        var server = new RpcServer([_echo], Authenticating with { SecondaryAddress = @"\PIPE\echo" });
        await using var rpc = await RpcClient.BindAsync(
            new TestServer.PipeTransport(server.OpenPipe()),
            TestServer.Authenticated(new BindConfig(EchoService.First)));
        Assert.Equal(@"\PIPE\echo", rpc.SecondaryAddress);
        var big = Bytes(100_000);
        Assert.Equal(big, await CallAsync(rpc, EchoService.Echo, big));
    }

    private static byte[] Bytes(int length) => [.. Enumerable.Range(0, length).Select(i => (byte)(i % 251))];

    private static Task<byte[]> CallAsync(RpcClient rpc, ushort opnum, params byte[] stub) =>
        rpc.CallAsync(EchoService.First, opnum, stub).WaitAsync(EchoService.Limit);

    private static async Task ThrowsAsync(uint status, Task call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(() => call);
        Assert.Equal((RpcError.Fault, status), (error.Error, error.Status));
    }
}
