using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

public class ClientLiveTests
{
    private static readonly SyntaxId Drsuapi = new("e3514235-4b06-11d1-ab04-00c04fc2dcd2", 4, 0);
    private static readonly SyntaxId Unknown = new("00000001-0002-0003-0404-040404040404", 1, 0);

    [SkippableFact]
    public async Task EndpointMapperOverTcp()
    {
        var (host, connector) = (LiveServer.Host, TestGateway.Connector);
        Assert.True(await RpcConnection.MapTcpAsync(host, Drsuapi, connector) > 1024);
        var error = await Assert.ThrowsAsync<RpcException>(() => RpcConnection.MapTcpAsync(host, Unknown, connector));
        Assert.Equal(RpcError.EndpointNotFound, error.Error);
    }

    /// <summary>SPNEGO without a KDC, which chooses NTLM.</summary>
    [SkippableTheory]
    [InlineData(AuthLevel.PacketPrivacy, true)]
    [InlineData(AuthLevel.PacketPrivacy, false)]
    [InlineData(AuthLevel.PacketIntegrity, true)]
    [InlineData(AuthLevel.PacketIntegrity, false)]
    public async Task NtlmThroughSpnego(AuthLevel level, bool headerSigning)
    {
        await using var rpc = await ConnectAsync(LiveServer.Options with
        {
            Package = SecurityPackage.Negotiate,
            Bind = new BindConfig { AuthLevel = level, HeaderSigning = headerSigning },
        });
        var port = await RpcConnection.MapTcpAsync(rpc, Drsuapi);
        Assert.Equal(port, await RpcConnection.MapTcpAsync(rpc, Drsuapi));
    }

    /// <summary>
    /// Concurrent calls on one protected connection: the requests are protected and sent in order, and the responses are
    /// routed by call ID.
    /// </summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketPrivacy, true)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketPrivacy, false)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketIntegrity, true)]
    [InlineData(SecurityPackage.Ntlm, AuthLevel.PacketIntegrity, false)]
    [InlineData(SecurityPackage.Kerberos, AuthLevel.PacketPrivacy, true)]
    [InlineData(SecurityPackage.Kerberos, AuthLevel.PacketPrivacy, false)]
    [InlineData(SecurityPackage.Kerberos, AuthLevel.PacketIntegrity, true)]
    [InlineData(SecurityPackage.Kerberos, AuthLevel.PacketIntegrity, false)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketPrivacy, true)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketPrivacy, false)]
    [InlineData(SecurityPackage.Negotiate, AuthLevel.PacketIntegrity, true)]
    public async Task ConcurrentProtectedCalls(SecurityPackage package, AuthLevel level, bool headerSigning)
    {
        var options = LiveServer.OptionsFor(package) with
        {
            Bind = new BindConfig { AuthLevel = level, HeaderSigning = headerSigning },
        };
        await using var rpc = await ConnectAsync(options);
        Assert.Equal(level, rpc.AuthLevel);
        var port = await RpcConnection.MapTcpAsync(rpc, Drsuapi);
        var calls = Enumerable.Range(0, 6)
            .Select(i => RpcConnection.MapTcpAsync(rpc, i % 3 == 1 ? Unknown : Drsuapi)).ToArray();
        for (var i = 0; i < calls.Length; i++)
        {
            if (i % 3 == 1)
            {
                var error = await Assert.ThrowsAsync<RpcException>(() => calls[i]);
                Assert.Equal(RpcError.EndpointNotFound, error.Error);
            }
            else
            {
                Assert.Equal(port, await calls[i]);
            }
        }

        Assert.Equal(0, rpc.OutstandingCalls);
    }

    [SkippableFact]
    public async Task WrongPassword()
    {
        TestGateway.SkipInjection("the client has another account");
        var options = LiveServer.Options;
        options = options with { Credential = new(options.Credential!.UserName, "not the password") };
        await using var rpc = await ConnectAsync(options);

        // auth3 has no answer: the first call tells.
        var error = await Assert.ThrowsAsync<RpcException>(() => RpcConnection.MapTcpAsync(rpc, Drsuapi));
        Assert.Equal((RpcError.Fault, RpcStatus.ErrorAccessDenied), (error.Error, error.Status));
    }

    /// <summary>
    /// Calls abandoned before their answer (a timeout): Windows keeps the connection open after their orphaned PDUs
    /// (negotiated at bind time), the late answers are discarded, and the next calls get theirs. Sealed, so that the sequence
    /// numbers must stay in step.
    /// </summary>
    [SkippableFact]
    public async Task AbandonedCalls()
    {
        await using var rpc = await ConnectAsync(LiveServer.Options);
        Assert.True(rpc.BindTimeFeatures.HasFlag(BindTimeFeatures.KeepConnectionOnOrphan));
        var port = await RpcConnection.MapTcpAsync(rpc, Drsuapi);
        for (var i = 0; i < 5; i++)
        {
            using var cancellation = new CancellationTokenSource();
            var call = RpcConnection.MapTcpAsync(rpc, Drsuapi, default, cancellation.Token);
            await cancellation.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
            Assert.Equal(port, await RpcConnection.MapTcpAsync(rpc, Drsuapi));
        }

        Assert.Equal(0, rpc.OutstandingCalls);
    }

    /// <summary>
    /// A streaming call (as pipes are sent), sealed: the request sent in small pieces, the response read fragment by
    /// fragment; a streaming call dropped halfway leaves the connection usable.
    /// </summary>
    [SkippableFact]
    public async Task StreamingCalls()
    {
        await using var rpc = await ConnectAsync(LiveServer.Options);
        var port = await RpcConnection.MapTcpAsync(rpc, Drsuapi);
        var syntax = rpc.Context(Epm.Interface).Syntax;
        var stub = new EptMapRequest(Tower.OverTcp(Drsuapi)).Encode(syntax);
        for (var i = 0; i < 3; i++)
        {
            await using (var call = await rpc.StartCallAsync(Epm.Interface, Epm.OpnumMap))
            {
                foreach (var piece in stub.Chunk(16))
                {
                    await call.SendAsync(piece);
                }

                await call.FinishAsync();
                var response = EptMapResponse.Decode(syntax, await call.ReadToEndAsync());
                Assert.Contains(response.Towers, tower => tower.TcpPort == port);
            }

            await using (var abandoned = await rpc.StartCallAsync(Epm.Interface, Epm.OpnumMap))
            {
                await abandoned.SendAsync(stub.AsMemory(0, 20));
            }

            Assert.Equal(port, await RpcConnection.MapTcpAsync(rpc, Drsuapi));
        }

        Assert.Equal(0, rpc.OutstandingCalls);
    }

    /// <summary>
    /// Windows checks the verification trailer (MS-RPCE 2.2.2.13): a sealed endpoint mapper call whose trailer states another
    /// presentation context, or a header signing offer the bind did not carry, fails; the trailer of the right context
    /// passes. The client adds none of its own; the test writes them.
    /// </summary>
    [SkippableFact]
    public async Task WindowsChecksTheVerificationTrailer()
    {
        var options = LiveServer.Options with
        {
            Bind = new BindConfig { VerificationTrailer = false, HeaderSigning = false },
        };
        await using (var rpc = await ConnectAsync(options))
        {
            var syntax = SyntaxId.From(rpc.Context(Epm.Interface).Syntax);
            await CallAsync(rpc, new VerificationTrailer { PresentationContext = (Epm.Interface, syntax) });
            var error = await Assert.ThrowsAsync<RpcException>(
                () => CallAsync(rpc, new VerificationTrailer { PresentationContext = (Drsuapi, syntax) }));
            Assert.Equal(RpcError.Fault, error.Error);
        }

        // Each failure may close the connection: a new one.
        await using (var rpc = await ConnectAsync(options))
        {
            var error = await Assert.ThrowsAsync<RpcException>(() => CallAsync(
                rpc, new VerificationTrailer { Bitmask = VerificationTrailer.ClientSupportHeaderSigning }));
            Assert.Equal(RpcError.Fault, error.Error);
        }

        static async Task CallAsync(RpcClient rpc, VerificationTrailer trailer)
        {
            var syntax = rpc.Context(Epm.Interface).Syntax;
            var stub = trailer.AppendTo(new EptMapRequest(Tower.OverTcp(Drsuapi)).Encode(syntax));
            var response = await rpc.CallAsync(Epm.Interface, Epm.OpnumMap, stub);
            Assert.Equal(0u, EptMapResponse.Decode(syntax, response).Status);
        }
    }

    private static Task<RpcClient> ConnectAsync(RpcConnectionOptions options) =>
        RpcConnection.ConnectAsync(LiveServer.Host, Epm.Port, Epm.Interface, options);
}
