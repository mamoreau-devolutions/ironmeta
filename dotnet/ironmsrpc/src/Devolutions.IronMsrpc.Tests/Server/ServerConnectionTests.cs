using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Tests.Server;

/// <summary>The server, PDU by PDU, through a pipe.</summary>
public class ServerConnectionTests
{
    private const uint AuthContext = 79_231;

    private readonly EchoService _echo = new(EchoService.First);

    /// <summary>
    /// Security context multiplexing is not advertised: a second context on the association would fail it, and every call after.
    /// </summary>
    [Fact]
    public async Task MultiplexingIsNotAdvertised()
    {
        using var connection = new ServerConnection(new RpcServerOptions(), [EchoService.First], 1);
        var offered = BindTimeFeatures.SecurityContextMultiplexing | BindTimeFeatures.KeepConnectionOnOrphan;
        var bind = new Bind
        {
            Contexts =
            [
                new ContextElement(0, EchoService.First, SyntaxId.Ndr20),
                ContextElement.ForBindTimeFeatures(1, EchoService.First, offered),
            ],
        };
        await connection.ReceiveAsync(new RpcPdu(1, bind).Encode());
        Assert.Equal(BindTimeFeatures.KeepConnectionOnOrphan, connection.BindTimeFeatures);
    }

    [Fact]
    public async Task CallsInFragmentsAreBounded()
    {
        using var connection = new ServerConnection(new RpcServerOptions(), [EchoService.First], 1);
        await connection.ReceiveAsync(new RpcPdu(1, CreateBind()).Encode());
        for (var i = 0u; i < ServerConnection.MaxPartialCalls; i++)
        {
            Assert.Empty(await connection.ReceiveAsync(Request(i + 2, 0, PfcFlags.FirstFragment, new byte[8])));
        }

        await Assert.ThrowsAsync<WireFormatException>(
            () => connection.ReceiveAsync(Request(1000, 0, PfcFlags.FirstFragment, new byte[8])).AsTask());
    }

    [Fact]
    public async Task BrokenProtocol()
    {
        await RefusedAsync(false, Request(2, 0, PfcFlags.SingleFragment, []));
        await RefusedAsync(false, new RpcPdu(2, CreateBind(PacketType.AlterContext)).Encode());
        await RefusedAsync(true, new RpcPdu(2, CreateBind()).Encode());
        await RefusedAsync(true, new RpcPdu(2, new Response()).Encode());
        await RefusedAsync(true, Request(2, 0, PfcFlags.LastFragment, []));

        // A request that is only its type.
        await RefusedAsync(true, [5, 0, 0]);

        async Task RefusedAsync(bool isBound, byte[] pdu)
        {
            using var connection = new ServerConnection(new RpcServerOptions(), [EchoService.First], 1);
            if (isBound)
            {
                await connection.ReceiveAsync(new RpcPdu(1, CreateBind()).Encode());
            }

            await Assert.ThrowsAsync<WireFormatException>(() => connection.ReceiveAsync(pdu).AsTask());
        }
    }

    [Fact]
    public async Task ABindWithSmallFragmentsIsRefused()
    {
        await using var pipe = new RpcServer([_echo]).OpenPipe();
        pipe.Write(new RpcPdu(1, new Bind { MaxReceiveFragment = 100, Contexts = CreateBind().Contexts }).Encode());
        var nak = Assert.IsType<BindNak>((await ReadAsync(pipe))!.Body);
        Assert.Equal(RejectReason.LocalLimitExceeded, nak.RejectReason);
        Assert.Null(await ReadAsync(pipe));
        Assert.True(pipe.IsClosed);
    }

    /// <summary>
    /// A call refused while another one streams: its fault was numbered before the fragments sent ahead of it, and the client
    /// gave up the connection.
    /// </summary>
    [Fact]
    public async Task ARefusedCallIsNumberedWhenItIsAnswered()
    {
        await using var pipe = OpenNumbering(1);
        pipe.Write(Protect(1, CreateBind()));
        Assert.IsType<BindAck>((await ReadAsync(pipe))!.Body);
        pipe.Write(Protect(2, CreateRequest(0, EchoService.EchoStream, new byte[8]), PfcFlags.FirstFragment));
        pipe.Write(Protect(3, CreateRequest(9, 0, new byte[8])));
        pipe.Write(Protect(2, CreateRequest(0, EchoService.EchoStream, new byte[8]), PfcFlags.LastFragment));
        var response = (await ReadAsync(pipe))!;
        Assert.IsType<Response>(response.Body);
        Assert.Equal((2u, 0u), (response.CallId, Number(response)));
        var refusal = (await ReadAsync(pipe))!;
        Assert.Equal(RpcStatus.NcaSUnkIf, Assert.IsType<Fault>(refusal.Body).Status);
        Assert.Equal((3u, 1u), (refusal.CallId, Number(refusal)));

        // The answers name the security context as the client does.
        Assert.Equal(AuthContext, response.Auth!.ContextId);
        Assert.Equal(AuthContext, refusal.Auth!.ContextId);

        static uint Number(RpcPdu pdu) => BitConverter.ToUInt32(pdu.Auth!.Token);
    }

    /// <summary>An association that is not authenticated does not become so.</summary>
    [Fact]
    public async Task AnAlterContextCannotStartAuthenticating()
    {
        await using var pipe = OpenNumbering(1);
        pipe.Write(new RpcPdu(1, CreateBind()).Encode());
        Assert.IsType<BindAck>((await ReadAsync(pipe))!.Body);
        pipe.Write(Protect(2, CreateBind(PacketType.AlterContext)));
        Assert.Equal(RpcStatus.ErrorAccessDenied, Assert.IsType<Fault>((await ReadAsync(pipe))!.Body).Status);
    }

    /// <summary>The second leg of an exchange names the security context and the level of the first.</summary>
    [Theory]
    [InlineData(AuthLevel.Packet, AuthContext, true)]
    [InlineData(AuthLevel.PacketPrivacy, AuthContext, false)]
    [InlineData(AuthLevel.Packet, 5, false)]
    public async Task ALegOfAnotherContextIsRefused(AuthLevel level, uint contextId, bool isAccepted)
    {
        await using var pipe = OpenNumbering(2);
        pipe.Write(Protect(1, CreateBind(), level: AuthLevel.Packet));
        Assert.IsType<BindAck>((await ReadAsync(pipe))!.Body);
        pipe.Write(Protect(2, CreateBind(PacketType.AlterContext), level: level, contextId: contextId));
        var answer = (await ReadAsync(pipe))!;
        Assert.Equal(isAccepted ? PacketType.AlterContextResponse : PacketType.Fault, answer.PacketType);
    }

    /// <summary>
    /// Two streaming calls and a plain one, their fragments interleaved, then a third streaming call that the client orphans
    /// while it waits, and a last plain one.
    /// </summary>
    [Fact]
    public async Task InterleavedStreamingCalls()
    {
        await using var pipe = new RpcServer([_echo]).OpenPipe();
        const PfcFlags First = PfcFlags.FirstFragment;
        const PfcFlags Last = PfcFlags.LastFragment;
        byte[] written =
        [
            .. new RpcPdu(1, CreateBind()).Encode(),
            .. Request(2, EchoService.EchoStream, First, "first..."u8),
            .. Request(3, EchoService.EchoStream, First, "second.."u8),
            .. Request(4, EchoService.Echo, First | Last, "plain"u8),
            .. Request(3, EchoService.EchoStream, 0, "goes on."u8),
            .. Request(2, EchoService.EchoStream, 0, "goes on."u8),
            .. Request(5, EchoService.EchoStream, First, "orphaned"u8),
            .. Request(3, EchoService.EchoStream, Last, "and ends"u8),
            .. new RpcPdu(5, new EmptyBody(PacketType.Orphaned)).Encode(),
            .. Request(2, EchoService.EchoStream, Last, "and ends"u8),
            .. Request(6, EchoService.Echo, First | Last, "last"u8),
        ];

        // Cut anywhere: a WRITE may hold part of a PDU, or several.
        foreach (var piece in written.Chunk(100))
        {
            pipe.Write(piece);
        }

        Assert.IsType<BindAck>((await ReadAsync(pipe))!.Body);
        var responses = new Dictionary<uint, string>();
        while (!responses.ContainsKey(6))
        {
            var pdu = (await ReadAsync(pipe))!;
            Assert.IsType<Response>(pdu.Body);
            responses[pdu.CallId] = responses.GetValueOrDefault(pdu.CallId)
                + System.Text.Encoding.ASCII.GetString(pdu.StubData.Span);
        }

        Assert.Equal(
            new Dictionary<uint, string>
            {
                [2] = "first...goes on.and ends",
                [3] = "second..goes on.and ends",
                [4] = "plain",
                [6] = "last",
            },
            responses);
    }

    /// <summary>
    /// A client that sends calls without end during a streaming call that it does not finish, or that never reads its answers,
    /// is cut off.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WhatWaitsIsBounded(bool isStreaming)
    {
        await using var pipe =
            new RpcServer([_echo], new RpcServerOptions { MaxBuffered = 1_000_000 }).OpenPipe();
        pipe.Write(new RpcPdu(1, CreateBind()).Encode());
        if (isStreaming)
        {
            pipe.Write(Request(2, EchoService.EchoStream, PfcFlags.FirstFragment, new byte[8]));
        }

        var plain = Request(3, EchoService.Echo, PfcFlags.SingleFragment, new byte[60_000]);
        for (var i = 0; i < 100; i++)
        {
            pipe.Write(plain);
        }

        while (await ReadAsync(pipe) is not null)
        {
        }

        Assert.True(pipe.IsClosed);
    }

    /// <summary>A streaming call learns that its client closed the pipe, or broke the protocol.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AStreamingCallLearnsThatTheClientLeft(bool closes)
    {
        await using var pipe = new RpcServer([_echo]).OpenPipe();
        pipe.Write(new RpcPdu(1, CreateBind()).Encode());
        pipe.Write(Request(2, EchoService.Endless, PfcFlags.SingleFragment, new byte[8]));
        await ReadAsync(pipe);
        if (closes)
        {
            await pipe.DisposeAsync().AsTask().WaitAsync(EchoService.Limit);
        }
        else
        {
            // A whole PDU of 16 bytes, of version 255.
            var malformed = new byte[16];
            malformed.AsSpan().Fill(0xFF);
            (malformed[8], malformed[9]) = (16, 0);
            pipe.Write(malformed);
        }

        await _echo.Left.Task.WaitAsync(EchoService.Limit);
    }

    /// <summary>The same when the client closes its connection.</summary>
    [Fact]
    public async Task AStreamingCallLearnsThatTheConnectionEnded()
    {
        var rpc = await TestServer.ConnectAsync(_echo);
        var call = await rpc.StartCallAsync(EchoService.First, EchoService.Endless);
        await call.FinishAsync();
        await rpc.DisposeAsync();
        await _echo.Left.Task.WaitAsync(EchoService.Limit);
    }

    /// <summary>
    /// The client gives up on the answer of a call whose request it sent whole. The server took no notice: the call went on for
    /// ever, and the next ones of the connection waited for it.
    /// </summary>
    [Fact]
    public async Task AStreamingCallLearnsThatItsAnswerIsNotWanted()
    {
        await using var rpc = await TestServer.ConnectAsync(_echo);
        for (var i = 0; i < 3; i++)
        {
            await using var call = await rpc.StartCallAsync(EchoService.First, EchoService.Endless);
            await call.FinishAsync();
            Assert.NotNull(await call.ReadAsync().WaitAsync(EchoService.Limit));
        }

        await _echo.Left.Task.WaitAsync(EchoService.Limit);
        var answer = rpc.CallAsync(EchoService.First, EchoService.Echo, new byte[] { 1 });
        Assert.Equal([1], await answer.WaitAsync(EchoService.Limit));
    }

    private static Bind CreateBind(PacketType type = PacketType.Bind) => new(type)
    {
        Contexts = [new ContextElement(0, EchoService.First, SyntaxId.Ndr20)],
    };

    private static Request CreateRequest(ushort contextId, ushort opnum, byte[] stub) =>
        new() { ContextId = contextId, Opnum = opnum, StubData = stub };

    private static byte[] Request(uint callId, ushort opnum, PfcFlags flags, ReadOnlySpan<byte> stub) =>
        new RpcPdu(callId, CreateRequest(0, opnum, stub.ToArray())) { Flags = flags }.Encode();

    private static byte[] Protect(
        uint callId,
        PduBody body,
        PfcFlags flags = PfcFlags.SingleFragment,
        AuthLevel level = AuthLevel.PacketIntegrity,
        uint contextId = AuthContext) => new RpcPdu(callId, body)
        {
            Flags = flags,
            Auth = new AuthVerifier
            {
                AuthType = AuthType.WinNt,
                AuthLevel = level,
                PadLength = 0,
                ContextId = contextId,
                Token = new byte[4],
            },
        }.Encode();

    private static async Task<RpcPdu?> ReadAsync(PipeServer pipe) =>
        await pipe.ReadAsync().AsTask().WaitAsync(EchoService.Limit) is { } message ? RpcPdu.Decode(message) : null;

    private PipeServer OpenNumbering(int legs) => new RpcServer([_echo], new RpcServerOptions
    {
        Accounts = [new NetworkCredential("alice", "x")],
        SecurityContextFactory = new NumberingFactory(legs),
    }).OpenPipe();

    private sealed class NumberingFactory(int legs) : ISecurityContextFactory
    {
        public ISecurityContext CreateClient(ClientSecurityOptions options) => throw new NotSupportedException();

        public ISecurityContext CreateServer(ServerSecurityOptions options) => new Numbering(legs);
    }

    /// <summary>A context whose tokens are the numbers of the PDUs that the server sends.</summary>
    private sealed class Numbering(int legs) : ISecurityContext
    {
        private int _sent;

        public bool IsComplete => legs == 0;

        public string PackageName => "NTLM";

        public string? ClientName => "alice";

        public bool? IsChannelBound => null;

        public SecuritySizes Sizes => new(4, 4, 1);

        public ValueTask<SecurityStep> StepAsync(
            ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
        {
            legs--;
            return ValueTask.FromResult(new SecurityStep(new byte[] { 0xAA, 0xAA, 0xAA, 0xAA }, legs == 0));
        }

        public byte[] Sign(ReadOnlySpan<byte> data) => BitConverter.GetBytes(_sent++);

        public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
        {
        }

        public byte[] GetSessionKey() => throw new NotSupportedException();

        public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
            throw new NotSupportedException();

        public void Unseal(
            ReadOnlySpan<byte> signedPrefix,
            Span<byte> data,
            ReadOnlySpan<byte> signedSuffix,
            ReadOnlySpan<byte> token) => throw new NotSupportedException();

        public byte[] Wrap(ReadOnlySpan<byte> data) => throw new NotSupportedException();

        public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => throw new NotSupportedException();

        public void Dispose()
        {
        }
    }
}
