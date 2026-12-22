using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Proxy;

/// <summary>
/// The terminating proxy, with a client that writes its PDUs one by one: requests that interleave, never end, are canceled or
/// left behind, and a server that goes away.
/// </summary>
public class TerminatedPduTests
{
    private const PfcFlags Whole = PfcFlags.SingleFragment;

    private readonly ProxyFixture _fixture = new()
    {
        Target = null,
        Options = new RpcServerOptions { MaxBuffered = 1_000_000 },
        Filter = new RecordingFilter { Wanted = [] },
    };

    private readonly StreamTransport _client;
    private readonly Task _proxy;

    public TerminatedPduTests()
    {
        var (client, proxy) = DuplexStream.Create();
        _client = new StreamTransport(client);
        _proxy = _fixture.TerminateAsync(new StreamTransport(proxy));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InterleavedRequestsComeBackWhole(bool isHeld)
    {
        if (isHeld)
        {
            _fixture.Filter.Wanted.Add(EchoService.Echo);
        }

        await BindAsync();
        await SendAsync(2, PfcFlags.FirstFragment, "a1"u8.ToArray());
        await SendAsync(3, PfcFlags.FirstFragment, "b1"u8.ToArray());
        await SendAsync(3, 0, "b2"u8.ToArray());
        await SendAsync(2, PfcFlags.LastFragment, "a2"u8.ToArray());
        await SendAsync(3, PfcFlags.LastFragment, "b3"u8.ToArray());
        await AnswersAsync(2, "a1a2"u8.ToArray());
        await AnswersAsync(3, "b1b2b3"u8.ToArray());
    }

    /// <summary>What waits for the end of a request is bounded: the proxy closes the connection.</summary>
    [Fact]
    public async Task CallsDuringAnEndlessRequestAreBounded()
    {
        await BindAsync();
        await SendAsync(2, PfcFlags.FirstFragment, "a1"u8.ToArray());
        var stub = new byte[5000];
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            for (var i = 0; i < 2 * _fixture.Options.MaxBuffered / stub.Length; i++)
            {
                await SendAsync(3, Whole, stub).WaitAsync(EchoService.Limit);
            }

            await _proxy.WaitAsync(EchoService.Limit);
        });
        await Assert.ThrowsAsync<WireFormatException>(() => _proxy.WaitAsync(EchoService.Limit));
    }

    /// <summary>A cancel does not take the call away: the client still waits for its answer.</summary>
    [Fact]
    public async Task ACanceledRequestIsAnswered()
    {
        await BindAsync();
        await SendAsync(2, PfcFlags.FirstFragment, "a1"u8.ToArray());
        await _client.SendAsync(new RpcPdu(2, new EmptyBody(PacketType.CoCancel)).Encode());
        await SendAsync(2, PfcFlags.LastFragment, "a2"u8.ToArray());
        await AnswersAsync(2, "a1a2"u8.ToArray());
    }

    /// <summary>The start of a request that is orphaned must not pass for a whole one, neither to the filter nor to the server.</summary>
    [Fact]
    public async Task AnOrphanedRequestIsNotMade()
    {
        _fixture.Filter.Wanted.Add(EchoService.Echo);
        await BindAsync();
        await SendAsync(2, PfcFlags.FirstFragment, "a1"u8.ToArray());
        await _client.SendAsync(new RpcPdu(2, new EmptyBody(PacketType.Orphaned)).Encode());
        await SendAsync(3, Whole, "b"u8.ToArray());
        await AnswersAsync(3, "b"u8.ToArray());
        Assert.Equal(3u, Assert.Single(_fixture.Filter.Requests).Info.CallId);
    }

    /// <summary>An answer that the client gives up on ends, at the server too, and the next call gets its own.</summary>
    [Fact]
    public async Task AnOrphanedAnswerEnds()
    {
        await BindAsync();
        await SendAsync(2, Whole, [], EchoService.Endless);
        Assert.Equal(2u, (await ReceiveAsync()).CallId);
        await _client.SendAsync(new RpcPdu(2, new EmptyBody(PacketType.Orphaned)).Encode());
        await SendAsync(3, Whole, "b"u8.ToArray());
        RpcPdu? next = null;
        await UntilAsync(() => _fixture.Echo.Left.Task.IsCompleted);
        while (next is null or { CallId: 2 })
        {
            next = await ReceiveAsync();
        }

        Assert.Equal(3u, next.CallId);
        Assert.Equal("b"u8.ToArray(), next.StubData.ToArray());
    }

    /// <summary>The connection to the server ends while the client sends a request: it is answered, and so are the next ones.</summary>
    [Fact]
    public async Task AServerLostDuringARequestFailsIt()
    {
        await BindAsync();
        await SendAsync(2, PfcFlags.FirstFragment, "a1"u8.ToArray());
        await UntilAsync(() => _fixture.Accepted is not null);
        await _fixture.Accepted!.DisposeAsync();
        for (var i = 0; i < 20; i++)
        {
            await SendAsync(2, 0, new byte[5000]);
        }

        await SendAsync(2, PfcFlags.LastFragment, "a3"u8.ToArray());
        await FaultsAsync(2);
        await SendAsync(3, Whole, "b"u8.ToArray());
        await FaultsAsync(3);
    }

    /// <summary>A client that leaves during a call takes the proxy with it, and its connection to the server.</summary>
    [Fact]
    public async Task AClientThatLeavesEndsItsCall()
    {
        await BindAsync();
        var (number, stub) = _fixture.Echo.CreateGate();
        await SendAsync(2, Whole, stub, EchoService.Gated);
        await UntilAsync(() => _fixture.Accepted is not null);
        await Task.Delay(100);
        Assert.False(_proxy.IsCompleted);
        await _client.DisposeAsync();
        await _proxy.WaitAsync(EchoService.Limit);
        _fixture.Echo.Open(number);
    }

    private static async Task UntilAsync(Func<bool> condition)
    {
        using var limit = new CancellationTokenSource(EchoService.Limit);
        while (!condition())
        {
            await Task.Delay(5, limit.Token);
        }
    }

    private async Task BindAsync()
    {
        var bind = new Bind { Contexts = [new ContextElement(0, EchoService.First, SyntaxId.Ndr20)] };
        await _client.SendAsync(new RpcPdu(1, bind).Encode());
        Assert.IsType<BindAck>((await ReceiveAsync()).Body);
    }

    private async Task SendAsync(uint callId, PfcFlags flags, byte[] stub, ushort opnum = EchoService.Echo) =>
        await _client.SendAsync(
            new RpcPdu(callId, new Request { Opnum = opnum, StubData = stub }) { Flags = flags }.Encode());

    private async Task<RpcPdu> ReceiveAsync() => RpcPdu.Decode(
        await _client.ReceiveAsync().AsTask().WaitAsync(EchoService.Limit) ?? throw new EndOfStreamException());

    /// <summary>The whole response, whose fragments hold the parts of the request.</summary>
    private async Task AnswersAsync(uint callId, byte[] stub)
    {
        var received = new List<byte>();
        RpcPdu pdu;
        do
        {
            pdu = await ReceiveAsync();
            Assert.Equal(callId, pdu.CallId);
            Assert.IsType<Response>(pdu.Body);
            received.AddRange(pdu.StubData.ToArray());
        }
        while (!pdu.IsLastFragment);
        Assert.Equal(stub, received);
    }

    private async Task FaultsAsync(uint callId)
    {
        var pdu = await ReceiveAsync();
        Assert.Equal(callId, pdu.CallId);
        Assert.IsType<Fault>(pdu.Body);
    }
}
