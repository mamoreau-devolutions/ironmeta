using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Client;

/// <summary>The other end of a client's connection, driven PDU by PDU by the test. It accepts every interface in NDR64.</summary>
internal sealed class ScriptedServer : IAsyncDisposable
{
    private readonly StreamTransport _transport;

    private ScriptedServer(Stream stream) => _transport = new StreamTransport(stream);

    /// <summary>A bound client and its server, over a connection in memory.</summary>
    public static async Task<(RpcClient Client, ScriptedServer Server)> ConnectAsync(
        BindConfig config, byte[]? sessionKey = null)
    {
        var (client, server) = DuplexStream.Create();
        var scripted = new ScriptedServer(server);
        var binding = RpcClient.BindAsync(new KeyedTransport(client, sessionKey), new Binder(config));
        await scripted.AcceptAsync();
        for (var i = 1; i < config.Interfaces.Count; i++)
        {
            await scripted.AcceptAsync();
        }

        return (await binding, scripted);
    }

    public async Task<RpcPdu> ReceiveAsync() =>
        RpcPdu.Decode(await _transport.ReceiveAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10))
            ?? throw new EndOfStreamException());

    /// <summary>The next request, reassembled.</summary>
    public async Task<(uint CallId, byte[] Stub)> ReceiveRequestAsync()
    {
        var stub = new List<byte>();
        while (true)
        {
            var pdu = await ReceiveAsync();
            Assert.IsType<Request>(pdu.Body);
            stub.AddRange(pdu.StubData.ToArray());
            if (pdu.IsLastFragment)
            {
                return (pdu.CallId, [.. stub]);
            }
        }
    }

    public ValueTask SendAsync(RpcPdu pdu) => _transport.SendAsync(pdu.Encode());

    public ValueTask RespondAsync(uint callId, byte[] stub, PfcFlags flags = PfcFlags.SingleFragment) =>
        SendAsync(new RpcPdu(callId, new Response { ContextId = 1, StubData = stub }) { Flags = flags });

    /// <summary>Answers a bind or an alter_context.</summary>
    public async Task AcceptAsync()
    {
        var pdu = await ReceiveAsync();
        var bind = Assert.IsType<Bind>(pdu.Body);
        var type = bind.PacketType == PacketType.Bind ? PacketType.BindAck : PacketType.AlterContextResponse;
        await SendAsync(new RpcPdu(pdu.CallId, new BindAck(type)
        {
            Results = [.. bind.Contexts.Select(c => c.TransferSyntaxes[0] switch
            {
                { BindTimeFeatures: { } features } => ContextResult.NegotiateAck(features),
                var syntax when syntax == SyntaxId.Ndr64 => ContextResult.Accepted(syntax),
                _ => ContextResult.Rejected(ProviderReason.ProposedTransferSyntaxesNotSupported),
            })],
        }));
    }

    public ValueTask DisposeAsync() => _transport.DisposeAsync();
}
