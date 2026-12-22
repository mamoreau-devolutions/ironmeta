using Devolutions.IronSmb.Pdu.Rpc;
using Devolutions.IronSmb.Server;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>The named pipes, without a server.</summary>
public class PipeTests
{
    [Theory]
    [InlineData("srvsvc", "srvsvc")]
    [InlineData(@"\PIPE\SrvSvc", "SrvSvc")]
    [InlineData(@"pipe\lsarpc", "lsarpc")]
    public void Names(string name, string bare) => Assert.Equal(bare, OpenPipe.BareName(name));

    // A fragment length of zero never moves past the PDU: a server that goes on answers it for ever.
    [Fact]
    public void AFragmentShorterThanItsHeaderIsRefusedOnce()
    {
        var pipe = new SrvsvcPipe([]);
        pipe.Write(new byte[40]);
        Assert.IsType<RpcFault>(Answer(pipe));
        Assert.Null(pipe.NextMessage());
    }

    [Fact]
    public void RequestsUseAnyAcceptedContext()
    {
        var pipe = Bound(0, 1);
        foreach (ushort context in new ushort[] { 0, 1 })
        {
            var stub = new NetShareEnumRequest { ServerName = "server" }.Encode();
            pipe.Write(new RpcRequest(2, context, NetShareEnumRequest.Opnum, stub).Encode());
            Assert.IsType<RpcResponse>(Answer(pipe));
        }

        pipe.Write(new RpcRequest(3, 2, NetShareEnumRequest.Opnum, default).Encode());
        Assert.IsType<RpcFault>(Answer(pipe));
    }

    // Fragments without a last one do not pile up.
    [Fact]
    public void AFragmentedRequestHasALimit()
    {
        var pipe = Bound(0);
        var fragment = new RpcRequest(1, 0, NetShareEnumRequest.Opnum, new byte[4000])
        {
            First = false,
            Last = false,
        }.Encode();
        for (var i = 0; i < 400; i++)
        {
            pipe.Write(fragment);
            Assert.True(pipe.RequestLength <= SrvsvcPipe.MaxRequest);
        }

        Assert.IsType<RpcFault>(Answer(pipe));
    }

    [Fact]
    public void LongMessagesAreReadInParts()
    {
        using var pipe = new OpenPipe(new EchoPipe());
        pipe.Write(new byte[10]);
        foreach (var expected in new[] { (4, true), (4, true), (2, false) })
        {
            var (data, more) = Assert.NotNull(pipe.Read(4));
            Assert.Equal(expected, (data.Length, more));
        }

        Assert.Null(pipe.Read(4));
    }

    private static SrvsvcPipe Bound(params ushort[] contexts)
    {
        var pipe = new SrvsvcPipe([]);
        pipe.Write(new RpcBind(
            1, [.. contexts.Select(id => new PresentationContext(id, SyntaxId.Srvsvc, [SyntaxId.Ndr]))]).Encode());
        Assert.All(Assert.IsType<RpcBindAck>(Answer(pipe)).Results, result => Assert.Equal(0, result.Result));
        return pipe;
    }

    private static RpcPdu Answer(IPipeHandler pipe) => RpcPdu.Decode(Assert.IsType<byte[]>(pipe.NextMessage()));
}
