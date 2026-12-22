using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;
using Xunit;
using static Devolutions.IronWmi.Tests.Pdu.Samples;

namespace Devolutions.IronWmi.Tests.Pdu;

public class MessageTests
{
    private static readonly WbemContext Context = new WbemContext(new Guid(9, 9, 9, [9, 9, 9, 9, 9, 9, 9, 9]))
        .Set("__ProviderArchitecture", new ContextValue.I4(32))
        .Set("Tags", new ContextValue.Array([new ContextValue.Bstr("a")]));

    [Fact]
    public void StatusNames()
    {
        Assert.Equal("WBEM_E_INVALID_QUERY (0x80041017)", WbemStatus.InvalidQuery.ToString());
        Assert.Equal("0x00001234", new WbemStatus(0x1234).ToString());
        Assert.True(WbemStatus.NotFound.IsError);
        Assert.False(WbemStatus.TimedOut.IsError);
    }

    [Fact]
    public void BstrWireFormat()
    {
        var e = new NdrEncoder(NdrSyntax.Ndr20);
        Bstr.Write(e, "WQL");
        var bytes = e.ToArray();
        Assert.Equal("030000000600000003000000570051004C00", Convert.ToHexString(bytes.AsSpan(4)));
        Assert.NotEqual(0u, BinaryPrimitives.ReadUInt32LittleEndian(bytes));
        Assert.Equal("WQL", Bstr.Read(new NdrDecoder(NdrSyntax.Ndr20, bytes)));

        Assert.Null(Bstr.Read(new NdrDecoder(NdrSyntax.Ndr20, new byte[4])));

        // The counts must agree.
        foreach (var (offset, value) in new[] { (4, 4), (8, 9) })
        {
            var damaged = (byte[])bytes.Clone();
            damaged[offset] = (byte)value;
            Assert.ThrowsAny<WireFormatException>(() => Bstr.Read(new NdrDecoder(NdrSyntax.Ndr20, damaged)));
        }
    }

    [Fact]
    public void RequestsCarryTheirParameters()
    {
        var login = new NtlmLoginRequest("//./root/cimv2").Encode(This);
        Assert.True(login.AsSpan().IndexOf(System.Text.Encoding.Unicode.GetBytes("//./root/cimv2")) > 0);
        var next = new EnumNextRequest(-1, 10).Encode(This);
        Assert.Equal([0xFF, 0xFF, 0xFF, 0xFF, 10, 0, 0, 0], next[^8..]);

        // No context, a pointer to no object, no call result.
        var get = new GetObjectRequest("Win32_Process").Encode(This);
        Assert.Equal(new byte[4], get[^16..^12]);
        Assert.NotEqual(new byte[4], get[^12..^8]);
        Assert.Equal(new byte[8], get[^8..]);
        Assert.Equal(new byte[8], new DeleteObjectRequest("Win32_Environment.Name=\"X\"").Encode(This)[^8..]);
    }

    [Fact]
    public void LoginAndQueryRequests()
    {
        var login = NtlmLoginRequest.Decode(
            new NtlmLoginRequest("//./root/cimv2", "MS_409") { Context = Context }.Encode(This), out var orpcThis);
        Assert.Equal(This.CausalityId, orpcThis.CausalityId);
        Assert.Equal(("//./root/cimv2", "MS_409", 0), (login.Namespace, login.Locale, login.Flags));
        Assert.Equal(Context.Encode(), login.Context!.Encode());
        Assert.Null(NtlmLoginRequest.Decode(new NtlmLoginRequest("x").Encode(This), out _).Locale);

        var query = new ExecQueryRequest("SELECT * FROM A", 0x30);
        Assert.Equal(query, ExecQueryRequest.Decode(query.Encode(This), out _));
        var next = new EnumNextRequest(5, 6);
        Assert.Equal(next, EnumNextRequest.Decode(next.Encode(This), out _));
        var smart = new SmartNextRequest(Guid.NewGuid(), 5, 6);
        Assert.Equal(smart, SmartNextRequest.Decode(smart.Encode(This), out _));
        var wait = new CallResultRequest(-1);
        Assert.Equal(wait, CallResultRequest.Decode(wait.Encode(This), out _));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(WbemFlags.ReturnImmediately)]
    public void ServicesRequests(int flags)
    {
        var isSemisynchronous = flags != 0;
        var get = new GetObjectRequest("A=@", flags);
        Assert.Equal(isSemisynchronous, get.WantsCallResult);
        Assert.Equal(get, GetObjectRequest.Decode(get.Encode(This), out _));
        var put = new PutObjectRequest(Process(), flags);
        Assert.Equal(put, PutObjectRequest.Decode(put.Encode(This), out _));
        var delete = new DeleteObjectRequest("A.B=1", flags);
        Assert.Equal(delete, DeleteObjectRequest.Decode(delete.Encode(This), out _));
        var enumerate = new CreateEnumRequest("A", flags);
        Assert.Equal(enumerate, CreateEnumRequest.Decode(enumerate.Encode(This), out _));
        var method = new ExecMethodRequest("A.B=1", "Run", Process(), flags);
        Assert.Equal(method, ExecMethodRequest.Decode(method.Encode(This), out _));
        var open = new OpenNamespaceRequest("sub", flags);
        Assert.Equal((!isSemisynchronous, isSemisynchronous), (open.WantsServices, open.WantsCallResult));
        Assert.Equal(open, OpenNamespaceRequest.Decode(open.Encode(This), out _));
    }

    [Fact]
    public void InterfaceResponses()
    {
        var response = InterfaceResponse.Decode(new InterfaceResponse(Reference(), WbemStatus.NoError).Encode());
        Same(Reference(), response.Interface);
        Assert.Equal(WbemStatus.NoError, response.Status);
        var failure = new InterfaceResponse(null, WbemStatus.InvalidNamespace);
        Assert.Equal(failure, InterfaceResponse.Decode(failure.Encode()));
    }

    [Fact]
    public void EnumNextResponses()
    {
        EncodingUnit unit = Process();
        var response = EnumNextResponse.Decode(new EnumNextResponse([unit, unit], WbemStatus.False).Encode(5));
        Assert.Equal([unit, unit], response.Objects);
        Assert.Equal(WbemStatus.False, response.Status);

        // The number of objects is not the one announced.
        var stub = new EnumNextResponse([unit, unit], WbemStatus.False).Encode(5);
        stub[^8]--;
        Assert.Throws<WireFormatException>(() => EnumNextResponse.Decode(stub));
    }

    [Fact]
    public void ServicesResponses()
    {
        EncodingUnit unit = Process();
        var response = new ObjectResponse(unit, null, WbemStatus.NoError);
        Assert.Equal(response, ObjectResponse.Decode(response.Encode()));
        response = new ObjectResponse(null, null, WbemStatus.NotFound);
        Assert.Equal(response, ObjectResponse.Decode(response.Encode()));
        var decoded = ObjectResponse.Decode(
            new ObjectResponse(null, Reference(), WbemStatus.NoError).Encode(wantsCallResult: true));
        Same(Reference(), decoded.CallResult);

        // What a failed call left there is not looked at.
        decoded = ObjectResponse.Decode(Response(e =>
        {
            e.WritePointer(true);
            e.WriteValue(NdrType.Unique(MInterfacePointer.Ndr), new MInterfacePointer(Reference()));
            e.WritePointer(false);
            e.WriteUInt32(WbemStatus.Failed.Value);
        }));
        Assert.Equal(new ObjectResponse(null, null, WbemStatus.Failed), decoded);

        var call = new CallResponse(null, WbemStatus.NotFound);
        Assert.Equal(call, CallResponse.Decode(call.Encode()));
        Same(Reference(), CallResponse.Decode(new CallResponse(Reference(), default).Encode(true)).CallResult);
        var opened = NamespaceResponse.Decode(new NamespaceResponse(Reference(5), Reference(6), default).Encode(true, true));
        Same(Reference(5), opened.Services);
        Same(Reference(6), opened.CallResult);

        var result = new ResultObjectResponse(unit, WbemStatus.NoError);
        Assert.Equal(result, ResultObjectResponse.Decode(result.Encode()));
        var text = new ResultStringResponse("A.B=1", WbemStatus.NoError);
        Assert.Equal(text, ResultStringResponse.Decode(text.Encode()));
        var status = new CallStatusResponse(WbemStatus.NotFound, WbemStatus.NoError);
        Assert.Equal(status, CallStatusResponse.Decode(status.Encode()));
    }

    [Fact]
    public void BackupRequests()
    {
        var info = new SetClientInfoRequest("CLIENT", 4242);
        Assert.Equal(info, SetClientInfoRequest.Decode(info.Encode(This), out _));
        foreach (var flags in new[] { 0, WbemFlags.BackupRestoreForceShutdown })
        {
            var file = new BackupFileRequest("C:\\backup.rec", flags);
            Assert.Equal(file, BackupFileRequest.Decode(file.Encode(This), out _));
        }

        Orpc.DecodeRequest(EmptyRequest.Encode(This), out var d);
        Assert.Equal(0, d.Remaining);
    }

    [Fact]
    public void AsyncRequests()
    {
        AsyncCall[] calls =
        [
            new AsyncCall.GetObject("A=@"),
            new AsyncCall.PutClass(null),
            new AsyncCall.DeleteClass("A"),
            new AsyncCall.CreateClassEnum(""),
            new AsyncCall.PutInstance(Process()),
            new AsyncCall.DeleteInstance("A.B=1"),
            new AsyncCall.CreateInstanceEnum("A"),
            new AsyncCall.ExecQuery("SELECT * FROM Win32_Process"),
            new AsyncCall.ExecNotificationQuery("SELECT * FROM E"),
            new AsyncCall.ExecMethod("Win32_Process", "Create", Process()),
        ];
        Assert.Equal(Enumerable.Range(3, 10).Select(i => (ushort)((2 * i) + 1)), calls.Select(c => c.Opnum));
        foreach (var call in calls)
        {
            var stub = new AsyncCallRequest(call, Reference(), WbemFlags.SendStatus, Context).Encode(This);
            var decoded = AsyncCallRequest.Decode(call.Opnum, stub, out _);
            Assert.Equal(call, decoded.Call);
            Assert.Equal(WbemFlags.SendStatus, decoded.Flags);
            Assert.Equal(Context.Encode(), decoded.Context!.Encode());
            Same(Reference(), decoded.Sink);
        }

        Same(Reference(), CancelAsyncCallRequest.Decode(new CancelAsyncCallRequest(Reference()).Encode(This), out _).Sink);
        var next = NextAsyncRequest.Decode(new NextAsyncRequest(7, Reference()).Encode(This), out _);
        Assert.Equal(7u, next.Count);
        Same(Reference(), next.Sink);
        var noSink = Orpc.EncodeRequest(This, e => e.WritePointer(false));
        Assert.Throws<WireFormatException>(() => CancelAsyncCallRequest.Decode(noSink, out _));
        Assert.Equal(new QueryObjectSinkRequest(), QueryObjectSinkRequest.Decode(new QueryObjectSinkRequest().Encode(This), out _));
    }

    [Fact]
    public void SinkCalls()
    {
        EncodingUnit unit = Process();
        var stub = new IndicateRequest([unit, unit]).Encode(This);
        Assert.Equal([unit, unit], IndicateRequest.Decode(stub, out _).Objects);

        // A filter sees the classes of the objects, each once.
        var call = WmiCall.Decode(WmiId.IidWbemObjectSink, ObjectSinkOpnum.Indicate, stub);
        Assert.Equal(["Win32_Process"], call.Classes);
        Assert.True(call.IsReadOnly);

        SetStatusRequest[] statuses =
        [
            new(SetStatusRequest.Complete, WbemStatus.NoError),
            new(SetStatusRequest.Complete, WbemStatus.NotFound) { Text = "Win32_Process.Handle=\"4\"" },
            new(SetStatusRequest.Progress, WbemStatus.NoError) { ErrorObject = unit },
        ];
        foreach (var status in statuses)
        {
            Assert.Equal(status, SetStatusRequest.Decode(status.Encode(This), out _));
        }
    }

    [Fact]
    public void DamagedMessages()
    {
        EncodingUnit unit = Process();
        Damage(new NtlmLoginRequest("ns", "MS_409") { Context = Context }.Encode(This), s => NtlmLoginRequest.Decode(s, out _));
        Damage(new ExecQueryRequest("Q").Encode(This), s => ExecQueryRequest.Decode(s, out _));
        Damage(
            new ExecMethodRequest("A", "M", unit, 0, Context).Encode(This), s => ExecMethodRequest.Decode(s, out _));
        Damage(new IndicateRequest([unit]).Encode(This), s => IndicateRequest.Decode(s, out _));
        Damage(new InterfaceResponse(Reference(), default).Encode(), s => InterfaceResponse.Decode(s));
        Damage(new EnumNextResponse([unit], default).Encode(1), s => EnumNextResponse.Decode(s));
        Damage(new ObjectResponse(unit, Reference(), default).Encode(true, true), s => ObjectResponse.Decode(s));
        Damage(new NamespaceResponse(Reference(), null, default).Encode(), s => NamespaceResponse.Decode(s));
        Damage(new ResultStringResponse("path", default).Encode(), s => ResultStringResponse.Decode(s));
    }

    [Fact]
    public void RandomMessages()
    {
        var random = new Random(1);
        for (var i = 0; i < 20_000; i++)
        {
            var bytes = new byte[random.Next(200)];
            random.NextBytes(bytes);
            foreach (var iid in WmiCall.InspectedInterfaces)
            {
                try
                {
                    _ = WmiCall.Decode(iid, (ushort)random.Next(32), bytes).Classes;
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }
}
