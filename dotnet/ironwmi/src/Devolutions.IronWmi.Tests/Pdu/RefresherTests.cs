using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;
using Xunit;
using static Devolutions.IronWmi.Tests.Pdu.Samples;

namespace Devolutions.IronWmi.Tests.Pdu;

public class RefresherTests
{
    private static InstanceType Counter(string name, ulong value) => Instance(
        "Test_Counter", ("Name", new CimValue.String(name)), ("Value", new CimValue.Uint64(value)));

    [Fact]
    public void RefreshedObjects()
    {
        var classPart = Counter("", 0).Class;
        InstancePart[] many = [Counter("b", 2).Instance, Counter("c", 3).Instance];
        var response = new RemoteRefreshResponse(
            [
                RefreshedObject.Single(7, Counter("a", 1).Instance, classPart),
                RefreshedObject.Enumeration(8, many, classPart),
                RefreshedObject.Failed(9),
            ],
            WbemStatus.NoError);
        var stub = response.Encode();
        var decoded = RemoteRefreshResponse.Decode(stub);
        Assert.Equal(stub, decoded.Encode());
        Assert.Equal([7, 8, 9], decoded.Objects.Select(o => o.RequestId));
        Assert.Equal([Counter("a", 1).Instance], decoded.Objects[0].Instances(classPart));
        Assert.Equal(many, decoded.Objects[1].Instances(classPart));
        Assert.Empty(decoded.Objects[2].Instances(classPart));
        Damage(stub, bytes =>
        {
            foreach (var obj in RemoteRefreshResponse.Decode(bytes).Objects)
            {
                obj.Instances(classPart);
            }
        });
    }

    [Fact]
    public void RefreshInfos()
    {
        EncodingUnit template = Counter("", 0);
        var id = new Guid(5, 6, 7, [8, 8, 8, 8, 8, 8, 8, 8]);
        var remote = new RefreshInfoResponse(new RefreshInfo.Remote(Reference(), template, id) { CancelId = 4 }, default);
        var decoded = RefreshInfoResponse.Decode(remote.Encode());
        Assert.Equal(RefresherVersion.Server, decoded.ServerVersion);
        var info = Assert.IsType<RefreshInfo.Remote>(decoded.Info);
        Assert.Equal((template, id, 4), (info.Template, info.Id, info.CancelId));
        Same(Reference(), info.Refresher);
        Damage(remote.Encode(), bytes => RefreshInfoResponse.Decode(bytes));

        var fallback = new RefreshInfoResponse(new RefreshInfo.NonHiperf("root\\cimv2", template) { CancelId = 5 }, default);
        Assert.Equal(fallback, RefreshInfoResponse.Decode(fallback.Encode()));
        var failure = new RefreshInfoResponse(
            new RefreshInfo.Invalid(WbemStatus.InvalidClass), WbemStatus.InvalidClass);
        Assert.Equal(failure, RefreshInfoResponse.Decode(failure.Encode()));
    }

    [Fact]
    public void Requests()
    {
        var add = new AddToRefresherRequest(Refresher, "Win32_PerfRawData_PerfOS_Processor");
        var stub = add.Encode(This);
        Assert.True(stub.AsSpan().IndexOf("CLIENT\0"u8) > 0);
        Assert.Equal([2, 0, 0, 0], stub[^4..]);
        Assert.Equal(add, AddToRefresherRequest.Decode(stub, out _));
        Damage(stub, bytes => AddToRefresherRequest.Decode(bytes, out _));

        var template = new AddTemplateToRefresherRequest(Refresher, Counter("a", 0));
        Assert.Equal(template, AddTemplateToRefresherRequest.Decode(template.Encode(This), out _));
        var remove = new RemoveFromRefresherRequest(Refresher, 3);
        Assert.Equal(remove, RemoveFromRefresherRequest.Decode(remove.Encode(This), out _));
        var get = new GetRemoteRefresherRequest(Refresher);
        Assert.Equal(get, GetRemoteRefresherRequest.Decode(get.Encode(This), out _));
        Assert.Equal(new RemoteRefreshRequest(), RemoteRefreshRequest.Decode(new RemoteRefreshRequest().Encode(This), out _));

        stub = new StopRefreshingRequest([3, 4]).Encode(This);
        Assert.Equal([2, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0], stub[^20..]);
        Assert.Equal([3, 4], StopRefreshingRequest.Decode(stub, out _).CancelIds);
        stub[^20] = 3;
        Assert.Throws<WireFormatException>(() => StopRefreshingRequest.Decode(stub, out _));
    }

    [Fact]
    public void Reconnection()
    {
        ReconnectInfo[] objects = [new(true, "X"), new(false, "Y.Z=1"), new(false, null)];
        var request = new ReconnectRequest(Refresher, objects).Encode(This);
        Assert.Equal(objects, ReconnectRequest.Decode(request, out _).Objects);
        Damage(request, bytes => ReconnectRequest.Decode(bytes, out _));
        ReconnectResult[] results = [new(5, WbemStatus.NoError), new(0, WbemStatus.InvalidClass)];
        var response = ReconnectResponse.Decode(new ReconnectResponse(results, default).Encode());
        Assert.Equal(results, response.Results);

        var found = RemoteRefresherResponse.Decode(new RemoteRefresherResponse(Reference(), Refresher.Id, default).Encode());
        Same(Reference(), found.Refresher);
        Assert.Equal(Refresher.Id, found.Id);
        var version = new VersionResponse(1, WbemStatus.NotAvailable);
        Assert.Equal(version, VersionResponse.Decode(version.Encode()));
    }
}
