using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Tests.Pdu;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Connector;

public class OperationTests
{
    private static readonly OrpcThis This = Samples.This;

    private static EncodingUnit Unit => Samples.Process();

    [Fact]
    public void NetworkResources()
    {
        Assert.Equal("//./root/cimv2", LoginOperation.NetworkResource(@"root\cimv2"));
        Assert.Equal("//./root/cimv2", LoginOperation.NetworkResource("/root/cimv2"));
        Assert.Equal("//server/root/default", LoginOperation.NetworkResource("//server/root/default"));
    }

    [Fact]
    public void PagingEndsOnFalse()
    {
        var query = new QueryEnumeration();
        var next = query.Next(5, 2);
        Assert.Equal(new EnumNextRequest(5, 2), EnumNextRequest.Decode(next.Encode(This), out _));
        var page = next.Decode(new EnumNextResponse([Unit, Unit], WbemStatus.NoError).Encode(2));
        Assert.Equal((2, false, false), (page.Instances.Count(), page.IsLast, page.IsTimedOut));
        page = query.Next(5, 2).Decode(new EnumNextResponse([], WbemStatus.TimedOut).Encode(2));
        Assert.True(page.IsTimedOut);
        Assert.False(query.IsDone);
        page = query.Next(5, 2).Decode(new EnumNextResponse([Unit], WbemStatus.False).Encode(2));
        Assert.True(page.IsLast);
        Assert.True(query.IsDone);
        Assert.Throws<InvalidOperationException>(() => query.Next(5, 2));
        query.Restart();
        Assert.Throws<ArgumentOutOfRangeException>(() => query.Next(5, 0));
        Assert.False(query.IsDone);
    }

    [Fact]
    public void FailuresAreExceptions()
    {
        var stub = new EnumNextResponse([], WbemStatus.InvalidQuery).Encode(1);
        var error = Assert.Throws<WmiException>(() => new QueryEnumeration().Next(0, 1).Decode(stub));
        Assert.Equal(WbemStatus.InvalidQuery, error.Status);
        Assert.Contains("WBEM_E_INVALID_QUERY (0x80041017)", error.Message);

        var get = ServicesOperation.GetObject("A");
        error = Assert.Throws<WmiException>(
            () => get.Decode(new ObjectResponse(null, null, WbemStatus.NotFound).Encode()));
        Assert.Equal((get.Name, WbemStatus.NotFound), (error.Operation, error.Status));

        // A success without what it should return.
        Assert.ThrowsAny<WireFormatException>(
            () => get.Decode(new ObjectResponse(null, null, WbemStatus.NoError).Encode()));
        Assert.ThrowsAny<WireFormatException>(
            () => ServicesOperation.ExecQuery("Q").Decode(new InterfaceResponse(null, WbemStatus.NoError).Encode()));
    }

    [Fact]
    public void SmartPages()
    {
        var id = Guid.NewGuid();
        var smart = new SmartEnumeration(id);
        var next = smart.Next(5, 1);
        Assert.Equal(new SmartNextRequest(id, 5, 1), SmartNextRequest.Decode(next.Encode(This), out _));
        var encoder = new ObjectArrayEncoder();
        for (var i = 0; i < 3; i++)
        {
            // The class comes with the first page only.
            var stub = new SmartNextResponse(1, encoder.Encode([Unit]), WbemStatus.NoError).Encode();
            Assert.Equal([Unit], smart.Next(5, 1).Decode(stub).Objects);
        }

        var wrong = new SmartNextResponse(2, encoder.Encode([Unit]), WbemStatus.NoError).Encode();
        Assert.ThrowsAny<WireFormatException>(() => smart.Next(5, 1).Decode(wrong));
        Assert.True(smart.Next(5, 1).Decode(new SmartNextResponse(0, null, WbemStatus.False).Encode()).IsLast);
    }

    [Fact]
    public void CallResults()
    {
        var pending = CallResultOperation.GetObject(5).Decode(new ResultObjectResponse(null, WbemStatus.TimedOut).Encode());
        Assert.False(pending.IsReady);
        var ready = CallResultOperation.GetObject(5).Decode(new ResultObjectResponse(Unit, WbemStatus.NoError).Encode());
        Assert.Equal((true, Unit), (ready.IsReady, ready.Value));

        // The status of the call itself, not of the request for it.
        var error = Assert.Throws<WmiException>(() => CallResultOperation.GetStatus(5).Decode(
            new CallStatusResponse(WbemStatus.NotFound, WbemStatus.NoError).Encode()));
        Assert.Equal(WbemStatus.NotFound, error.Status);
    }

    [Fact]
    public void Refreshers()
    {
        var state = new RefresherState(Samples.Refresher);
        EncodingUnit template = Unit;
        var remoteId = Guid.NewGuid();
        byte[] Remote(int cancelId) => new RefreshInfoResponse(
            new RefreshInfo.Remote(Samples.Reference(), template, remoteId) { CancelId = cancelId }, default).Encode();

        var (all, refresher) = state.Add(new RefreshItem.Enumeration("Win32_Process")).Decode(Remote(7));
        Samples.Same(Samples.Reference(), refresher);
        var (one, _) = state.Add(new RefreshItem.Object("Win32_Process.Name=\"a\"")).Decode(Remote(8));
        var (loose, none) = state.Add(new RefreshItem.Enumeration("Loose")).Decode(new RefreshInfoResponse(
            new RefreshInfo.NonHiperf("root\\cimv2", template), default).Encode());
        Assert.Null(none);
        Assert.Equal((true, true, false), (all.IsRemote, one.IsRemote, loose.IsRemote));
        Assert.Throws<WmiException>(() => state.Add(new RefreshItem.Object("X")).Decode(new RefreshInfoResponse(
            new RefreshInfo.Invalid(WbemStatus.InvalidClass), WbemStatus.InvalidClass).Encode()));
        Assert.Equal([all, one, loose], state.Entries);

        // An object that the client did not ask for is passed over.
        var instance = Samples.Process();
        var refreshed = state.Refresh().Decode(new RemoteRefreshResponse(
            [
                RefreshedObject.Enumeration(7, [instance.Instance, instance.Instance], instance.Class),
                RefreshedObject.Single(99, instance.Instance, instance.Class),
                RefreshedObject.Failed(8),
            ],
            default).Encode());
        Assert.Equal([(all.Id, 2), (one.Id, 0)], refreshed.Select(r => (r.Id, r.Instances.Count)));
        Assert.Equal(instance, refreshed[0].Instances[0]);

        // Another refresher: the entries go back to it, and one is refused.
        var found = state.GetRemoteRefresher();
        Assert.False(found.Decode(new RemoteRefresherResponse(Samples.Reference(), remoteId, default).Encode()).IsNew);
        Assert.True(found.Decode(new RemoteRefresherResponse(Samples.Reference(), Guid.NewGuid(), default).Encode()).IsNew);
        var reconnect = state.Reconnect();
        Assert.Equal(
            [new(true, "Win32_Process"), new(false, "Win32_Process.Name=\"a\"")],
            ReconnectRequest.Decode(reconnect.Encode(This), out _).Objects);
        Assert.ThrowsAny<WireFormatException>(
            () => reconnect.Decode(new ReconnectResponse([new(1, default)], default).Encode()));
        var failed = reconnect.Decode(new ReconnectResponse([new(3, default), new(0, WbemStatus.NotFound)], default).Encode());
        Assert.Equal([(one.Id, WbemStatus.NotFound)], failed);
        Assert.Equal([all, loose], state.Entries);

        // The numbers are the new refresher's.
        Assert.Equal([3], StopRefreshingRequest.Decode(state.Remove(all.Id)!.Encode(This), out _).CancelIds);
        Assert.Null(state.Remove(loose.Id));
        Assert.Throws<ArgumentException>(() => state.Remove(loose.Id));
    }

    /// <summary>The providers of the Windows Management Infrastructure answer with a class, whose defaults are the values.</summary>
    [Fact]
    public void OutputParametersOfAClass()
    {
        var part = new ClassPart
        {
            Name = "__PARAMETERS",
            Properties =
            [
                new Property("Output", CimBaseType.String, 1, 0),
                new Property("ReturnValue", CimBaseType.Uint32, 0, 0) { Default = new CimValue.Uint32(5) },
            ],
        };
        var unit = new EncodingUnit(ObjectBlock.Class(new ClassType { Current = new ClassAndMethods { Class = part } }));
        var output = CallResultOperation.OutputParameters(unit);
        Assert.Equal(5, WmiRow.From(output!).GetValue<int>("ReturnValue"));
        Assert.Null(output!.Get("Output"));
    }
}
