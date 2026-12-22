using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Tests.Pdu;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Connector;

/// <summary>A refresher whose server side was lost: the numbers of its entries are no longer theirs.</summary>
public class RefresherStateTests
{
    private static readonly InstanceType Instance = Samples.Process();

    private readonly RefresherState _state = new(Samples.Refresher);

    private RefreshEntry Add(string path, Guid refresher, int cancelId) => _state.Add(new RefreshItem.Object(path)).Decode(
        new RefreshInfoResponse(
            new RefreshInfo.Remote(Samples.Reference(), Instance, refresher) { CancelId = cancelId }, default).Encode()).Entry;

    private bool Find(Guid refresher) => _state.GetRemoteRefresher().Decode(
        new RemoteRefresherResponse(Samples.Reference(), refresher, default).Encode()).IsNew;

    /// <summary>The call that adds the entries back failed: the next attempt must make it again.</summary>
    [Fact]
    public void AReconnectionThatFailedIsNotForgotten()
    {
        var other = Guid.NewGuid();
        Add("A.K=1", Guid.NewGuid(), 1);
        Assert.True(Find(other));
        Assert.Throws<WmiException>(() => _state.Reconnect().Decode(new ReconnectResponse([], WbemStatus.Failed).Encode()));
        Assert.True(Find(other));
        _state.Reconnect().Decode(new ReconnectResponse([new(5, default)], default).Encode());
        Assert.False(Find(other));
    }

    /// <summary>An entry added to another refresher has the number that an earlier entry had in the first.</summary>
    [Fact]
    public void ValuesAreThoseOfTheirEntry()
    {
        var (first, second) = (Guid.NewGuid(), Guid.NewGuid());
        var earlier = Add("A.K=1", first, 1);
        var later = Add("A.K=2", second, 1);
        var response = new RemoteRefreshResponse(
            [RefreshedObject.Single(1, Instance.Instance, Instance.Class)], default).Encode();
        Assert.Equal(later.Id, Assert.Single(_state.Refresh().Decode(response)).Id);

        // The earlier one still has to go back.
        Assert.True(Find(second));
        _state.Reconnect().Decode(new ReconnectResponse([new(2, default), new(3, default)], default).Encode());
        Assert.False(Find(second));
        response = new RemoteRefreshResponse(
            [
                RefreshedObject.Single(2, Instance.Instance, Instance.Class),
                RefreshedObject.Single(3, Instance.Instance, Instance.Class),
            ],
            default).Encode();
        Assert.Equal([earlier.Id, later.Id], _state.Refresh().Decode(response).Select(r => r.Id));
    }
}
