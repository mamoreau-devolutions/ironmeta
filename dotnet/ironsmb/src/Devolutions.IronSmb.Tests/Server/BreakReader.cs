using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Client;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>The breaks that a client gets, and those it does not.</summary>
internal sealed class BreakReader(SmbTree holder) : IDisposable
{
    private readonly BreakSubscription _breaks = holder.Session.Client.SubscribeBreaks();
    private Task<CachingBreak>? _next;

    public Task<CachingBreak> NextAsync()
    {
        var next = _next ?? _breaks.ReadAsync().AsTask();
        _next = null;
        return next.WaitAsync(TestServer.Patience);
    }

    /// <summary>The next break, of a lease: what it had and what it keeps.</summary>
    public async Task<(LeaseState Current, LeaseState New)> NextLeaseAsync()
    {
        var lease = Assert.IsType<CachingBreak.Lease>(await NextAsync());
        return (lease.CurrentState, lease.NewState);
    }

    /// <summary>
    /// Checks that no break came. One that the server sent before comes before the answer to this request.
    /// </summary>
    public async Task ExpectNoneAsync()
    {
        await holder.Session.Client.EchoAsync();
        _next ??= _breaks.ReadAsync().AsTask();
        Assert.False(_next.IsCompleted, "a break came");
    }

    public void Dispose() => _breaks.Dispose();
}
