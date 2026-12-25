using System.Net.Sockets;
using System.Security.Authentication;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.WindowsEvents;
using Devolutions.IronWmi.Events;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Events;

/// <summary>Subscriptions to an event log service whose connections break.</summary>
public class EventLogSubscriptionTests
{
    private const string TwoChannels =
        "<QueryList><Query Id='0'><Select Path='Application'>*</Select><Select Path='System'>*</Select></Query></QueryList>";

    private static readonly EventLogSource System = new("System");

    private static readonly EventSubscriptionOptions Options = new()
    {
        BatchSize = 3,

        // The service of these tests answers at once.
        Wait = TimeSpan.FromHours(1),
        FirstDelay = TimeSpan.FromMilliseconds(2),
        LongestDelay = TimeSpan.FromMilliseconds(10),
    };

    [Fact]
    public async Task EachEventComesOnceAcrossBreaks()
    {
        var log = new EventLogServer("System");
        log.Write("System", 1, 5);
        await using var events = Read(Subscribe(log, System, EventLogStart.Oldest));
        await ExpectAsync(events, 1);

        // In the middle of a batch.
        log.Cut();
        await ExpectAsync(events, 2, 3, 4, 5);

        // While it waits; events come meanwhile.
        var next = ExpectAsync(events, 6, 7);
        await Task.Delay(20);
        log.Cut();
        log.Write("System", 6, 7);
        await next;

        // A caller that gives up waiting, and comes back.
        await events.SilenceAsync();
        log.Write("System", 8, 8);
        await ExpectAsync(events, 8);
        var open = log.OpenCount;
        await events.DisposeAsync();
        Assert.Equal(open - 1, log.OpenCount);
    }

    [Fact]
    public async Task AStoredBookmarkAndTheStart()
    {
        var log = new EventLogServer("System");
        log.Write("System", 1, 5);
        string stored;
        var subscription = Subscribe(log, System, EventLogStart.Oldest);
        await using (var events = Read(subscription))
        {
            var first = Assert.IsType<EventLogItem.Event>(await events.NextAsync());
            await ExpectAsync(events, 2);
            Assert.Equal("1|System|1|T1", first.Bookmark.ToString());

            // The third of the batch is not the caller's yet.
            stored = subscription.Bookmark!.ToString();
            Assert.Equal("1|System|2|T2", stored);
        }

        await using (var events = Read(Subscribe(log, System, EventLogStart.After(EventBookmark.Parse(stored)))))
        {
            await ExpectAsync(events, 3, 4, 5);
        }

        // Only what comes after the first connection, also when that one breaks before any event.
        subscription = Subscribe(log, System);
        await using (var events = Read(subscription))
        {
            await events.SilenceAsync(isReady: () => subscription.Bookmark is not null);
            log.Cut();
            log.Write("System", 6, 6);
            await ExpectAsync(events, 6);
        }

        // A log without events.
        log = new EventLogServer("System");
        subscription = Subscribe(log, System);
        await using (var events = Read(subscription))
        {
            await events.SilenceAsync(isReady: () => subscription.Bookmark is not null);
            log.Cut();
            log.Write("System", 1, 1);
            await ExpectAsync(events, 1);
        }
    }

    [Fact]
    public async Task WhatTheLogLost()
    {
        var log = new EventLogServer("System");
        log.Write("System", 1, 3);
        await using var events = Read(Subscribe(log, System, EventLogStart.Oldest));
        await ExpectAsync(events, 1, 2, 3);

        // The last one that was read is gone, and nothing else.
        log.Replace("System", new(4, 4), new(5, 5));
        await ExpectAsync(events, 4, 5);

        // Two more are gone.
        log.Replace("System", new(8, 8), new(9, 9));
        Assert.Equal(new EventLogItem.Lost("System", EventLossReason.Overwritten, 6, 7), await events.NextAsync());
        await ExpectAsync(events, 8, 9);

        // A log that starts its numbers again: with fewer events, with one of the same number, and with none.
        log.Replace("System", new(1, 20), new(2, 21));
        Assert.Equal(new EventLogItem.Lost("System", EventLossReason.Cleared, 10, null), await events.NextAsync());
        await ExpectAsync(events, 1, 2);
        log.Replace("System", new(1, 30), new(2, 31), new(3, 32));
        Assert.Equal(new EventLogItem.Lost("System", EventLossReason.Cleared, 3, null), await events.NextAsync());
        await ExpectAsync(events, 1, 2, 3);
        log.Replace("System");
        Assert.Equal(new EventLogItem.Lost("System", EventLossReason.Cleared, 4, null), await events.NextAsync());
        log.Write("System", 1, 1);
        await ExpectAsync(events, 1);
    }

    /// <summary>A connected subscription goes on with what the log has: the numbers tell what it does not.</summary>
    [Theory]
    [InlineData("*", true)]
    [InlineData("*[System[Level=4]]", false)]
    public async Task WhatTheLogLostWhileConnected(string query, bool isKnown)
    {
        var log = new EventLogServer("System");
        log.Write("System", 1, 2);
        await using var events = Read(Subscribe(log, new EventLogSource("System", query), EventLogStart.Oldest));
        await ExpectAsync(events, 1, 2);

        // The next one is there.
        log.Clear("System");
        log.Write("System", 3, 4);
        await ExpectAsync(events, 3, 4);

        // It is not. With another query, the others may be ones that it does not select.
        log.Clear("System");
        log.Write("System", 8, 9);
        if (isKnown)
        {
            Assert.Equal(new EventLogItem.Lost("System", EventLossReason.Overwritten, 5, 7), await events.NextAsync());
        }

        await ExpectAsync(events, 8, 9);
        Assert.Equal(1, log.Connects);
    }

    /// <summary>The position is the one in the log that is read, not that of the log that the event comes from.</summary>
    [Fact]
    public async Task ForwardedEvents()
    {
        const string Forwarded = EventLogServer.Forwarded;
        var log = new EventLogServer(Forwarded);
        log.Write(Forwarded, 1, 3);
        var source = new EventLogSource(Forwarded, "*");
        var subscription = Subscribe(log, source, EventLogStart.Oldest);
        await using (var events = Read(subscription))
        {
            await ExpectAsync(events, 1001, 1002, 1003);
            Assert.Equal("1|ForwardedEvents|3|T3", subscription.Bookmark!.ToString());
            log.Cut();
            log.Write(Forwarded, 4, 4);
            await ExpectAsync(events, 1004);

            log.Replace(Forwarded, new LoggedEvent(8, 8));
            Assert.Equal(new EventLogItem.Lost(Forwarded, EventLossReason.Overwritten, 5, 7), await events.NextAsync());
            await ExpectAsync(events, 1008);
            log.Replace(Forwarded, new LoggedEvent(1, 20));
            Assert.Equal(new EventLogItem.Lost(Forwarded, EventLossReason.Cleared, 9, null), await events.NextAsync());
            await ExpectAsync(events, 1001);
        }

        subscription = Subscribe(log, source);
        await using (var events = Read(subscription))
        {
            await events.SilenceAsync(isReady: () => subscription.Bookmark is not null);
            Assert.Equal("1|ForwardedEvents|1|T20", subscription.Bookmark!.ToString());
        }
    }

    [Fact]
    public async Task AQueryOfTwoChannels()
    {
        var log = new EventLogServer("Application", "System");
        log.Write("Application", 1, 2);
        log.Write("System", 11, 12);
        var source = new EventLogSource(null, TwoChannels);
        var subscription = Subscribe(log, source, EventLogStart.Oldest);
        await using (var events = Read(subscription))
        {
            await ExpectAsync(events, 1, 2, 11, 12);
            Assert.Equal("1|System|12|T12|Application|2|T2", subscription.Bookmark!.ToString());
            log.Cut();
            log.Write("Application", 3, 3);
            await ExpectAsync(events, 3);
        }

        subscription = Subscribe(log, source);
        await using (var events = Read(subscription))
        {
            await events.SilenceAsync(isReady: () => subscription.Bookmark is not null);
            log.Cut();
            log.Write("System", 13, 13);
            await ExpectAsync(events, 13);
        }
    }

    /// <summary>A caller that stops at the first of two losses gets the other one when it reads again.</summary>
    [Fact]
    public async Task TwoLosses()
    {
        var log = new EventLogServer("Application", "System");
        log.Write("Application", 1, 2);
        log.Write("System", 11, 12);
        var subscription = Subscribe(log, new EventLogSource(null, TwoChannels), EventLogStart.Oldest);
        var losses = new List<string>();
        await using (var events = Read(subscription))
        {
            await ExpectAsync(events, 1, 2, 11, 12);
            log.Replace("Application", new(8, 8), new(9, 9));
            log.Replace("System", new(18, 18), new(19, 19));
            losses.Add(Assert.IsType<EventLogItem.Lost>(await events.NextAsync()).Channel);
        }

        await using (var events = Read(subscription))
        {
            losses.Add(Assert.IsType<EventLogItem.Lost>(await events.NextAsync()).Channel);
            Assert.Equal(["Application", "System"], losses.Order(StringComparer.Ordinal));
            await ExpectAsync(events, 8, 9, 18, 19);
        }
    }

    /// <summary>Events that the query does not select push the last one that it did out of the log.</summary>
    [Fact]
    public async Task AQuietSubscriptionIsNotALoss()
    {
        var log = new EventLogServer("System");
        log.Replace("System", new LoggedEvent(1, 1, 2));
        var clock = new LateClock();
        var subscription = Subscribe(
            log, new EventLogSource("System", "*[System[Level=2]]"), EventLogStart.Oldest, Options with { Time = clock });
        await using var events = Read(subscription);
        await ExpectAsync(events, 1);
        log.Write("System", 2, 9);
        var next = ExpectAsync(events, 10);
        await Task.Delay(20);
        clock.Late = TimeSpan.FromMinutes(10);
        for (var i = 0; subscription.Bookmark!.ToString() != "1|System|9|T9"; i++)
        {
            Assert.InRange(i, 0, 3000);
            await Task.Delay(10);
        }

        log.Replace("System", new(9, 9), new(10, 10, 2));
        await next;
        Assert.Equal("1|System|10|T10", subscription.Bookmark.ToString());
    }

    [Fact]
    public async Task ASlowReaderLeavesTheEventsOnTheServer()
    {
        var log = new EventLogServer("System");
        log.Write("System", 1, 100);
        await using var events = Read(Subscribe(log, System, EventLogStart.Oldest));
        await ExpectAsync(events, 1, 2, 3, 4);
        await Task.Delay(50);
        Assert.Equal([3, 3], log.Reads);
    }

    [Fact]
    public async Task OnlyWhatCanPassIsTriedAgain()
    {
        var log = new EventLogServer("System");
        log.Write("System", 1, 1);
        log.Failures.Enqueue(new SocketException((int)SocketError.ConnectionRefused));
        log.Failures.Enqueue(new IOException("closed", new SocketException((int)SocketError.ConnectionReset)));
        log.Failures.Enqueue(new RpcException(RpcError.EndpointNotFound, "no endpoint"));
        var states = new List<string>();
        var options = Options with
        {
            OnConnected = () => states.Add("connected"),
            OnWaiting = (error, _) => states.Add(error.GetType().Name),
        };
        var subscription = Subscribe(log, System, EventLogStart.Oldest, options);
        await using (var events = Read(subscription))
        {
            await ExpectAsync(events, 1);
            Assert.Equal(["SocketException", "IOException", "RpcException", "connected"], states);
            Assert.Equal(4, log.Connects);

            // A login that is refused: one attempt, and the end.
            log.Cut();
            log.Failures.Enqueue(RpcException.Fault("bind", WindowsEventError.AccessDenied));
            var refused = await Assert.ThrowsAsync<RpcException>(events.NextAsync);
            Assert.Equal(WmiError.AccessDenied, WmiError.HResultOf(refused));
            Assert.Equal(5, log.Connects);
        }

        // A channel that is not there.
        await using (var events = Read(Subscribe(log, new EventLogSource("Nope"), EventLogStart.Oldest)))
        {
            var missing = await Assert.ThrowsAsync<RpcException>(events.NextAsync);
            Assert.Equal(WindowsEventError.ChannelNotFound, missing.Status);
            Assert.Equal(6, log.Connects);
        }
    }

    [Fact]
    public void WhatIsTransient()
    {
        Assert.True(EventRetry.IsTransient(new TimeoutException()));
        Assert.True(EventRetry.IsTransient(new RpcException(RpcError.ConnectionClosed, "closed")));
        Assert.True(EventRetry.IsTransient(new WsManFaultException(new Fault { Subcode = "n:InvalidEnumerationContext" })));
        Assert.False(EventRetry.IsTransient(new WsManFaultException(new Fault { Subcode = "w:AccessDenied" })));
        Assert.False(EventRetry.IsTransient(new AuthenticationException("the certificate")));
        Assert.False(EventRetry.IsTransient(new IOException("TLS", new AuthenticationException("the certificate"))));
        Assert.False(EventRetry.IsTransient(new InvalidOperationException("a mistake")));
        Assert.False(EventRetry.IsTransient(new OperationCanceledException()));
    }

    [Fact]
    public async Task TheDelaysGrow()
    {
        var delays = new List<TimeSpan>();
        var retry = new EventRetry(new EventSubscriptionOptions
        {
            FirstDelay = TimeSpan.FromMilliseconds(4),
            LongestDelay = TimeSpan.FromMilliseconds(12),
            OnWaiting = (_, delay) => delays.Add(delay),
        });
        for (var i = 0; i < 4; i++)
        {
            await retry.WaitAsync(new IOException("closed"), default);
        }

        Assert.All(delays.Zip([4, 8, 12, 12]), p => Assert.InRange(p.First.TotalMilliseconds, p.Second / 2.0, p.Second));
        retry.Answered(false);
        Assert.Equal(12, retry.Delay.TotalMilliseconds);
        retry.Answered(true);
        Assert.Equal(4, retry.Delay.TotalMilliseconds);
    }

    [Theory]
    [InlineData("1")]
    [InlineData("1|System|42|2026-12-24T01:02:03.0000000Z|Application|0|")]
    public void BookmarksAsText(string text)
    {
        var bookmark = EventBookmark.Parse(text);
        Assert.Equal(text, bookmark.ToString());
        Assert.Equal(EventBookmark.Parse(text), bookmark);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("2")]
    [InlineData("1|System")]
    [InlineData("1|System|-1|T")]
    [InlineData("1|System|x|T")]
    public void WhatIsNotABookmark(string? text) => Assert.False(EventBookmark.TryParse(text, out _));

    [Fact]
    public void BookmarksAsXml()
    {
        Assert.Null(EventBookmark.Parse("1").ToXml());
        Assert.Equal(
            "<BookmarkList><Bookmark Channel='A&amp;&apos;B' RecordId='7' IsCurrent='true'/><Bookmark Channel='C' RecordId='0'/>"
                + "</BookmarkList>",
            EventBookmark.Parse("1|A&'B|7|T|C|0|").ToXml());
    }

    private static EventLogSubscription Subscribe(
        EventLogServer log, EventLogSource source, EventLogStart? start = null, EventSubscriptionOptions? options = null) =>
        new(log.ConnectAsync, source, start, options ?? Options);

    private static EventReader<EventLogItem> Read(EventLogSubscription subscription) => new(subscription.ReadAllAsync);

    /// <summary>The next events have these numbers.</summary>
    private static async Task ExpectAsync(EventReader<EventLogItem> events, params int[] ids)
    {
        foreach (var id in ids)
        {
            Assert.Equal((ulong)id, Assert.IsType<EventLogItem.Event>(await events.NextAsync()).Value.RecordId);
        }
    }

    private sealed class LateClock : TimeProvider
    {
        public TimeSpan Late { get; set; }

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Late.Ticks;
    }
}
