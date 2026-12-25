using System.Runtime.CompilerServices;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Interfaces.WindowsEvents;

namespace Devolutions.IronWmi.Events;

/// <summary>Which events of the event logs.</summary>
/// <param name="Channel">The channel, such as <c>System</c>; null for a structured query, which names its channels.</param>
/// <param name="Query">
/// An XPath query, <c>*</c> for all the events or <c>*[System[Level=2]]</c>, or a structured one (<c>&lt;QueryList&gt;</c>).
/// </param>
public sealed record EventLogSource(string? Channel, string Query = "*");

/// <summary>Where an <see cref="EventLogSubscription"/> starts.</summary>
public abstract record EventLogStart
{
    private EventLogStart()
    {
    }

    /// <summary>The events that come once it is connected for the first time.</summary>
    public static EventLogStart Now { get; } = new AtTheEnd();

    /// <summary>All that the logs have, then those that come.</summary>
    public static EventLogStart Oldest { get; } = new Position(new EventBookmark([]));

    /// <summary>Those after the one that the bookmark is of, then those that come.</summary>
    public static EventLogStart After(EventBookmark bookmark)
    {
        ArgumentNullException.ThrowIfNull(bookmark);
        return new Position(bookmark);
    }

    internal sealed record AtTheEnd : EventLogStart;

    internal sealed record Position(EventBookmark Bookmark) : EventLogStart;
}

/// <summary>Why events of a log are missing.</summary>
public enum EventLossReason
{
    /// <summary>
    /// The log deleted its oldest events. Not all of them were ones that the query selects. While it is connected, a subscription
    /// only knows this for the query <c>*</c> of one channel: with another, the numbers of the events that it does not select are
    /// missing too.
    /// </summary>
    Overwritten,

    /// <summary>The log was cleared or made again. The subscription goes on from its oldest event.</summary>
    Cleared,
}

/// <summary>What an <see cref="EventLogSubscription"/> gives.</summary>
public abstract record EventLogItem
{
    private EventLogItem()
    {
    }

    /// <summary>An event.</summary>
    /// <param name="Value">The event.</param>
    /// <param name="Bookmark">The position after it, to store once it is dealt with.</param>
    public sealed record Event(WindowsEvent Value, EventBookmark Bookmark) : EventLogItem;

    /// <summary>Events that were, or may have been, in a log and that the subscription does not give.</summary>
    /// <param name="Channel">The channel.</param>
    /// <param name="Reason">What happened to the log.</param>
    /// <param name="First">The record after the last one that was read.</param>
    /// <param name="Last">The last one that is gone; null when it cannot be known.</param>
    public sealed record Lost(string Channel, EventLossReason Reason, ulong First, ulong? Last) : EventLogItem;
}

/// <summary>
/// The events of the event logs of a server as they come, across breaks of the connection and restarts of either side.
/// <para>
/// Every event comes once, in the order of its log. After a break the subscription connects again by itself and goes on after the
/// last event that the caller got; what the server no longer has is an <see cref="EventLogItem.Lost"/>. A batch of events is read
/// when the caller asks for the first one of it: for a slow caller the rest stays in the log of the server.
/// </para>
/// </summary>
/// <param name="connect">
/// Makes each connection, the first one too, such as with <c>RpcConnection.ConnectAsync</c> for
/// <see cref="WindowsEventService.Interface"/>. The subscription closes it. It is not called again after an error that is not
/// <see cref="EventRetry.IsTransient">transient</see>.
/// </param>
/// <param name="source">Which events.</param>
/// <param name="start">Where it starts; now by default.</param>
/// <param name="options">How it reads and connects again.</param>
public sealed class EventLogSubscription(
    Func<CancellationToken, Task<RpcClient>> connect,
    EventLogSource source,
    EventLogStart? start = null,
    EventSubscriptionOptions? options = null)
{
    /// <summary>
    /// After this time without events, the position goes to the end of the logs: else the events that the query does not select
    /// would push it out of them.
    /// </summary>
    private static readonly TimeSpan Quiet = TimeSpan.FromMinutes(5);

    private static readonly TimeSpan Lookup = TimeSpan.FromSeconds(30);

    private readonly Func<CancellationToken, Task<RpcClient>> _connect =
        connect ?? throw new ArgumentNullException(nameof(connect));

    private readonly EventLogSource _source = source ?? throw new ArgumentNullException(nameof(source));
    private readonly EventSubscriptionOptions _options = options ?? new EventSubscriptionOptions();

    /// <summary>Losses that the caller did not get yet, because it stopped.</summary>
    private readonly Queue<EventLogItem> _losses = new();

    /// <summary>
    /// The position after the last event that the caller got; null before the first connection. Without events for some minutes
    /// it moves on, so that a caller that rarely gets one may store it now and then.
    /// </summary>
    public EventBookmark? Bookmark { get; private set; } = (start as EventLogStart.Position)?.Bookmark;

    /// <summary>
    /// The events and losses, until the caller stops or cancels. Read by one caller at a time; when it reads again, the
    /// subscription goes on after the last event.
    /// </summary>
    /// <exception cref="Exception">
    /// An error that another attempt does not help against, such as a refused login, a query that is wrong, or no access to the
    /// log.
    /// </exception>
    public async IAsyncEnumerable<EventLogItem> ReadAllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var retry = new EventRetry(_options);
        Connection? connection = null;
        var isBusy = false;
        while (_losses.TryDequeue(out var loss))
        {
            yield return loss;
        }

        try
        {
            while (true)
            {
                isBusy = true;
                IReadOnlyList<EventLogItem> items;
                Exception? failure = null;
                try
                {
                    if (connection is null)
                    {
                        connection = await OpenAsync(cancellationToken).ConfigureAwait(false);
                        items = [];
                        retry.Connected();
                    }
                    else
                    {
                        items = await ReadAsync(connection, retry, cancellationToken).ConfigureAwait(false);
                    }
                }
                catch (Exception e) when (EventRetry.IsTransient(e) && !cancellationToken.IsCancellationRequested)
                {
                    (failure, items) = (e, []);
                }

                isBusy = failure is not null;
                while (_losses.TryDequeue(out var loss))
                {
                    yield return loss;
                }

                foreach (var item in items)
                {
                    if (item is EventLogItem.Event { Bookmark: var bookmark })
                    {
                        Bookmark = bookmark;
                    }

                    yield return item;
                }

                if (failure is not null)
                {
                    if (connection is not null)
                    {
                        await connection.Rpc.DisposeAsync().ConfigureAwait(false);
                        connection = null;
                    }

                    await retry.WaitAsync(failure, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            if (connection is not null)
            {
                // The server may take a call only after the one that waits for events; the end of the connection closes it too.
                if (!isBusy)
                {
                    await connection.Query.DisposeAsync().ConfigureAwait(false);
                }

                await connection.Rpc.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private async Task<Connection> OpenAsync(CancellationToken cancellationToken)
    {
        var rpc = await EventRetry.LimitAsync(EventRetry.Limit, "connecting", _connect, cancellationToken).ConfigureAwait(false);
        try
        {
            var client = new WindowsEventClient(rpc);

            // Known from now on: a break before the first event loses none of those that come meanwhile.
            Bookmark ??= await EndAsync(client, cancellationToken).ConfigureAwait(false);
            var query = await SubscribeAsync(client, Bookmark, cancellationToken).ConfigureAwait(false);
            var (position, losses, isRenumbered) =
                await FindLossesAsync(client, Bookmark, cancellationToken).ConfigureAwait(false);
            if (isRenumbered)
            {
                await query.DisposeAsync().ConfigureAwait(false);
                query = await SubscribeAsync(client, position, cancellationToken).ConfigureAwait(false);
            }

            Bookmark = position;
            foreach (var loss in losses)
            {
                _losses.Enqueue(loss);
            }

            return new Connection(rpc, client, query) { QuietSince = _options.Time.GetTimestamp() };
        }
        catch
        {
            await rpc.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async Task<IReadOnlyList<EventLogItem>> ReadAsync(
        Connection connection, EventRetry retry, CancellationToken cancellationToken)
    {
        var end = _options.Time.GetElapsedTime(connection.QuietSince) >= Quiet
            ? await EndAsync(connection.Client, connection.Query, cancellationToken).ConfigureAwait(false)
            : null;
        var records = await EventRetry.LimitAsync(
            _options.Wait + EventRetry.Limit,
            "waiting for events",
            token => connection.Query.NextAsync(Math.Max(1, _options.BatchSize), _options.Wait, token),
            cancellationToken).ConfigureAwait(false);
        retry.Answered(records.Count > 0);
        if (records.Count > 0 || end is not null)
        {
            connection.QuietSince = _options.Time.GetTimestamp();
        }

        if (records.Count == 0)
        {
            // What came before that end would have been there.
            Bookmark = end ?? Bookmark;
            return [];
        }

        var bookmark = Bookmark!;
        var items = new List<EventLogItem>(records.Count + 1);
        if (_source.Channel is not null
            && _source.Query.Trim() == "*"
            && await FindSkippedAsync(
                connection.Client,
                bookmark,
                PositionOf(connection.Query, records[0], records[0].Decode()),
                cancellationToken).ConfigureAwait(false) is { } loss)
        {
            items.Add(loss);
        }

        foreach (var record in records)
        {
            var value = record.Decode();
            bookmark = bookmark.After(PositionOf(connection.Query, record, value));
            items.Add(new EventLogItem.Event(value, bookmark));
        }

        return items;
    }

    /// <summary>
    /// Without the strict flag, the server starts from the oldest event when the one of the bookmark is gone.
    /// </summary>
    private Task<RemoteEventQuery> SubscribeAsync(
        WindowsEventClient client, EventBookmark position, CancellationToken cancellationToken)
    {
        var bookmark = position.ToXml();
        var flags = bookmark is null ? EventSubscriptionFlags.OldestRecord : EventSubscriptionFlags.AfterBookmark;
        return EventRetry.LimitAsync(
            EventRetry.Limit,
            "subscribing",
            token => client.SubscribeAsync(_source.Channel, _source.Query, flags, bookmark, token),
            cancellationToken);
    }

    private async Task<EventBookmark> EndAsync(WindowsEventClient client, CancellationToken cancellationToken)
    {
        var query = await EventRetry.LimitAsync(
            EventRetry.Limit,
            "reading a log",
            token => client.QueryAsync(
                _source.Channel, _source.Query, EventQueryFlags.ChannelPath | EventQueryFlags.OldestFirst, token),
            cancellationToken).ConfigureAwait(false);
        await using (query.ConfigureAwait(false))
        {
            return await EndAsync(client, query, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>The position after the newest event of each channel of a query.</summary>
    private static async Task<EventBookmark> EndAsync(
        WindowsEventClient client, RemoteEventQuery query, CancellationToken cancellationToken)
    {
        var positions = new List<EventPosition>();
        foreach (var channel in query.Channels.Select(c => c.Name ?? ""))
        {
            var newest = await FirstAsync(client, channel, "*", EventQueryFlags.NewestFirst, cancellationToken)
                .ConfigureAwait(false);
            positions.Add(newest ?? new EventPosition(channel, 0, ""));
        }

        return new EventBookmark(positions);
    }

    /// <summary>What the logs lost, and whether one starts its numbers again, so that the subscription has to start again.</summary>
    private static async Task<(EventBookmark Position, IReadOnlyList<EventLogItem> Losses, bool IsRenumbered)> FindLossesAsync(
        WindowsEventClient client, EventBookmark bookmark, CancellationToken cancellationToken)
    {
        var positions = bookmark.Positions.ToArray();
        var losses = new List<EventLogItem>();
        var isRenumbered = false;
        for (var i = 0; i < positions.Length; i++)
        {
            var (channel, record, time) = positions[i];
            if (record == 0)
            {
                continue;
            }

            var same = await FirstAsync(
                client, channel, $"*[System[EventRecordID={record}]]", EventQueryFlags.OldestFirst, cancellationToken)
                .ConfigureAwait(false);
            same = same?.Record == record ? same : null;
            if (same is not null && (time.Length == 0 || same.Time == time))
            {
                continue;
            }

            var oldest = same is null
                ? await FirstAsync(client, channel, "*", EventQueryFlags.OldestFirst, cancellationToken).ConfigureAwait(false)
                : null;
            if (oldest?.Record > record)
            {
                var before = oldest.Record - 1;
                if (before > record)
                {
                    losses.Add(new EventLogItem.Lost(channel, EventLossReason.Overwritten, record + 1, before));
                }

                positions[i] = new EventPosition(channel, before, "");
                continue;
            }

            // One that another computer sent has another number in it, but its time is the same.
            var sameTime = $"*[System[TimeCreated[@SystemTime='{time}']]]";
            if (same is null
                && time.Length > 0
                && await FirstAsync(client, channel, sameTime, EventQueryFlags.OldestFirst, cancellationToken)
                    .ConfigureAwait(false) is not null)
            {
                continue;
            }

            losses.Add(new EventLogItem.Lost(channel, EventLossReason.Cleared, record + 1, null));
            positions[i] = new EventPosition(channel, 0, "");
            isRenumbered = true;
        }

        return (new EventBookmark(positions), losses, isRenumbered);
    }

    /// <summary>
    /// What the log deleted before the server read it for the subscription: the records between the position and the first event
    /// of an answer to a query that selects all of them. [MS-EVEN6] 3.1.4.8 promises an error for these only to a subscription
    /// that asks for it.
    /// </summary>
    private static async Task<EventLogItem?> FindSkippedAsync(
        WindowsEventClient client, EventBookmark bookmark, EventPosition first, CancellationToken cancellationToken)
    {
        var next = (bookmark.Positions.FirstOrDefault(p => p.Channel == first.Channel)?.Record ?? 0) + 1;
        if (next == 1 || first.Record <= next)
        {
            return null;
        }

        var oldest = await FirstAsync(client, first.Channel, "*", EventQueryFlags.OldestFirst, cancellationToken)
            .ConfigureAwait(false);
        return oldest?.Record > next
            ? new EventLogItem.Lost(
                first.Channel, EventLossReason.Overwritten, next, Math.Min(oldest.Record, first.Record) - 1)
            : null;
    }

    /// <summary>The first event of a channel that a query selects.</summary>
    private static Task<EventPosition?> FirstAsync(
        WindowsEventClient client, string channel, string query, EventQueryFlags order, CancellationToken cancellationToken) =>
        EventRetry.LimitAsync(
            EventRetry.Limit,
            "reading a log",
            async token =>
            {
                var opened = await client.QueryAsync(channel, query, EventQueryFlags.ChannelPath | order, token)
                    .ConfigureAwait(false);
                await using (opened.ConfigureAwait(false))
                {
                    var records = await opened.NextAsync(1, Lookup, token).ConfigureAwait(false);
                    return records.Count == 0
                        ? null
                        : PositionOf(opened, records[0], records[0].Decode()) with { Channel = channel };
                }
            },
            cancellationToken);

    /// <summary>
    /// Where a query is after an event. An event that another computer sent has the channel and the number of that computer in
    /// it, so they come from the record ([MS-EVEN6] 2.2.17).
    /// </summary>
    private static EventPosition PositionOf(RemoteEventQuery query, EventRecord record, WindowsEvent value)
    {
        var time = value.Element.Element("System")?.Element("TimeCreated")?.Attribute("SystemTime") ?? "";
        return record.Channel < query.Channels.Count
            && query.Channels[(int)record.Channel].Name is { } channel
            && record.RecordNumbers.ElementAtOrDefault((int)record.Channel) is var number and not 0
            ? new(channel, number, time)
            : new(value.Channel, value.RecordId ?? 0, time);
    }

    private sealed record Connection(RpcClient Rpc, WindowsEventClient Client, RemoteEventQuery Query)
    {
        /// <summary>When the last event came, or the position went to the end.</summary>
        public long QuietSince { get; set; }
    }
}
