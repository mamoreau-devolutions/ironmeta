using System.Runtime.CompilerServices;

namespace Devolutions.IronWmi.Events;

/// <summary>What a <see cref="WmiEventSubscription"/> gives.</summary>
public abstract record WmiEventItem
{
    private WmiEventItem()
    {
    }

    /// <summary>An event.</summary>
    public sealed record Event(WmiRow Value) : WmiEventItem;

    /// <summary>
    /// A time in which nobody was subscribed: the events of it are lost, if there were any. By the clock of the client.
    /// </summary>
    public sealed record Lost(DateTimeOffset Since, DateTimeOffset Until) : WmiEventItem;
}

/// <summary>
/// The events of a WQL event query as they come, with a new connection after a break.
/// <para>
/// WMI keeps no events for a client that is not there: after each break, and at the start when a time is given, a
/// <see cref="WmiEventItem.Lost"/> says for how long there was no subscription. The caller then reads the present state, if it
/// follows one.
/// </para>
/// </summary>
/// <param name="connect">
/// Makes each connection, the first one too, to the namespace of the query, such as with <see cref="WinRmClient"/> or
/// <see cref="WmiClient"/>, whose types it has to have. The subscription closes it. It is not called again after an error that is not
/// <see cref="EventRetry.IsTransient">transient</see>.
/// </param>
/// <param name="wql">The query, such as <c>SELECT * FROM __InstanceCreationEvent WITHIN 5 WHERE ...</c>.</param>
/// <param name="since">
/// A time until which the caller had the events, with another subscription: the first item is then a
/// <see cref="WmiEventItem.Lost"/>.
/// </param>
/// <param name="options">How it connects again; the times and sizes of the event logs do not count here.</param>
public sealed class WmiEventSubscription(
    Func<CancellationToken, Task<IWmiRowClient>> connect,
    string wql,
    DateTimeOffset? since = null,
    EventSubscriptionOptions? options = null)
{
    private readonly Func<CancellationToken, Task<IWmiRowClient>> _connect =
        connect ?? throw new ArgumentNullException(nameof(connect));

    private readonly string _wql = wql ?? throw new ArgumentNullException(nameof(wql));
    private readonly EventSubscriptionOptions _options = options ?? new EventSubscriptionOptions();

    /// <summary>What came and the caller did not get yet, because it stopped.</summary>
    private readonly Queue<WmiEventItem> _items = new();

    /// <summary>When the server last answered.</summary>
    private DateTimeOffset? _lastAnswer = since;

    /// <summary>
    /// The events and losses, until the caller stops or cancels. Read by one caller at a time; to stop is a break, and the
    /// next read says so, after the events that had come already.
    /// </summary>
    /// <exception cref="Exception">
    /// An error that another attempt does not help against, such as a refused login or a query that is wrong.
    /// </exception>
    public async IAsyncEnumerable<WmiEventItem> ReadAllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        while (_items.TryDequeue(out var item))
        {
            yield return item;
        }

        var retry = new EventRetry(_options);
        while (true)
        {
            Exception? failure = null;
            IWmiRowClient? client = null;
            IAsyncEnumerator<IReadOnlyList<WmiRow>>? batches = null;
            try
            {
                while (failure is null)
                {
                    IReadOnlyList<WmiRow> rows = [];
                    try
                    {
                        var isNew = batches is null;
                        if (batches is null)
                        {
                            client = await EventRetry.LimitAsync(EventRetry.Limit, "connecting", _connect, cancellationToken)
                                .ConfigureAwait(false);
                            batches = Watch(client, cancellationToken);
                        }

                        rows = await batches.MoveNextAsync().ConfigureAwait(false)
                            ? batches.Current
                            : throw new IOException("the server ended the subscription");
                        var now = _options.Time.GetUtcNow();
                        if (isNew)
                        {
                            if (_lastAnswer is { } last)
                            {
                                _items.Enqueue(new WmiEventItem.Lost(last, now));
                            }

                            retry.Connected();
                        }

                        _lastAnswer = now;
                        retry.Answered(rows.Count > 0);
                    }
                    catch (Exception e) when (EventRetry.IsTransient(e) && !cancellationToken.IsCancellationRequested)
                    {
                        failure = e;
                    }

                    foreach (var row in rows)
                    {
                        _items.Enqueue(new WmiEventItem.Event(row));
                    }

                    while (_items.TryDequeue(out var item))
                    {
                        yield return item;
                    }
                }
            }
            finally
            {
                if (batches is not null)
                {
                    await batches.DisposeAsync().ConfigureAwait(false);
                }

                if (client is IAsyncDisposable disposable)
                {
                    await disposable.DisposeAsync().ConfigureAwait(false);
                }
            }

            await retry.WaitAsync(failure, cancellationToken).ConfigureAwait(false);
        }
    }

    private IAsyncEnumerator<IReadOnlyList<WmiRow>> Watch(IWmiRowClient client, CancellationToken cancellationToken) =>
        client is IWmiEventBatches batches
            ? batches.WatchBatchesAsync(_wql, cancellationToken).GetAsyncEnumerator(cancellationToken)
            : throw new NotSupportedException("a subscription needs a client of this library");
}
