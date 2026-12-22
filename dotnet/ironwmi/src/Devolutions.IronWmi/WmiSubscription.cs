using System.Diagnostics;
using System.Runtime.CompilerServices;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

/// <summary>
/// A subscription to events, which the client asks for; the server keeps those that come meanwhile. Disposing it ends it. Not
/// for concurrent use.
/// </summary>
public sealed class WmiSubscription : IAsyncDisposable
{
    private readonly WmiConnection _connection;
    private readonly ComObject _enumerator;
    private readonly QueryEnumeration _paging = new();

    internal WmiSubscription(WmiConnection connection, ComObject enumerator)
    {
        _connection = connection;
        _enumerator = enumerator;
    }

    /// <summary>Whether the server ended it: no more events come.</summary>
    public bool IsEnded { get; private set; }

    /// <summary>
    /// Waits at most <paramref name="wait"/>, however long, for an event, and returns it with those that are there too, up to
    /// <paramref name="max"/>. None is not an error. Events can be lost when the wait is canceled.
    /// </summary>
    public async Task<IReadOnlyList<InstanceType>> NextAsync(
        TimeSpan wait, uint max = 100, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(wait, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfZero(max);
        var start = Stopwatch.GetTimestamp();
        while (!IsEnded)
        {
            // The server answers once it has as many events as asked for: one, then the others without waiting.
            var slice = _connection.Slice(wait - Stopwatch.GetElapsedTime(start));
            var first = await PageAsync(slice, 1, cancellationToken).ConfigureAwait(false);
            if (first.Objects.Count > 0)
            {
                return max == 1
                    ? [.. first.Instances]
                    : [.. first.Instances, .. await RestAsync(max - 1, cancellationToken).ConfigureAwait(false)];
            }

            IsEnded = first.IsLast;
            if (IsEnded || !await WmiConnection.PauseAsync(wait - Stopwatch.GetElapsedTime(start), cancellationToken)
                .ConfigureAwait(false))
            {
                break;
            }
        }

        return [];
    }

    /// <summary>The events as they come, until the caller stops.</summary>
    public async IAsyncEnumerable<InstanceType> ReadAllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        while (!IsEnded)
        {
            foreach (var instance in await NextAsync(TimeSpan.FromMinutes(1), 100, cancellationToken).ConfigureAwait(false))
            {
                yield return instance;
            }
        }
    }

    public ValueTask DisposeAsync() => WmiConnection.ReleaseAsync(_enumerator);

    /// <summary>The events that are there. The one already received is not lost when that fails.</summary>
    private async Task<IEnumerable<InstanceType>> RestAsync(uint max, CancellationToken cancellationToken)
    {
        try
        {
            return (await PageAsync(0, max, cancellationToken).ConfigureAwait(false)).Instances;
        }
        catch (Exception)
        {
            // The next call fails for the same reason.
            return [];
        }
    }

    private async Task<Page> PageAsync(int wait, uint count, CancellationToken cancellationToken)
    {
        var page = await _connection.CallAsync(_enumerator, _paging.Next(wait, count), cancellationToken)
            .ConfigureAwait(false);

        // Fewer events than asked for is not the end.
        _paging.Restart();
        return page;
    }
}

/// <summary>The sink of a server, through which a client raises events.</summary>
public sealed class WmiObjectSink : IAsyncDisposable
{
    private readonly WmiConnection _connection;
    private readonly ComObject _sink;

    internal WmiObjectSink(WmiConnection connection, ComObject sink)
    {
        _connection = connection;
        _sink = sink;
    }

    /// <summary>Raises events: instances of a class derived from <c>__ExtrinsicEvent</c>.</summary>
    public Task IndicateAsync(IReadOnlyList<InstanceType> events, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(events);
        return _connection.CallAsync(
            _sink,
            ObjectSinkOperation.Indicate([.. events.Select(e => new EncodingUnit(ObjectBlock.Instance(e)))]),
            cancellationToken);
    }

    /// <summary>Tells the server that no more events come.</summary>
    public Task SetStatusAsync(WbemStatus status, CancellationToken cancellationToken = default) => _connection.CallAsync(
        _sink, ObjectSinkOperation.SetStatus(new SetStatusRequest(SetStatusRequest.Complete, status)), cancellationToken);

    public ValueTask DisposeAsync() => WmiConnection.ReleaseAsync(_sink);
}
