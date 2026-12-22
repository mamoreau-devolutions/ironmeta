using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary>The ping set of a client: it pings the OIDs of the live objects on the object resolver.</summary>
internal sealed class Pinger(Func<CancellationToken, Task<RpcClient>> connect, TimeSpan period) : IAsyncDisposable
{
    /// <summary>
    /// The answer of <c>ComplexPing</c> when an OID added to a set that exists is unknown; a new set ignores those (MS-DCOM
    /// 3.1.2.5.1.3).
    /// </summary>
    private const uint InvalidOid = 1911;

    /// <summary>The ping set expired.</summary>
    private const uint InvalidSet = 1912;

    private static readonly TimeSpan MinimumTimeout = TimeSpan.FromSeconds(30);

    private readonly CancellationTokenSource _stopping = new();

    /// <summary>The OIDs with the number of live objects on each, guarded by itself along with the two sets.</summary>
    private readonly Dictionary<ulong, int> _oids = [];

    /// <summary>The changes to send.</summary>
    private readonly HashSet<ulong> _added = [];
    private readonly HashSet<ulong> _removed = [];
    private Task? _running;
    private bool _isDisposed;

    /// <summary>Used by the loop alone, as the set and its sequence number.</summary>
    private RpcClient? _client;
    private ulong _setId;
    private ushort _sequence;
    private long _successes;

    public long Successes => Interlocked.Read(ref _successes);

    public Exception? LastError { get; private set; }

    public void Add(ulong oid)
    {
        lock (_oids)
        {
            // An OID is in the set once, however many interfaces share it.
            var count = _oids.GetValueOrDefault(oid) + 1;
            _oids[oid] = count;
            if (count == 1 && !_removed.Remove(oid))
            {
                _added.Add(oid);
            }

            if (!_isDisposed)
            {
                _running ??= RunAsync();
            }
        }
    }

    public void Remove(ulong oid)
    {
        lock (_oids)
        {
            var count = _oids.GetValueOrDefault(oid) - 1;
            if (count > 0)
            {
                _oids[oid] = count;
            }
            else if (_oids.Remove(oid) && !_added.Remove(oid))
            {
                _removed.Add(oid);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        Task? running;
        lock (_oids)
        {
            _isDisposed = true;
            running = _running;
        }

        await _stopping.CancelAsync().ConfigureAwait(false);
        if (running is not null)
        {
            await running.ConfigureAwait(false);
        }
    }

    private async Task RunAsync()
    {
        using var timer = new PeriodicTimer(period);
        try
        {
            // The objects are pinged after the first period, not at once.
            while (await timer.WaitForNextTickAsync(_stopping.Token).ConfigureAwait(false))
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_stopping.Token);
                timeout.CancelAfter(period > MinimumTimeout ? period : MinimumTimeout);
                try
                {
                    await PingAsync(timeout.Token).ConfigureAwait(false);
                    LastError = null;
                }
                catch (Exception e) when (!_stopping.IsCancellationRequested)
                {
                    // Connects again next time, and sends the whole set again in a new ping set.
                    LastError = e;
                    await DisconnectAsync().ConfigureAwait(false);
                    RestartSet();
                }
            }
        }
        catch (Exception) when (_stopping.IsCancellationRequested)
        {
            // Disposed.
        }
        finally
        {
            await DisconnectAsync().ConfigureAwait(false);
        }
    }

    private async Task PingAsync(CancellationToken cancellationToken)
    {
        var status = await PingSetAsync(cancellationToken).ConfigureAwait(false);
        if (status is InvalidOid or InvalidSet && _setId != 0)
        {
            // An object is gone. A new set takes the others, without waiting for the next period.
            RestartSet();
            status = await PingSetAsync(cancellationToken).ConfigureAwait(false);
        }

        if (status is not null)
        {
            RpcException.ThrowIfFailed("the ping", status.Value);
            Interlocked.Increment(ref _successes);
        }
    }

    /// <summary>Pings the set; returns the status, or null when there is nothing to ping.</summary>
    private async Task<uint?> PingSetAsync(CancellationToken cancellationToken)
    {
        ulong[] added, removed;
        lock (_oids)
        {
            if (_setId == 0)
            {
                _removed.Clear();
            }

            if (_oids.Count == 0 && _removed.Count == 0)
            {
                // The server forgets the empty set.
                _setId = 0;
                return null;
            }

            (added, removed) = ([.. _added], [.. _removed]);
            _added.Clear();
            _removed.Clear();
        }

        _client ??= await connect(cancellationToken).ConfigureAwait(false);
        const NdrSyntax syntax = NdrSyntax.Ndr20;
        if (_setId != 0 && added.Length == 0 && removed.Length == 0)
        {
            return U32.Decode(
                syntax,
                await CallAsync(ObjectExporterOpnum.SimplePing, U64.Encode(syntax, _setId), cancellationToken)
                    .ConfigureAwait(false));
        }

        var request = new ComplexPingRequest(_setId, ++_sequence, added, removed);
        var response = ComplexPingResponse.Decode(
            syntax,
            await CallAsync(ObjectExporterOpnum.ComplexPing, request.Encode(syntax), cancellationToken)
                .ConfigureAwait(false));
        if (response.Status == 0)
        {
            _setId = response.SetId;
        }

        return response.Status;
    }

    private Task<byte[]> CallAsync(ushort opnum, byte[] stub, CancellationToken cancellationToken) =>
        _client!.CallAsync(DcomId.ObjectExporter, opnum, stub, null, cancellationToken);

    /// <summary>The next ping creates a new set, with every OID.</summary>
    private void RestartSet()
    {
        lock (_oids)
        {
            _setId = 0;
            _added.UnionWith(_oids.Keys);
            _removed.Clear();
        }
    }

    private async ValueTask DisconnectAsync()
    {
        if (_client is { } client)
        {
            _client = null;
            await client.DisposeAsync().ConfigureAwait(false);
        }
    }
}
