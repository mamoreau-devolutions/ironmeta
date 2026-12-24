using System.Collections.Concurrent;
using System.Diagnostics;
using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql;

/// <summary>
/// The connections kept open for one connection string. Failures are not remembered: an application that tries again finds
/// a server that came back at once.
/// </summary>
internal sealed class ConnectionPool
{
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan PruneInterval = TimeSpan.FromMinutes(1);
    private static readonly ConcurrentDictionary<Key, ConnectionPool> Pools = new();
    private static readonly Timer Pruner = CreatePruner();

    private readonly Key _key;
    private readonly SqlConfig _config;
    private readonly ClientOptions _options;
    private readonly SemaphoreSlim _slots;

    /// <summary>The connections at rest; the last one used, which is the most likely to be alive, is the next.</summary>
    private readonly List<Idle> _idle = [];
    private int _generation;
    private long _lastUsed = Stopwatch.GetTimestamp();
    private bool _isRemoved;

    private ConnectionPool(Key key, SqlConfig config)
    {
        _key = key;
        _config = config;
        _options = key.Options;
        _slots = new SemaphoreSlim(config.MaxPoolSize);
    }

    /// <summary>
    /// What connections have in common in a pool. The connection string holds the credentials, and an access token is
    /// another one.
    /// </summary>
    /// <param name="User">Who the current user is, when the connections log in as them.</param>
    internal readonly record struct Key(string ConnectionString, string? AccessToken, string? User, ClientOptions Options)
    {
        /// <summary>Without the connection string and the token, which are secrets.</summary>
        public override string ToString() => $"pool of {User ?? "the credentials given"}";
    }

    private sealed record Idle(PooledClient Client, long Since);

    public static ConnectionPool Get(Key key, SqlConfig config) =>
        Pools.GetOrAdd(key, static (key, config) => new ConnectionPool(key, config), config);

    /// <summary>Clears the pool of <paramref name="key"/>, for every user.</summary>
    public static void Clear(Key key)
    {
        foreach (var (other, pool) in Pools)
        {
            if (other with { User = key.User } == key)
            {
                pool.Clear();
            }
        }
    }

    public static void ClearAll()
    {
        foreach (var pool in Pools.Values)
        {
            pool.Clear();
        }
    }

    /// <summary>Takes a connection at rest, or makes one, within the connect timeout.</summary>
    /// <exception cref="InvalidOperationException">All of them stay in use: what SqlClient throws.</exception>
    /// <param name="config">The settings, with the user who asks (<see cref="CurrentUser.Keep"/>).</param>
    public async ValueTask<PooledClient> Rent(bool async, SqlConfig config, CancellationToken cancellationToken)
    {
        var started = Stopwatch.GetTimestamp();
        var timeout = _config.ConnectTimeout > TimeSpan.Zero ? _config.ConnectTimeout : Timeout.InfiniteTimeSpan;
        var entered = async
            ? await _slots.WaitAsync(timeout, cancellationToken).ConfigureAwait(false)
            : _slots.Wait(timeout, cancellationToken);
        if (!entered)
        {
            throw new InvalidOperationException(
                "Timeout expired.  The timeout period elapsed prior to obtaining a connection from the pool.  This may have "
                + "occurred because all pooled connections were in use and max pool size was reached.");
        }

        try
        {
            while (TakeIdle() is { } idle)
            {
                if (IsUsable(idle) && idle.Client.IsAlive())
                {
                    return idle;
                }

                await idle.Client.Close(async).ConfigureAwait(false);
            }

            var generation = Volatile.Read(ref _generation);
            TimeSpan? left = null;
            if (_config.ConnectTimeout > TimeSpan.Zero)
            {
                left = _config.ConnectTimeout - Stopwatch.GetElapsedTime(started);
                left = left > TimeSpan.FromMilliseconds(1) ? left : TimeSpan.FromMilliseconds(1);
            }

            var client = await Client.Connect(async, config, _options, cancellationToken, left).ConfigureAwait(false);
            return new PooledClient(client, this, generation, Stopwatch.GetTimestamp());
        }
        catch
        {
            _slots.Release();
            throw;
        }
    }

    /// <summary>Takes a connection back, for somebody else if it is still good.</summary>
    public async ValueTask Return(bool async, PooledClient rented)
    {
        try
        {
            if (IsUsable(rented))
            {
                try
                {
                    await rented.Client.Recycle(async).ConfigureAwait(false);
                }
                catch (Exception e) when (e is SqlException or InvalidOperationException)
                {
                    // Whoever closes a connection is not interested.
                    rented.Client.Abort();
                }
            }

            var isKept = false;
            lock (_idle)
            {
                _lastUsed = Stopwatch.GetTimestamp();
                if (!_isRemoved && IsUsable(rented))
                {
                    _idle.Add(new Idle(rented, _lastUsed));
                    isKept = true;
                }
            }

            if (!isKept)
            {
                await rented.Client.Close(async).ConfigureAwait(false);
            }
        }
        finally
        {
            _slots.Release();
        }
    }

    /// <summary>Gives up a connection whose owner was collected without closing it.</summary>
    public void Abandon(PooledClient rented)
    {
        rented.Client.Abort();
        _slots.Release();
    }

    private void Clear()
    {
        Interlocked.Increment(ref _generation);
        List<Idle> idle;
        lock (_idle)
        {
            idle = [.. _idle];
            _idle.Clear();
        }

        idle.ForEach(connection => connection.Client.Client.Dispose());
    }

    private PooledClient? TakeIdle()
    {
        lock (_idle)
        {
            if (_idle.Count == 0)
            {
                return null;
            }

            var last = _idle[^1];
            _idle.RemoveAt(_idle.Count - 1);
            return last.Client;
        }
    }

    private bool IsUsable(PooledClient client) =>
        !client.Client.IsBroken
        && client.Generation == Volatile.Read(ref _generation)
        && (_config.ConnectionLifetime <= TimeSpan.Zero
            || Stopwatch.GetElapsedTime(client.Created) < _config.ConnectionLifetime);

    /// <summary>
    /// Closes the connections that nobody used for a while, but for the smallest size of the pool. A pool left with none is
    /// forgotten, with the secrets of its key: an access token makes a new pool each time it is renewed.
    /// </summary>
    internal void Prune(TimeSpan timeout)
    {
        var old = new List<Idle>();
        lock (_idle)
        {
            while (_idle.Count > _config.MinPoolSize && Stopwatch.GetElapsedTime(_idle[0].Since) > timeout)
            {
                old.Add(_idle[0]);
                _idle.RemoveAt(0);
            }

            // Whoever got the pool just before still gets a connection, which closes when it comes back.
            if (_idle.Count == 0
                && _slots.CurrentCount == _config.MaxPoolSize
                && Stopwatch.GetElapsedTime(_lastUsed) > timeout)
            {
                _isRemoved = true;
                Pools.TryRemove(KeyValuePair.Create(_key, this));
            }
        }

        old.ForEach(connection => connection.Client.Client.Dispose());
    }

    private static Timer CreatePruner()
    {
        using (ExecutionContext.SuppressFlow())
        {
            return new Timer(
                static _ =>
                {
                    foreach (var pool in Pools.Values)
                    {
                        pool.Prune(IdleTimeout);
                    }
                },
                null,
                PruneInterval,
                PruneInterval);
        }
    }
}

/// <summary>A connection of a pool, or of no pool.</summary>
/// <param name="Generation">Pools that are cleared only take back connections made since.</param>
internal sealed record PooledClient(Client Client, ConnectionPool? Pool, int Generation, long Created)
{
    public bool IsAlive() => Client.IsAlive();
}
