using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

/// <summary>
/// Objects and enumerations that are read again together ([MS-WMI] 3.2.4.5). Those that the server refreshes, such as the
/// <c>Win32_PerfRawData_*</c> classes of Windows, come with one call; the client reads the others one by one. Not for
/// concurrent use.
/// </summary>
public sealed class WmiRefresher : IAsyncDisposable
{
    private readonly WmiClient _client;
    private readonly WmiConnection _connection;
    private readonly ComObject _refreshing;
    private readonly RefresherState _state;
    private ComObject? _remote;

    internal WmiRefresher(WmiClient client, WmiConnection connection, ComObject refreshing, RefresherId id)
    {
        _client = client;
        _connection = connection;
        _refreshing = refreshing;
        _state = new RefresherState(id);
    }

    /// <summary>What it reads.</summary>
    public IReadOnlyList<RefreshEntry> Entries => _state.Entries;

    /// <summary>Adds the instance at a path.</summary>
    public Task<RefreshEntry> AddAsync(string path, CancellationToken cancellationToken = default) =>
        AddAsync(new RefreshItem.Object(path), cancellationToken);

    /// <summary>Adds all the instances of a class.</summary>
    public Task<RefreshEntry> AddEnumerationAsync(string className, CancellationToken cancellationToken = default) =>
        AddAsync(new RefreshItem.Enumeration(className), cancellationToken);

    public async Task<RefreshEntry> AddAsync(RefreshItem item, CancellationToken cancellationToken = default)
    {
        var (entry, refresher) = await _connection.CallAsync(
            _refreshing, _state.Add(item, _client.Context), cancellationToken).ConfigureAwait(false);
        if (refresher is not null)
        {
            await SetRemoteAsync(refresher, cancellationToken).ConfigureAwait(false);
        }

        return entry;
    }

    /// <summary>The current instances of the entries, in their order.</summary>
    public async Task<IReadOnlyList<Refreshed>> RefreshAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<Refreshed> remote = _state.Entries.Any(e => e.IsRemote)
            ? await _connection.CallAsync(Remote(), _state.Refresh(), cancellationToken).ConfigureAwait(false)
            : [];
        var refreshed = new List<Refreshed>();
        foreach (var entry in _state.Entries)
        {
            if (!entry.IsRemote)
            {
                refreshed.Add(new Refreshed(
                    entry.Id, await ReadAsync(entry, cancellationToken).ConfigureAwait(false)));
            }
            else if (remote.FirstOrDefault(r => r.Id == entry.Id) is { } values)
            {
                refreshed.Add(values);
            }
        }

        return refreshed;
    }

    private async Task<IReadOnlyList<InstanceType>> ReadAsync(RefreshEntry entry, CancellationToken cancellationToken)
    {
        if (entry.IsEnumeration)
        {
            var instances = new List<InstanceType>();
            await foreach (var instance in _client.EnumerateAsync(entry.Path!, true, cancellationToken).ConfigureAwait(false))
            {
                instances.Add(instance);
            }

            return instances;
        }

        try
        {
            return [await _client.GetAsync(entry.Path!, cancellationToken).ConfigureAwait(false)];
        }
        catch (WmiException e) when (e.Status == WbemStatus.NotFound)
        {
            return [];
        }
    }

    /// <summary>Removes an entry, given its <see cref="RefreshEntry.Id"/>.</summary>
    public async Task RemoveAsync(int id, CancellationToken cancellationToken = default)
    {
        if (_state.Remove(id) is { } stop)
        {
            await _connection.CallAsync(Remote(), stop, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Finds the server's side of the refresher again and, if the server lost it, adds the entries back. It returns those that
    /// the server refused, with why; they are removed.
    /// </summary>
    public async Task<IReadOnlyList<(int Id, WbemStatus Status)>> ReconnectAsync(
        CancellationToken cancellationToken = default)
    {
        var (refresher, isNew) = await _connection.CallAsync(
            _refreshing, _state.GetRemoteRefresher(), cancellationToken).ConfigureAwait(false);
        await SetRemoteAsync(refresher, cancellationToken).ConfigureAwait(false);
        return isNew
            ? await _connection.CallAsync(_refreshing, _state.Reconnect(), cancellationToken).ConfigureAwait(false)
            : [];
    }

    private async Task SetRemoteAsync(ObjRef refresher, CancellationToken cancellationToken)
    {
        var earlier = _remote;
        _remote = await _connection.UnmarshalAsync(_refreshing, refresher, cancellationToken).ConfigureAwait(false);
        await WmiConnection.ReleaseAsync(earlier).ConfigureAwait(false);
    }

    private ComObject Remote() =>
        _remote ?? throw new InvalidOperationException("the server has no refresher: call ReconnectAsync");

    public async ValueTask DisposeAsync()
    {
        await WmiConnection.ReleaseAsync(_remote).ConfigureAwait(false);
        await WmiConnection.ReleaseAsync(_refreshing).ConfigureAwait(false);
    }
}
