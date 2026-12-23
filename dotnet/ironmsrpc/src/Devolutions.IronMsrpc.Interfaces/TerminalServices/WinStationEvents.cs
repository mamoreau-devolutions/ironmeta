using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>
/// Waits for events of the WinStations of a server, from <see cref="WinStationClient.OpenEventsAsync"/>.
/// </summary>
/// <remarks>
/// A wait is a call that the server answers when something happened, without a timeout, and a server may run the
/// calls of one connection one after the other. Give the waits a connection of their own. A wait that is canceled
/// stops here at once, but goes on at the server until <see cref="ClearAsync"/>, which that server may not run either
/// before the wait ends: close the connection then. There is one wait at a time for this handle; the server refuses
/// another one.
/// </remarks>
public sealed class WinStationEvents : IAsyncDisposable
{
    private readonly WinStationClient _client;
    private readonly ContextHandle _server;
    private bool _isClosed;

    internal WinStationEvents(WinStationClient client, ContextHandle server)
    {
        _client = client;
        _server = server;
    }

    /// <summary>
    /// Waits for one of the events, for as long as it takes: only the token ends the wait. The connection is busy
    /// meanwhile: see the remarks of the class.
    /// </summary>
    /// <returns>Those that happened.</returns>
    public async Task<SystemEvents> WaitAsync(
        SystemEvents events = SystemEvents.All, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_isClosed, this);
        var (status, happened, isOk) = await _client.Rpc
            .CallAsync(WinStation.WaitSystemEvent, (_server, (uint)events), cancellationToken).ConfigureAwait(false);
        WinStationClient.Check(WinStation.WaitSystemEvent.Name, status, isOk);
        return (SystemEvents)happened;
    }

    /// <summary>Ends the wait at the server, and what it remembers for the next one.</summary>
    public Task ClearAsync(CancellationToken cancellationToken = default) =>
        WaitAsync(SystemEvents.None, cancellationToken);

    /// <summary>
    /// Closes the handle, which ends its wait. After a wait that was canceled this gives up after 10 seconds, if the
    /// server does not answer.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (!_isClosed)
        {
            _isClosed = true;
            await _client.CloseServerAsync(_server).ConfigureAwait(false);
        }
    }
}
