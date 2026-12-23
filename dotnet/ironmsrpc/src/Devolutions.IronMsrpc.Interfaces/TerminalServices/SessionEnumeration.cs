using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.TerminalServices.LocalSessionManager;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>
/// An enumeration of sessions on the server, from <see cref="TerminalServicesClient.OpenEnumerationAsync"/>. Its
/// filters add up, and come before the results. It is closed when it is disposed of.
/// </summary>
public sealed class SessionEnumeration : IAsyncDisposable
{
    private readonly RpcClient _rpc;
    private readonly ContextHandle _handle;
    private bool _isClosed;

    internal SessionEnumeration(RpcClient rpc, ContextHandle handle)
    {
        _rpc = rpc;
        _handle = handle;
    }

    /// <summary>Keeps the sessions in a state, or those in another one with <paramref name="invert"/>.</summary>
    /// <remarks>
    /// An enumeration of Windows Server 2025 has no listeners, and a filter for <see cref="SessionState.Listen"/>
    /// changes nothing there, inverted or not.
    /// </remarks>
    public Task FilterByStateAsync(
        SessionState state, bool invert = false, CancellationToken cancellationToken = default) =>
        ActAsync(FilterByState, (_handle, (int)state, invert), cancellationToken);

    /// <summary>Keeps the sessions of the user who calls.</summary>
    public Task FilterByCallersNameAsync(CancellationToken cancellationToken = default) =>
        ActAsync(FilterByCallersName, _handle, cancellationToken);

    /// <summary>Keeps the sessions of a type, one of <see cref="SessionTypeIds"/>.</summary>
    public Task FilterBySessionTypeAsync(Guid typeId, CancellationToken cancellationToken = default) =>
        ActAsync(FilterBySessionType, (_handle, typeId), cancellationToken);

    /// <summary>Applies the filters of another enumeration to this one, on the same connection.</summary>
    public Task AddFilterAsync(SessionEnumeration filter, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(filter);
        return ActAsync(EnumAddFilter, (_handle, filter._handle), cancellationToken);
    }

    /// <summary>The sessions, at level 1 or 2 (<see cref="Session.Level"/>).</summary>
    public async Task<IReadOnlyList<Session>> GetSessionsAsync(
        uint level = 2, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_isClosed, this);
        var (sessions, count, status) = await _rpc.CallAsync(GetEnumResult, (_handle, level), cancellationToken)
            .ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(GetEnumResult.Name, status);
        sessions ??= [];
        return sessions.Length == count
            ? sessions
            : throw new WireFormatException($"a count of {count} for {sessions.Length} sessions");
    }

    /// <summary>
    /// The sessions, at level 1 to 3 (<see cref="Session.Level"/>). A server that does not know the level answers
    /// with the highest one that it knows.
    /// </summary>
    public async Task<IReadOnlyList<Session>> GetSessionsExAsync(
        uint level = 3, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_isClosed, this);
        var (sessions, status) = await _rpc.CallAsync(GetEnumResultEx, (_handle, level), cancellationToken)
            .ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(GetEnumResultEx.Name, status);
        return sessions ?? [];
    }

    public async ValueTask DisposeAsync()
    {
        if (!_isClosed)
        {
            _isClosed = true;
            await _rpc.CloseAsync(CloseEnum, _handle).ConfigureAwait(false);
        }
    }

    private async Task ActAsync<TRequest>(
        RpcOperation<TRequest, uint> operation, TRequest request, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_isClosed, this);
        TerminalServicesTypes.ThrowIfFailed(
            operation.Name, await _rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false));
    }
}
