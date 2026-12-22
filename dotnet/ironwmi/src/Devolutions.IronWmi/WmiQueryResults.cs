using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

/// <summary>
/// The results of a query. Disposing it releases them on the server, whether or not they were all read. Not for concurrent
/// use.
/// </summary>
public sealed class WmiQueryResults : IAsyncDisposable
{
    private readonly WmiConnection _connection;
    private readonly ComObject _enumerator;
    private readonly ComObject? _smart;
    private readonly Enumeration _paging;
    private bool _isPageLost;

    private WmiQueryResults(WmiConnection connection, ComObject enumerator, ComObject? smart)
    {
        _connection = connection;
        _enumerator = enumerator;
        _smart = smart;
        _paging = smart is null ? new QueryEnumeration() : new SmartEnumeration();
    }

    /// <summary>Whether the last page was read.</summary>
    public bool IsDone => _paging.IsDone;

    /// <summary>Whether the server has the network-optimized enumerator, and it is in use.</summary>
    public bool IsSmart => _smart is not null;

    /// <summary>Takes over <paramref name="enumerator"/>.</summary>
    internal static async Task<WmiQueryResults> NewAsync(
        WmiConnection connection, ComObject enumerator, CancellationToken cancellationToken)
    {
        try
        {
            var smart = connection.Options.UseSmartEnumerator
                ? await SmartAsync(connection, enumerator, cancellationToken).ConfigureAwait(false)
                : null;
            return new WmiQueryResults(connection, enumerator, smart);
        }
        catch
        {
            await WmiConnection.ReleaseAsync(enumerator).ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>The network-optimized enumerator, or null when the server refuses it.</summary>
    private static async Task<ComObject?> SmartAsync(
        WmiConnection connection, ComObject enumerator, CancellationToken cancellationToken)
    {
        ComObject? fetch = null;
        try
        {
            fetch = await connection.QueryInterfaceAsync(enumerator, WmiId.IidWbemFetchSmartEnum, cancellationToken)
                .ConfigureAwait(false);
            return await connection.GetInterfaceAsync(fetch, SmartEnumeration.GetSmartEnum(), cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception e) when (e is WmiException or RpcException { Error: not RpcError.ConnectionClosed })
        {
            return null;
        }
        finally
        {
            await WmiConnection.ReleaseAsync(fetch).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// The next results, at most <see cref="WmiClientOptions.BatchSize"/>; none only at the end.
    /// </summary>
    /// <exception cref="TimeoutException">
    /// The server had none within <see cref="WmiClientOptions.RequestTimeout"/>, or did not answer.
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// An earlier call was canceled, not answered, or its answer could not be read: its results are lost, so run the query again.
    /// </exception>
    public async Task<IReadOnlyList<EncodingUnit>> NextPageAsync(CancellationToken cancellationToken = default)
    {
        if (_isPageLost)
        {
            throw new InvalidOperationException("some results are lost: run the query again");
        }

        if (IsDone)
        {
            return [];
        }

        Page page;
        try
        {
            page = await _connection.CallAsync(
                _smart ?? _enumerator,
                _paging.Next(_connection.ServerWait, _connection.Options.BatchSize),
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is OperationCanceledException or TimeoutException or WireFormatException)
        {
            _isPageLost = true;
            throw;
        }

        return page is { IsTimedOut: true, Objects: [] }
            ? throw new TimeoutException(
                $"the server had no result within {_connection.Options.RequestTimeout.TotalSeconds} s")
            : page.Objects;
    }

    /// <summary>The results from the current position on: instances, or the classes of a schema query.</summary>
    public async IAsyncEnumerable<EncodingUnit> ReadAllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        while (!IsDone)
        {
            foreach (var unit in await NextPageAsync(cancellationToken).ConfigureAwait(false))
            {
                yield return unit;
            }
        }
    }

    /// <summary>
    /// Goes back to the first result. Forward-only results refuse it (<see cref="WbemStatus.InvalidOperation"/>).
    /// </summary>
    public async Task ResetAsync(CancellationToken cancellationToken = default)
    {
        await _connection.CallAsync(_enumerator, EnumeratorOperation.Reset(), cancellationToken).ConfigureAwait(false);
        _paging.Restart();
    }

    /// <summary>Passes over results.</summary>
    /// <returns>Whether there were as many; otherwise all were passed over.</returns>
    /// <exception cref="TimeoutException">
    /// The server did not have as many within <see cref="WmiClientOptions.RequestTimeout"/>.
    /// </exception>
    public async Task<bool> SkipAsync(uint count, CancellationToken cancellationToken = default)
    {
        var status = await _connection.CallAsync(
            _enumerator, EnumeratorOperation.Skip(_connection.ServerWait, count), cancellationToken).ConfigureAwait(false);
        return status == WbemStatus.TimedOut
            ? throw new TimeoutException(
                $"the server did not have {count} results within {_connection.Options.RequestTimeout.TotalSeconds} s")
            : status == WbemStatus.NoError;
    }

    /// <summary>
    /// The same results at the same position, read on their own. Forward-only results refuse it.
    /// </summary>
    public async Task<WmiQueryResults> CloneAsync(CancellationToken cancellationToken = default) => await NewAsync(
        _connection,
        await _connection.GetInterfaceAsync(_enumerator, EnumeratorOperation.Clone(), cancellationToken)
            .ConfigureAwait(false),
        cancellationToken).ConfigureAwait(false);

    public async ValueTask DisposeAsync()
    {
        await WmiConnection.ReleaseAsync(_smart).ConfigureAwait(false);
        await WmiConnection.ReleaseAsync(_enumerator).ConfigureAwait(false);
    }
}
