using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WinRm;

namespace Devolutions.IronWmi;

/// <summary>What a <see cref="WmiQueryClient"/> goes through.</summary>
public enum WmiTransport
{
    WinRm,
    Dcom,
}

/// <summary>
/// Runs queries over WinRM or, when the server does not have it, over DCOM. The rows are the same by both. Its members can be
/// used at the same time.
/// </summary>
/// <remarks>
/// A query that selects some properties of a class with derived ones says which class each object is of over DCOM only:
/// <see cref="WmiRow.ClassName"/> is that of the query over WinRM.
/// </remarks>
public sealed class WmiQueryClient : IAsyncDisposable
{
    private readonly WinRmTransport? _winRm;
    private readonly WmiClientOptions _dcom;
    private readonly ConcurrentDictionary<string, WinRmClient> _winRmClients = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, WmiClient> _dcomClients = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _connecting = new(1);

    private WmiQueryClient(WinRmTransport? winRm, WmiClientOptions dcom) => (_winRm, _dcom) = (winRm, dcom);

    /// <summary>The transport that the server has: the same for all queries.</summary>
    public WmiTransport Transport => _winRm is null ? WmiTransport.Dcom : WmiTransport.WinRm;

    /// <summary>Connects over WinRM, then over DCOM if <paramref name="isUnavailable"/> says so.</summary>
    /// <param name="winRm">
    /// For WinRM. The current Windows user, if asked for here or for DCOM, is that of this thread, for all the connections.
    /// </param>
    /// <param name="dcom">For DCOM. Its namespace is that of the queries that name none, over WinRM too.</param>
    /// <param name="isUnavailable">
    /// Whether a failure over WinRM means to try DCOM; <see cref="IsUnavailable"/> by default. When DCOM fails too, only its
    /// failure is thrown: this is where to see that of WinRM.
    /// </param>
    /// <param name="cancellationToken">Gives up.</param>
    public static async Task<WmiQueryClient> ConnectAsync(
        WinRmOptions winRm,
        WmiClientOptions dcom,
        Func<Exception, bool>? isUnavailable = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(winRm);
        ArgumentNullException.ThrowIfNull(dcom);
        dcom = dcom.WithCapturedUser();
        var transport = new WinRmTransport(winRm with
        {
            SecurityContextFactory = winRm.SecurityContextFactory ?? SspiSecurityContextFactory.Instance,
        });
        try
        {
            await transport.ConnectAsync(cancellationToken).ConfigureAwait(false);
            return new WmiQueryClient(transport, dcom);
        }
        catch (Exception e)
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            if (cancellationToken.IsCancellationRequested || !(isUnavailable ?? IsUnavailable)(e))
            {
                throw;
            }
        }

        var client = new WmiQueryClient(null, dcom);
        try
        {
            await client.GetDcomAsync(dcom.Namespace, cancellationToken).ConfigureAwait(false);
            return client;
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Whether the server has no WinRM: it cannot be reached there, drops the connection, does not offer the authentication, or
    /// something else answers. A refused password or certificate is not: another try could lock the account, or hide an attack.
    /// </summary>
    public static bool IsUnavailable(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        return exception is WinRmException e
            ? e.Error is WinRmError.AuthenticationNotOffered or WinRmError.HttpStatus or WinRmError.Protocol
                && e.StatusCode is not (401 or 403)
            : WmiError.HResultOf(exception) is WmiError.ServerUnavailable or WmiError.CallFailed or WmiError.Timeout;
    }

    /// <summary>The objects that a WQL query gives, read a response at a time.</summary>
    /// <param name="wql">The query.</param>
    /// <param name="ns">The namespace, such as <c>root\cimv2</c>; that of the options of DCOM by default.</param>
    /// <param name="cancellationToken">Ends the query.</param>
    public async IAsyncEnumerable<WmiRow> QueryAsync(
        string wql, string? ns = null, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ns = (ns ?? _dcom.Namespace).Replace('/', '\\');
        var rows = _winRm is { } transport
            ? _winRmClients.GetOrAdd(ns, n => new WinRmClient(transport, n)).QueryRowsAsync(wql, cancellationToken)
            : (await GetDcomAsync(ns, cancellationToken).ConfigureAwait(false)).QueryRowsAsync(wql, cancellationToken);
        await foreach (var row in rows.ConfigureAwait(false))
        {
            yield return row;
        }
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var client in _dcomClients.Values)
        {
            await client.DisposeAsync().ConfigureAwait(false);
        }

        if (_winRm is not null)
        {
            await _winRm.DisposeAsync().ConfigureAwait(false);
        }

        _connecting.Dispose();
    }

    private async Task<WmiClient> GetDcomAsync(string ns, CancellationToken cancellationToken)
    {
        await _connecting.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!_dcomClients.TryGetValue(ns, out var client))
            {
                client = await WmiClient.ConnectAsync(_dcom with { Namespace = ns }, cancellationToken).ConfigureAwait(false);
                _dcomClients.Add(ns, client);
            }

            return client;
        }
        finally
        {
            _connecting.Release();
        }
    }
}
