using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi;

/// <summary>What a <see cref="WmiQueryClient"/> goes through.</summary>
public enum WmiTransport
{
    WinRm,
    Dcom,
}

/// <summary>
/// Queries, method calls and changes over WinRM or, when the server does not have it, over DCOM. The rows are the same by both.
/// Its members can be used at the same time.
/// </summary>
/// <remarks>
/// A path is <c>Win32_Service.Name="W32Time"</c>, or <c>root\other:Class.Key="value"</c> for an object of another namespace than
/// that of the options of DCOM; a server in it is left out. <see cref="WmiRow.Path"/> and <see cref="WmiRow.GetReference"/> give
/// such paths, and the calls take a row that has a path in the place of it.
/// </remarks>
public sealed class WmiQueryClient : IAsyncDisposable
{
    private readonly WinRmTransport? _winRm;
    private readonly WmiClientOptions _dcom;
    private readonly ConcurrentDictionary<string, WinRmClient> _winRmClients = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, WmiClient> _dcomClients = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _connecting = new(1);
    private readonly CancellationTokenSource _disposal = new();
    private bool _isDisposed;

    /// <summary>The client that has the connections, when it is not this one.</summary>
    private readonly WmiQueryClient? _owner;
    private readonly WbemContext? _context;

    private WmiQueryClient(WinRmTransport? winRm, WmiClientOptions dcom) =>
        (_winRm, _dcom, _context) = (winRm, dcom, dcom.Context);

    private WmiQueryClient(WmiQueryClient other, WbemContext? context)
        : this(other._winRm, other._dcom) => (_owner, _context) = (other._owner ?? other, context);

    /// <summary>The transport that the server has: the same for all queries.</summary>
    public WmiTransport Transport => _winRm is null ? WmiTransport.Dcom : WmiTransport.WinRm;

    /// <summary>
    /// <see cref="WinRmClient.MaxEnvelopeSize"/>, for the namespaces that no call used yet. The server has a limit of its own, by
    /// default the same: <c>MaxEnvelopeSizekb</c> in the configuration of WinRM.
    /// </summary>
    public uint MaxEnvelopeSize { get; set; } = 512_000;

    /// <summary>Connects over WinRM, then over DCOM if <paramref name="isUnavailable"/> says so.</summary>
    /// <param name="winRm">
    /// For WinRM. The current Windows user, if asked for here or for DCOM, is that of this thread, for all the connections.
    /// </param>
    /// <param name="dcom">
    /// For DCOM. Its namespace is that of the queries that name none, and its context that of the calls, over WinRM too.
    /// </param>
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
                && e.StatusCode is not (401 or 403 or 407)
            : WmiError.HResultOf(exception) is WmiError.ServerUnavailable or WmiError.CallFailed or WmiError.Timeout;
    }

    /// <summary>The objects that a WQL query gives, read a response at a time.</summary>
    /// <param name="wql">The query.</param>
    /// <param name="ns">The namespace, such as <c>root\cimv2</c>; that of the options of DCOM by default.</param>
    /// <param name="cancellationToken">Ends the query.</param>
    public async IAsyncEnumerable<WmiRow> QueryAsync(
        string wql, string? ns = null, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var (winRm, dcom) = await ClientAsync(ns, cancellationToken).ConfigureAwait(false);
        var rows = winRm?.QueryRowsAsync(wql, cancellationToken) ?? dcom!.QueryRowsAsync(wql, cancellationToken);
        await foreach (var row in rows.ConfigureAwait(false))
        {
            yield return row;
        }
    }

    /// <summary>The objects associated with the one at a path.</summary>
    /// <param name="path">The path.</param>
    /// <param name="filter">Which ones; all by default.</param>
    /// <param name="cancellationToken">Ends the query.</param>
    /// <exception cref="ArgumentException">A condition of the filter is not a name.</exception>
    public IAsyncEnumerable<WmiRow> AssociatorsAsync(
        string path, AssociationFilter? filter = null, CancellationToken cancellationToken = default) =>
        AssociatedAsync(AssociationKind.Associators, path, filter, cancellationToken);

    /// <summary>The associations that refer to the object at a path.</summary>
    /// <param name="path">The path.</param>
    /// <param name="filter">Which ones, by <c>ResultClass</c> and <c>Role</c>; all by default.</param>
    /// <param name="cancellationToken">Ends the query.</param>
    /// <exception cref="ArgumentException">A condition of the filter is not a name.</exception>
    public IAsyncEnumerable<WmiRow> ReferencesAsync(
        string path, AssociationFilter? filter = null, CancellationToken cancellationToken = default) =>
        AssociatedAsync(AssociationKind.References, path, filter, cancellationToken);

    /// <summary>The objects associated with one got earlier.</summary>
    /// <param name="row">The object.</param>
    /// <param name="filter">Which ones; all by default.</param>
    /// <param name="cancellationToken">Ends the query.</param>
    /// <exception cref="ArgumentException">The row has no path, or a condition of the filter is not a name.</exception>
    public IAsyncEnumerable<WmiRow> AssociatorsAsync(
        WmiRow row, AssociationFilter? filter = null, CancellationToken cancellationToken = default) =>
        AssociatorsAsync(PathOf(row), filter, cancellationToken);

    /// <summary>The associations that refer to an object got earlier.</summary>
    /// <param name="row">The object.</param>
    /// <param name="filter">Which ones, by <c>ResultClass</c> and <c>Role</c>; all by default.</param>
    /// <param name="cancellationToken">Ends the query.</param>
    /// <exception cref="ArgumentException">The row has no path, or a condition of the filter is not a name.</exception>
    public IAsyncEnumerable<WmiRow> ReferencesAsync(
        WmiRow row, AssociationFilter? filter = null, CancellationToken cancellationToken = default) =>
        ReferencesAsync(PathOf(row), filter, cancellationToken);

    /// <summary>An object got earlier, as it is now, with all its properties.</summary>
    /// <exception cref="ArgumentException">The row has no path.</exception>
    public Task<WmiRow> GetAsync(WmiRow row, CancellationToken cancellationToken = default) =>
        GetAsync(PathOf(row), cancellationToken);

    /// <summary>Calls a method of an object got earlier: see the overload that takes a path.</summary>
    /// <exception cref="ArgumentException">
    /// The row has no path; the class no such method, the method no such parameter, or the parameter another type.
    /// </exception>
    public Task<WmiRow> InvokeAsync(
        WmiRow row,
        string method,
        IReadOnlyList<(string Name, object? Value)>? arguments = null,
        CancellationToken cancellationToken = default) => InvokeAsync(PathOf(row), method, arguments, cancellationToken);

    /// <summary>Gives properties of an object got earlier new values, which the row does not get.</summary>
    /// <exception cref="ArgumentException">
    /// The row has no path; the class no such property, or it has another type.
    /// </exception>
    public Task UpdateAsync(
        WmiRow row,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default) => UpdateAsync(PathOf(row), properties, cancellationToken);

    /// <summary>Deletes an object got earlier.</summary>
    /// <exception cref="ArgumentException">The row has no path.</exception>
    public Task DeleteAsync(WmiRow row, CancellationToken cancellationToken = default) =>
        DeleteAsync(PathOf(row), cancellationToken);

    /// <inheritdoc cref="WmiClient.GetRowAsync"/>
    public async Task<WmiRow> GetAsync(string path, CancellationToken cancellationToken = default)
    {
        var (winRm, dcom) = await ClientOfAsync(path, cancellationToken).ConfigureAwait(false);
        return await (winRm?.GetRowAsync(path, cancellationToken) ?? dcom!.GetRowAsync(path, cancellationToken))
            .ConfigureAwait(false);
    }

    /// <inheritdoc cref="WmiClient.InvokeRowAsync"/>
    public async Task<WmiRow> InvokeAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, object? Value)>? arguments = null,
        CancellationToken cancellationToken = default)
    {
        var (winRm, dcom) = await ClientOfAsync(path, cancellationToken).ConfigureAwait(false);
        return await (winRm?.InvokeRowAsync(path, method, arguments, cancellationToken)
            ?? dcom!.InvokeRowAsync(path, method, arguments, cancellationToken)).ConfigureAwait(false);
    }

    /// <inheritdoc cref="WmiClient.CreateRowAsync"/>
    public async Task<string> CreateAsync(
        string className,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        var (winRm, dcom) = await ClientOfAsync(className, cancellationToken).ConfigureAwait(false);
        return await (winRm?.CreateRowAsync(className, properties, cancellationToken)
            ?? dcom!.CreateRowAsync(className, properties, cancellationToken)).ConfigureAwait(false);
    }

    /// <inheritdoc cref="WmiClient.UpdateRowAsync"/>
    public async Task UpdateAsync(
        string path,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        var (winRm, dcom) = await ClientOfAsync(path, cancellationToken).ConfigureAwait(false);
        await (winRm?.UpdateRowAsync(path, properties, cancellationToken)
            ?? dcom!.UpdateRowAsync(path, properties, cancellationToken)).ConfigureAwait(false);
    }

    /// <inheritdoc cref="WmiClient.ToCimXmlAsync(string, IReadOnlyList{ValueTuple{string, object}}, CancellationToken)"/>
    public async Task<string> ToCimXmlAsync(
        string className,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        var (winRm, dcom) = await ClientOfAsync(className, cancellationToken).ConfigureAwait(false);
        return await (winRm?.ToCimXmlAsync(className, properties, cancellationToken)
            ?? dcom!.ToCimXmlAsync(className, properties, cancellationToken)).ConfigureAwait(false);
    }

    /// <inheritdoc cref="WmiClient.ToCimXmlAsync(WmiRow, IReadOnlyList{ValueTuple{string, object}}, CancellationToken)"/>
    public async Task<string> ToCimXmlAsync(
        WmiRow row,
        IReadOnlyList<(string Name, object? Value)>? changes = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(row);
        var (winRm, dcom) = await ClientAsync(row.Namespace, cancellationToken).ConfigureAwait(false);
        return await (winRm?.ToCimXmlAsync(row, changes, cancellationToken)
            ?? dcom!.ToCimXmlAsync(row, changes, cancellationToken)).ConfigureAwait(false);
    }

    /// <summary>Deletes the object at a path.</summary>
    /// <exception cref="ArgumentException">The path is that of a class, or not valid.</exception>
    public async Task DeleteAsync(string path, CancellationToken cancellationToken = default)
    {
        var (winRm, dcom) = await ClientOfAsync(path, cancellationToken).ConfigureAwait(false);
        await (winRm?.DeleteRowAsync(path, cancellationToken) ?? dcom!.DeleteRowAsync(path, cancellationToken))
            .ConfigureAwait(false);
    }

    /// <summary>
    /// This client with a WMI context, or none: for one call, say, whose provider takes options. It shares this client's
    /// connections, and ends with it: it need not be disposed.
    /// </summary>
    public WmiQueryClient WithContext(WbemContext? context) => new(this, context);

    /// <summary>
    /// This client in one namespace, such as <c>root\virtualization\v2</c>: for <see cref="WmiJobs"/>, for instance. It shares
    /// this client's connections, and ends with it.
    /// </summary>
    public IWmiRowClient InNamespace(string ns)
    {
        ArgumentNullException.ThrowIfNull(ns);
        return new Rows(this, ns);
    }

    private sealed class Rows(WmiQueryClient client, string ns) : IWmiRowClient, IWmiEventBatches
    {
        public IAsyncEnumerable<WmiRow> QueryRowsAsync(string wql, CancellationToken cancellationToken) =>
            client.QueryAsync(wql, ns, cancellationToken);

        public Task<WmiRow> GetRowAsync(string path, CancellationToken cancellationToken) =>
            client.GetAsync(Full(path), cancellationToken);

        public Task<WmiRow> InvokeRowAsync(
            string path,
            string method,
            IReadOnlyList<(string Name, object? Value)>? arguments,
            CancellationToken cancellationToken) => client.InvokeAsync(Full(path), method, arguments, cancellationToken);

        public Task<string> ToCimXmlAsync(
            WmiRow row, IReadOnlyList<(string Name, object? Value)>? changes, CancellationToken cancellationToken) =>
            client.ToCimXmlAsync(row, changes, cancellationToken);

        public async Task<CimValue> NewObjectAsync(
            string className, IReadOnlyList<(string Name, object? Value)> properties, CancellationToken cancellationToken)
        {
            var (winRm, dcom) = await client.ClientAsync(ns, cancellationToken).ConfigureAwait(false);
            return await (winRm?.NewObjectAsync(className, properties, cancellationToken)
                ?? dcom!.NewObjectAsync(className, properties, cancellationToken)).ConfigureAwait(false);
        }

        public Task<string> CreateRowAsync(
            string className, IReadOnlyList<(string Name, object? Value)> properties, CancellationToken cancellationToken) =>
            client.CreateAsync(Full(className), properties, cancellationToken);

        public Task UpdateRowAsync(
            string path, IReadOnlyList<(string Name, object? Value)> properties, CancellationToken cancellationToken) =>
            client.UpdateAsync(Full(path), properties, cancellationToken);

        public Task DeleteRowAsync(string path, CancellationToken cancellationToken) =>
            client.DeleteAsync(Full(path), cancellationToken);

        public async IAsyncEnumerable<WmiRow> WatchRowsAsync(
            string wql, [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            var (winRm, dcom) = await client.ClientAsync(ns, cancellationToken).ConfigureAwait(false);
            var rows = winRm?.WatchRowsAsync(wql, cancellationToken) ?? dcom!.WatchRowsAsync(wql, cancellationToken);
            await foreach (var row in rows.ConfigureAwait(false))
            {
                yield return row;
            }
        }

        public async IAsyncEnumerable<IReadOnlyList<WmiRow>> WatchBatchesAsync(
            string wql, [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            var (winRm, dcom) = await client.ClientAsync(ns, cancellationToken).ConfigureAwait(false);
            IWmiEventBatches batches = winRm is null ? dcom! : winRm;
            await foreach (var batch in batches.WatchBatchesAsync(wql, cancellationToken).ConfigureAwait(false))
            {
                yield return batch;
            }
        }

        private string Full(string path) => PathParts.Parse(path) is { Namespace: null } ? $"{ns}:{path}" : path;
    }

    public async ValueTask DisposeAsync()
    {
        if (_owner is not null)
        {
            return;
        }

        WmiClient[] clients;
        lock (_dcomClients)
        {
            if (_isDisposed)
            {
                return;
            }

            _isDisposed = true;
            clients = [.. _dcomClients.Values];
            _dcomClients.Clear();
        }

        await _disposal.CancelAsync().ConfigureAwait(false);
        foreach (var client in clients)
        {
            await client.DisposeAsync().ConfigureAwait(false);
        }

        if (_winRm is not null)
        {
            await _winRm.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async IAsyncEnumerable<WmiRow> AssociatedAsync(
        AssociationKind kind,
        string path,
        AssociationFilter? filter,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var ns = PathParts.Parse(path)?.Namespace;
        path = PathParts.Relative(path);
        var wql = AssociationQuery.Create(kind, ns is null ? path : $"{ns}:{path}", filter);
        await foreach (var row in QueryAsync(wql, ns, cancellationToken).ConfigureAwait(false))
        {
            yield return row;
        }
    }

    private static string PathOf(WmiRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        return row.Path ?? throw new ArgumentException("the object has no path", nameof(row));
    }

    private Task<(WinRmClient? WinRm, WmiClient? Dcom)> ClientOfAsync(string path, CancellationToken cancellationToken) =>
        ClientAsync(PathParts.Parse(path)?.Namespace, cancellationToken);

    /// <summary>The client of a namespace, one of the two: that of the options of DCOM by default.</summary>
    private async Task<(WinRmClient? WinRm, WmiClient? Dcom)> ClientAsync(string? ns, CancellationToken cancellationToken)
    {
        ns = (ns ?? _dcom.Namespace).Replace('/', '\\');
        var owner = _owner ?? this;
        if (_winRm is { } transport)
        {
            var winRm = owner._winRmClients.GetOrAdd(
                ns, n => new WinRmClient(transport, n) { MaxEnvelopeSize = owner.MaxEnvelopeSize });
            return (_context is null ? winRm : winRm.WithContext(_context), null);
        }

        var dcom = await owner.GetDcomAsync(ns, cancellationToken).ConfigureAwait(false);
        return (null, ReferenceEquals(_context, dcom.Context) ? dcom : dcom.WithContext(_context));
    }

    private async Task<WmiClient> GetDcomAsync(string ns, CancellationToken cancellationToken)
    {
        if (Connected() is { } connected)
        {
            return connected;
        }

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposal.Token);
        try
        {
            await _connecting.WaitAsync(linked.Token).ConfigureAwait(false);
            try
            {
                if (Connected() is { } other)
                {
                    return other;
                }

                var client = await WmiClient.ConnectAsync(_dcom with { Namespace = ns }, linked.Token).ConfigureAwait(false);
                lock (_dcomClients)
                {
                    if (!_isDisposed)
                    {
                        _dcomClients.Add(ns, client);
                        return client;
                    }
                }

                await client.DisposeAsync().ConfigureAwait(false);
                throw new ObjectDisposedException(nameof(WmiQueryClient));
            }
            finally
            {
                _connecting.Release();
            }
        }
        catch (OperationCanceledException) when (_disposal.IsCancellationRequested)
        {
            throw new ObjectDisposedException(nameof(WmiQueryClient));
        }

        WmiClient? Connected()
        {
            lock (_dcomClients)
            {
                ObjectDisposedException.ThrowIf(_isDisposed, this);
                return _dcomClients.GetValueOrDefault(ns);
            }
        }
    }
}
