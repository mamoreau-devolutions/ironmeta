using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap;

/// <summary>A search with its references followed.</summary>
/// <param name="Entries">
/// Entries from every server, in the order they arrived. When an alternative fails halfway and the next one succeeds,
/// only those of the latter.
/// </param>
/// <param name="Response">The final result of the first search, or null when it was a referral.</param>
/// <param name="Followed">The URLs followed successfully.</param>
/// <param name="Failed">References that could not be followed: alternative URLs, and the last error.</param>
public sealed record FollowedSearch(
    IReadOnlyList<SearchResultEntry> Entries,
    LdapResponse? Response,
    IReadOnlyList<string> Followed,
    IReadOnlyList<(IReadOnlyList<string> Uris, Exception Error)> Failed);

/// <summary>
/// Follows referrals and continuation references (RFC 4511 sections 4.1.10 and 4.5.3), with a hop limit and a
/// connection per server. The client never follows them on its own. In one search, no server searches the same base
/// twice, however its URLs are written: servers can refer to each other.
/// </summary>
/// <remarks>
/// Connections have the options of the template, its authentication and TLS options included. The <c>ldaps</c> scheme
/// gives LDAPS; <c>ldap</c> keeps the mode of the template, StartTLS when that is LDAPS, so that following never drops
/// TLS. An explicit service principal name in the template applies to every server.
/// </remarks>
public sealed class ReferralFollower : IAsyncDisposable
{
    private readonly LdapClientOptions _template;
    private readonly Dictionary<Target, Slot> _slots = [];

    /// <summary>Ends the connections being opened. Not disposed: they may still look at it.</summary>
    private readonly CancellationTokenSource _closing = new();
    private volatile bool _isDisposed;

    /// <param name="template">
    /// The options of the connections. Its server is the one of the URLs that name none.
    /// </param>
    public ReferralFollower(LdapClientOptions template)
    {
        ArgumentNullException.ThrowIfNull(template);
        _template = template;
    }

    /// <summary>How far from the first server to go.</summary>
    public int HopLimit { get; init; } = 5;

    /// <summary>
    /// Gives the address to connect to for the host and port of a URL (split DNS, test labs). The server must still
    /// prove that it is the host of the URL.
    /// </summary>
    public Func<string, int, (string Host, int Port)>? AddressMap { get; init; }

    /// <summary>
    /// Completes the options of each new connection: credentials for this server, a connector with a token for it. The
    /// URL comes from a server: this can also refuse it, with an exception, so that no credentials go there.
    /// </summary>
    public Func<LdapUrl, LdapClientOptions, CancellationToken, ValueTask<LdapClientOptions>>? Configure { get; init; }

    /// <summary>
    /// Finds a domain controller when the host of a URL is a domain, as in the referrals of Active Directory: its
    /// certificate and its Kerberos service have the controller's name, not always the domain's. Null to connect to the
    /// host as it is.
    /// </summary>
    public DomainControllerLocator? Locator { get; init; }

    /// <summary>The options of a connection to the server of a URL, before <see cref="Configure"/>.</summary>
    public LdapClientOptions OptionsFor(LdapUrl url)
    {
        ArgumentNullException.ThrowIfNull(url);
        var (host, port, tls) = ServerOf(url);
        var options = _template with { Tls = tls };
        if (url.Host is not null)
        {
            var (address, mappedPort) = AddressMap?.Invoke(host, port) ?? (host, port);
            return options with { ServerName = host, Host = address, Port = mappedPort };
        }

        return options.Tls == _template.Tls ? options : options with { Port = url.Port };
    }

    /// <summary>The server that a URL names, or that of the template: before <see cref="AddressMap"/>.</summary>
    private (string Host, int Port, LdapTlsMode Tls) ServerOf(LdapUrl url)
    {
        var tls = (url.IsSecure, _template.Tls) switch
        {
            (true, _) => LdapTlsMode.Ldaps,
            (false, LdapTlsMode.Ldaps) => LdapTlsMode.StartTls,
            (false, var mode) => mode,
        };
        var isTemplate = url.Host is null && tls == _template.Tls;
        var port = url.Port ?? (_template with { Tls = tls, Port = isTemplate ? _template.Port : null }).PortOrDefault;
        return (url.Host ?? _template.ServerName, port, tls);
    }

    /// <summary>What a URL searches. One that cannot be followed is only the same as itself.</summary>
    private Visit VisitOf(string uri, SearchRequest original)
    {
        try
        {
            var url = LdapUrl.Parse(uri);
            if (url.CriticalExtension is null)
            {
                var (host, port, _) = ServerOf(url);
                return new Visit(host, port, url.ContinueSearch(original));
            }
        }
        catch (LdapUrlException)
        {
            // Following it says why.
        }

        return new Visit(uri, 0, "", default, "");
    }

    /// <summary>
    /// A connection to the server of a URL, opened once and reused. It belongs to this object. On Windows, each logon
    /// session has its own: an application can impersonate several users. So has a user whom the thread may only identify.
    /// </summary>
    public async Task<LdapClient> ConnectAsync(LdapUrl url, CancellationToken cancellationToken = default)
    {
        using var user = CurrentUser.Capture();
        return await ConnectAsync(url, new Caller(user, CurrentUser.IsOnlyIdentified()), cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task<LdapClient> ConnectAsync(LdapUrl url, Caller caller, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(url);
        if (url.CriticalExtension is { } extension)
        {
            throw new NotSupportedException($"the URL has the critical extension \"{extension.Name}\"");
        }

        var options = OptionsFor(url);

        // Two servers can map to one address, and what authenticates the first says nothing of the second. A connection of
        // the current Windows user is not for another that the application impersonates.
        var target = new Target(
            options.ServerName.ToUpperInvariant(),
            (options.Host ?? options.ServerName).ToUpperInvariant(),
            options.PortOrDefault,
            options.Tls,
            caller);
        Slot? slot;
        lock (_slots)
        {
            if (!_slots.TryGetValue(target, out slot))
            {
                _slots.Add(target, slot = new Slot());
            }
        }

        await slot.Connecting.WaitAsync(cancellationToken).ConfigureAwait(false);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _closing.Token);
        try
        {
            // What would close a connection opened now has run.
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            if (slot.Client is { } client)
            {
                if (!client.IsClosed)
                {
                    return client;
                }

                await client.DisposeAsync().ConfigureAwait(false);
                slot.Client = null;
            }

            if (Configure is { } configure)
            {
                options = await configure(url, options, stop.Token).ConfigureAwait(false);
                ObjectDisposedException.ThrowIf(_isDisposed, this);
            }

            options = options with { Authentication = options.Authentication?.As(caller.User) };
            client = await ConnectAsync(options, stop.Token).ConfigureAwait(false);

            // The cancellation reaches the connecting later than the disposal starts, maybe once it is over.
            if (_isDisposed)
            {
                await client.DisposeAsync().ConfigureAwait(false);
                throw new ObjectDisposedException("the follower was disposed", (Exception?)null);
            }

            slot.Client = client;
            return client;
        }
        catch (OperationCanceledException e) when (_isDisposed && !cancellationToken.IsCancellationRequested)
        {
            throw new ObjectDisposedException("the follower was disposed", e);
        }
        finally
        {
            slot.Connecting.Release();
        }
    }

    /// <summary>
    /// Runs a search on <paramref name="client"/>, then follows its continuation references and referrals. A failure of
    /// the first search other than a referral throws; those of the followed searches are in
    /// <see cref="FollowedSearch.Failed"/>. <see cref="LdapClientOptions.MaxResults"/> and
    /// <see cref="LdapClientOptions.MaxResultBytes"/> of the client and of the template, the stricter ones, are for all
    /// the searches together: past them, the whole throws.
    /// </summary>
    public async Task<FollowedSearch> SearchAsync(
        LdapClient client,
        SearchRequest request,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(request);

        // Before anything that waits, after which this may run on another thread.
        using var user = CurrentUser.Capture();
        var caller = new Caller(user, CurrentUser.IsOnlyIdentified());
        var queue = new Queue<(IReadOnlyList<string> Uris, int Depth)>();
        var entries = new List<SearchResultEntry>();
        var tally = new ResultTally(client.Options, _template);
        LdapResponse? response = null;
        try
        {
            var first = await client.SearchAsync(request, controls, tally, cancellationToken)
                .ConfigureAwait(false);
            entries.AddRange(first.Entries);
            response = new LdapResponse(first.Result, first.Controls);
            Enqueue(first.References, 1);
        }
        catch (LdapSearchException e) when (e.Referrals is not null)
        {
            entries.AddRange(e.Results.Entries);
            Enqueue([.. e.Results.References, e.Referrals], 1);
        }

        var visited = new HashSet<Visit>();
        if (response is not null)
        {
            visited.Add(new Visit(client.Server.ServerName, client.Server.Port, request));
        }

        var unreachable = new HashSet<Visit>();
        var followed = new List<string>();
        var failed = new List<(IReadOnlyList<string>, Exception)>();
        while (queue.TryDequeue(out var reference))
        {
            var (uris, depth) = reference;
            if (depth > HopLimit)
            {
                failed.Add((uris, new InvalidOperationException($"more than {HopLimit} referral hops")));
                continue;
            }

            // Any of the URLs will do.
            Exception? error = null;
            LdapSearchResults? partial = null;
            foreach (var uri in uris)
            {
                var visit = VisitOf(uri, request);
                if (!visited.Add(visit))
                {
                    if (unreachable.Contains(visit))
                    {
                        // It failed for another reference: that leaves the alternatives.
                        error ??= new InvalidOperationException($"{uri} failed before");
                        continue;
                    }

                    error = null;
                    break;
                }

                try
                {
                    var results = await FollowAsync(uri, request, controls, caller, tally, cancellationToken)
                        .ConfigureAwait(false);
                    entries.AddRange(results.Entries);
                    followed.Add(uri);
                    Enqueue(results.References, depth + 1);
                    error = null;
                    break;
                }
                catch (LdapSearchException e) when (e.Referrals is not null)
                {
                    entries.AddRange(e.Results.Entries);
                    Enqueue([.. e.Results.References, e.Referrals], depth + 1);
                    error = null;
                    break;
                }
                catch (Exception e) when (e is not LdapLimitExceededException // Another server would not make it less.
                    && !cancellationToken.IsCancellationRequested
                    && !_isDisposed)
                {
                    unreachable.Add(visit);
                    error = e;
                    if (e is LdapSearchException { Results: var part }
                        && (partial is null || part.Entries.Count > partial.Entries.Count))
                    {
                        partial = part;
                    }
                }
            }

            if (error is not null)
            {
                // What a server found before it failed, with sizeLimitExceeded say, when no other gave it all.
                if (partial is not null)
                {
                    entries.AddRange(partial.Entries);
                    Enqueue(partial.References, depth + 1);
                }

                failed.Add((uris, error));
            }
        }

        return new FollowedSearch(entries, response, followed, failed);

        void Enqueue(IEnumerable<IReadOnlyList<string>> references, int depth)
        {
            foreach (var uris in references)
            {
                queue.Enqueue((uris, depth));
            }
        }
    }

    /// <summary>Closes the connections. A search that still follows references throws.</summary>
    public async ValueTask DisposeAsync()
    {
        // Before any slot is looked at: a connection that starts later sees it.
        _isDisposed = true;
        await _closing.CancelAsync().ConfigureAwait(false);
        List<Slot> slots;
        lock (_slots)
        {
            slots = [.. _slots.Values];
        }

        await Task.WhenAll(slots.Select(CloseAsync)).ConfigureAwait(false);

        static async Task CloseAsync(Slot slot)
        {
            await slot.Connecting.WaitAsync().ConfigureAwait(false);
            try
            {
                if (slot.Client is { } client)
                {
                    slot.Client = null;
                    await client.DisposeAsync().ConfigureAwait(false);
                }
            }
            finally
            {
                slot.Connecting.Release();
            }
        }
    }

    private async Task<LdapClient> ConnectAsync(LdapClientOptions options, CancellationToken cancellationToken)
    {
        // An address of its own says where the server is.
        if (Locator is { } locator && (options.Host ?? options.ServerName) == options.ServerName)
        {
            var controllers = await locator.FindAsync(options.ServerName, locator.SiteName, cancellationToken)
                .ConfigureAwait(false);
            if (controllers.Count > 0)
            {
                return await locator.ConnectAsync(options with { Host = null }, controllers, cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        return await LdapClient.ConnectAsync(options, cancellationToken).ConfigureAwait(false);
    }

    private async Task<LdapSearchResults> FollowAsync(
        string uri,
        SearchRequest original,
        IReadOnlyList<Control>? controls,
        Caller caller,
        ResultTally tally,
        CancellationToken cancellationToken)
    {
        var url = LdapUrl.Parse(uri);
        var client = await ConnectAsync(url, caller, cancellationToken).ConfigureAwait(false);
        return await client.SearchAsync(url.ContinueSearch(original), controls, tally, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// The connection to a server. Each has a lock of its own: a server that does not answer keeps nobody from the
    /// others.
    /// </summary>
    private sealed class Slot
    {
        public SemaphoreSlim Connecting { get; } = new(1, 1);

        public LdapClient? Client { get; set; }
    }

    /// <summary>A search on a server.</summary>
    private readonly record struct Visit(string Host, int Port, string Base, SearchScope Scope, string Filter)
    {
        public Visit(string host, int port, SearchRequest request)
            : this(
                (host.EndsWith('.') ? host[..^1] : host).ToUpperInvariant(),
                port,
                DistinguishedName.Normalize(request.BaseObject) ?? request.BaseObject,
                request.Scope,
                request.Filter.ToString())
        {
        }
    }

    private readonly record struct Target(string ServerName, string Host, int Port, LdapTlsMode Tls, Caller Caller);

    /// <summary>Whom a connection belongs to.</summary>
    private readonly record struct Caller(CapturedUser? User, bool IsOnlyIdentified);
}
