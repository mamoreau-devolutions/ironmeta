using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb;

/// <summary>Where a UNC path lives once its DFS links are followed.</summary>
/// <param name="Tree">The share that holds the path; its connection belongs to the resolver.</param>
/// <param name="Path">The path inside <paramref name="Tree"/>, empty for its root.</param>
/// <param name="Unc">The final UNC path, <c>\\server\share\path</c>.</param>
public sealed record DfsPath(SmbTree Tree, string Path, string Unc);

/// <summary>
/// Resolves UNC paths through DFS namespaces ([MS-DFSC] 3.1.4), reusing one authenticated session per server (and user,
/// for <see cref="SmbCredential.CurrentUser"/>): follows referrals from a namespace to the share that holds
/// a path, possibly on another server. Safe to use from several threads. Disposing it closes its connections.
/// </summary>
public sealed class DfsResolver : IAsyncDisposable, IDisposable
{
    /// <summary>Referrals followed before giving up (a namespace may link to another namespace).</summary>
    private const int MaxHops = 8;

    private readonly SmbCredential _credential;
    private readonly SmbClientOptions _options;
    private readonly ReferralCache _referrals;

    /// <summary>
    /// Two servers may have the same name and different ports, and the current user may not always be the same.
    /// </summary>
    private readonly Dictionary<(string Server, int Port, CapturedUser? User, bool IsOnlyIdentified), SmbSession> _sessions = [];

    /// <summary>
    /// Held while the session to a server is made: one that does not answer holds up only its own paths. Protected as
    /// the sessions.
    /// </summary>
    private readonly Dictionary<(string Server, int Port, CapturedUser? User, bool IsOnlyIdentified), SemaphoreSlim> _gates = [];

    /// <summary>Those whose connection was lost, protected as the others.</summary>
    private readonly List<SmbSession> _lost = [];

    /// <summary>
    /// DomainCache ([MS-DFSC] 3.1.1): the domain controllers of a first path component that is a domain name, null for
    /// a component that is not one.
    /// </summary>
    private readonly Dictionary<string, IReadOnlyList<string>?> _domains = new(StringComparer.OrdinalIgnoreCase);

    private volatile bool _disposed;

    /// <param name="credential">The user, on every server.</param>
    /// <param name="options">
    /// The settings of every connection. Referrals name the servers to connect to: an
    /// <see cref="SmbClientOptions.Connector"/> may reach them otherwise than by their name, and
    /// <see cref="SmbClientOptions.Host"/> must not be set.
    /// </param>
    public DfsResolver(SmbCredential credential, SmbClientOptions? options = null)
        : this(credential, options, TimeProvider.System)
    {
    }

    internal DfsResolver(SmbCredential credential, SmbClientOptions? options, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(credential);
        if (options?.Host is not null)
        {
            throw new ArgumentException("the hosts to connect to come from the paths and referrals", nameof(options));
        }

        _credential = credential;
        _options = options ?? new SmbClientOptions();
        _referrals = new ReferralCache(time);
    }

    /// <summary>
    /// Follows the DFS links of <paramref name="path"/> (<c>\\server\share\path</c> or <c>smb://server/share/path</c>)
    /// and connects to the share that holds it. Paths of shares that are not DFS resolve to themselves.
    /// </summary>
    /// <remarks>
    /// A path whose first component is a domain (<c>\\corp.example\namespace\path</c>) goes through a domain controller
    /// first: a DC referral lists the domain's DCs (the domain name reaches one through DNS), and a root referral from
    /// one of them names the servers of the namespace root ([MS-DFSC] 3.1.4.1). <c>SYSVOL</c> and <c>NETLOGON</c> of a
    /// domain resolve to a DC's share.
    /// </remarks>
    /// <exception cref="FormatException"><paramref name="path"/> is not a UNC path.</exception>
    /// <exception cref="SmbStatusException">A server refused the user, or the path.</exception>
    public Task<DfsPath> ResolveAsync(string path, CancellationToken cancellationToken = default) =>
        ResolveAsync(UncPath.Parse(path), cancellationToken);

    /// <inheritdoc cref="ResolveAsync(string, CancellationToken)"/>
    public async Task<DfsPath> ResolveAsync(UncPath path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);

        // Before anything that waits, after which this may run on another thread.
        var credential = _credential.WithCapturedUser();
        var candidates = await ResolveDomainAsync(path, credential, cancellationToken).ConfigureAwait(false)
            ?? [new ReferralCandidate(path)];
        for (var hop = 0; hop < MaxHops; hop++)
        {
            // A referral in the cache saves a round trip to the namespace server.
            if (_referrals.Find(RequestPath(candidates[0].Unc)) is { } cached
                && !cached.Any(c => IsSame(c.Unc, candidates[0].Unc)))
            {
                candidates = cached;
                continue;
            }

            var (tree, current) = await ConnectAnyAsync(candidates, credential, cancellationToken)
                .ConfigureAwait(false);
            var request = RequestPath(current);
            IReadOnlyList<ReferralCandidate> next;
            try
            {
                if (!tree.IsDfs
                    || await GetReferralAsync(tree.Session, request, cancellationToken).ConfigureAwait(false)
                        is not { } response
                    || Referred.Of(response) is not { } referred)
                {
                    return Resolved(tree, current);
                }

                var prefix = request[..^response.RemainingPath(request).Length];
                next = _referrals.Remember(prefix, referred, request);
                if (next.Any(c => IsSame(c.Unc, current)))
                {
                    // A root referral to the share itself: the root holds the path.
                    return Resolved(tree, current);
                }
            }
            catch
            {
                await tree.DisposeAsync().ConfigureAwait(false);
                throw;
            }

            await tree.DisposeAsync().ConfigureAwait(false);
            candidates = next;
        }

        throw new SmbProtocolException("too many DFS referrals");
    }

    /// <summary>Forgets the referrals and domains learned so far.</summary>
    public void ClearCache()
    {
        _referrals.Clear();
        lock (_domains)
        {
            _domains.Clear();
        }
    }

    /// <summary>Closes the connections.</summary>
    public void Dispose()
    {
        SmbSession[] sessions;
        lock (_sessions)
        {
            _disposed = true;
            sessions = [.. _sessions.Values, .. _lost];
            _sessions.Clear();
        }

        foreach (var session in sessions)
        {
            session.Client.Dispose();
        }
    }

    /// <summary>Closes the connections.</summary>
    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    private static DfsPath Resolved(SmbTree tree, UncPath unc) => new(tree, unc.Path, $@"\{RequestPath(unc)}");

    /// <summary><c>\server\share\path</c>, as in referral requests.</summary>
    private static string RequestPath(UncPath unc) => unc.ToString()[1..];

    private static bool IsSame(UncPath a, UncPath b) =>
        a.ToString().Equals(b.ToString(), StringComparison.OrdinalIgnoreCase);

    /// <summary>Null when the share, not the namespace, holds the path.</summary>
    private static async Task<DfsReferralResponse?> GetReferralAsync(
        SmbSession session, string request, CancellationToken cancellationToken)
    {
        try
        {
            return await session.GetDfsReferralAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (SmbStatusException e) when (
            e.Status is NtStatus.NotFound or NtStatus.FsDriverRequired or NtStatus.NotSupported)
        {
            return null;
        }
    }

    /// <summary>
    /// The session to a server, connecting and authenticating once per server; again when the connection was lost.
    /// </summary>
    private async Task<SmbSession> GetSessionAsync(
        string server, int? port, SmbCredential credential, CancellationToken cancellationToken)
    {
        var options = port is { } value ? _options with { Port = value } : _options;
        var key = (server.ToUpperInvariant(), options.Port, credential.CapturedUser, credential.IsOnlyIdentified);
        SemaphoreSlim? gate;
        lock (_sessions)
        {
            if (!_gates.TryGetValue(key, out gate))
            {
                _gates[key] = gate = new SemaphoreSlim(1, 1);
            }
        }

        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_sessions)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (_sessions.TryGetValue(key, out var known))
                {
                    if (known.Client.IsConnected)
                    {
                        return known;
                    }

                    _sessions.Remove(key);

                    // Not closed yet: the durable files opened there recover on connections that close with it.
                    _lost.Add(known);
                }
            }

            var client = await SmbClient.ConnectAsync(server, options, cancellationToken).ConfigureAwait(false);
            try
            {
                var session = await client.AuthenticateAsync(credential, 0, cancellationToken).ConfigureAwait(false);
                lock (_sessions)
                {
                    ObjectDisposedException.ThrowIf(_disposed, this);
                    _sessions[key] = session;
                }

                return session;
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task<SmbTree> ConnectTreeAsync(
        UncPath unc, SmbCredential credential, CancellationToken cancellationToken)
    {
        var session = await GetSessionAsync(unc.Server, unc.Port, credential, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            return await session.ConnectTreeAsync(unc.SharePath, cancellationToken).ConfigureAwait(false);
        }
        catch (SmbConnectionClosedException) when (!_disposed)
        {
            // The connection was lost since it was last used: on a new one.
            session = await GetSessionAsync(unc.Server, unc.Port, credential, cancellationToken)
                .ConfigureAwait(false);
            return await session.ConnectTreeAsync(unc.SharePath, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Connects to the share of the first candidate that answers ([MS-DFSC] 3.1.5.1: target failover); the one that did
    /// becomes its referral's hint.
    /// </summary>
    private async Task<(SmbTree Tree, UncPath Unc)> ConnectAnyAsync(
        IReadOnlyList<ReferralCandidate> candidates, SmbCredential credential, CancellationToken cancellationToken)
    {
        for (var i = 0; ; i++)
        {
            var unc = candidates[i].Unc;
            try
            {
                var tree = await ConnectTreeAsync(unc, credential, cancellationToken).ConfigureAwait(false);
                _referrals.SetHint(candidates[i]);
                return (tree, unc);
            }
            catch (Exception e) when (i + 1 < candidates.Count && IsFailure(e, cancellationToken))
            {
                // The next one.
            }
        }
    }

    /// <summary>
    /// For a path in a domain-based namespace (or <c>SYSVOL</c> or <c>NETLOGON</c> of a domain), the path on the root
    /// targets of the namespace (or on the DCs); null when the first component is not a domain.
    /// </summary>
    private async Task<IReadOnlyList<ReferralCandidate>?> ResolveDomainAsync(
        UncPath path, SmbCredential credential, CancellationToken cancellationToken)
    {
        bool IsShare(string name) => path.Share.Equals(name, StringComparison.OrdinalIgnoreCase);
        if (path.Share.Length == 0
            || path.Port is not null
            || IsShare("IPC$")
            || await GetDomainControllersAsync(path.Server, credential, cancellationToken).ConfigureAwait(false)
                is not { } controllers)
        {
            return null;
        }

        if (IsShare("SYSVOL") || IsShare("NETLOGON"))
        {
            return [.. controllers.Select(dc => new ReferralCandidate(path with { Server = dc }))];
        }

        var request = RequestPath(path);
        if (_referrals.Find(request) is { } cached)
        {
            return cached;
        }

        var root = $@"\{path.Server}\{path.Share}";
        for (var i = 0; ; i++)
        {
            try
            {
                var session = await GetSessionAsync(controllers[i], null, credential, cancellationToken)
                    .ConfigureAwait(false);
                var response = await session.GetDfsReferralAsync(root, cancellationToken).ConfigureAwait(false);
                return Referred.Of(response) is { } referred
                    ? _referrals.Remember(root, referred, request)
                    : throw new SmbProtocolException("a domain root referral without targets");
            }
            catch (Exception e) when (i + 1 < controllers.Count && IsFailure(e, cancellationToken))
            {
                // The next one.
            }
        }
    }

    /// <summary>
    /// The domain controllers of <paramref name="name"/> when it is a domain: a DC referral ([MS-DFSC] 3.1.4.2,
    /// 3.1.5.4.2) sent to the host the name resolves to. An answer is cached, a failure to get one is not.
    /// </summary>
    private async Task<IReadOnlyList<string>?> GetDomainControllersAsync(
        string name, SmbCredential credential, CancellationToken cancellationToken)
    {
        lock (_domains)
        {
            if (_domains.TryGetValue(name, out var known))
            {
                return known;
            }
        }

        IReadOnlyList<string>? controllers = null;
        SmbSession session;
        try
        {
            session = await GetSessionAsync(name, null, credential, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (IsFailure(e, cancellationToken))
        {
            return null;
        }

        try
        {
            var response = await session.GetDfsReferralAsync($@"\{name}", cancellationToken).ConfigureAwait(false);
            var names = response.Referrals
                .FirstOrDefault(r => (r.Flags & ReferralEntryFlags.NameListReferral) != 0)
                ?.ExpandedNames
                .Select(dc => dc.TrimStart('\\'))
                .Where(dc => dc.Length != 0)
                .ToArray();
            controllers = names is { Length: > 0 } ? names : null;
        }
        catch (SmbStatusException e) when (e.Status is NtStatus.NotFound or NtStatus.FsDriverRequired
            or NtStatus.NotSupported or NtStatus.InvalidParameter or NtStatus.InvalidDeviceRequest
            or NtStatus.ObjectNameNotFound or NtStatus.ObjectPathNotFound)
        {
            // Not a domain.
        }
        catch (Exception e) when (IsFailure(e, cancellationToken))
        {
            return null;
        }

        lock (_domains)
        {
            _domains[name] = controllers;
        }

        return controllers;
    }

    /// <summary>Whether another target may do better: anything but the caller giving up.</summary>
    private bool IsFailure(Exception error, CancellationToken cancellationToken) =>
        !cancellationToken.IsCancellationRequested && !(_disposed && error is ObjectDisposedException);
}
