using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap;

/// <summary>No server could be connected to, or none was found.</summary>
public sealed class LdapServerNotFoundException : IOException
{
    internal LdapServerNotFoundException(string what, IReadOnlyList<(string Server, Exception Error)> failures)
        : base(Describe(what, failures), failures.Count == 0 ? null : failures[0].Error)
    {
        Failures = failures;
    }

    /// <summary>The servers tried, in order, and why each was not used.</summary>
    public IReadOnlyList<(string Server, Exception Error)> Failures { get; }

    private static string Describe(string what, IReadOnlyList<(string Server, Exception Error)> failures) =>
        failures.Count == 0
            ? what.Contains('.', StringComparison.Ordinal)
                ? $"DNS has no domain controller for {what}"
                : $"no domain with the short name {what} is known here: use its DNS name"
            : $"no usable server for {what}: "
                + string.Join("; ", failures.Select(failure => $"{failure.Server}: {failure.Error.Message}"));
}

/// <summary>A domain controller that <see cref="DomainControllerLocator.LocateAsync"/> found.</summary>
/// <param name="Name">Its name in DNS, to connect to.</param>
/// <param name="Description">
/// What it says it is: its domain, forest and site, and what it does. Nothing proves it without TLS.
/// </param>
public sealed record DomainController(string Name, NetlogonResponse Description);

/// <summary>
/// Finds the domain controllers of a domain through DNS (MS-ADTS 6.3.6), and connects to the first that works, in the
/// client's site when it can.
/// </summary>
/// <remarks>
/// <para>
/// It goes on to the next server only when it could not talk to one: no connection, no answer, or a controller that
/// says it does not serve the domain or is not ready. A certificate that is refused ends the search, and the
/// credentials go to one server only: a wrong password must not count as one attempt per controller.
/// </para>
/// <para>
/// DNS answers are not authenticated, and TLS or Kerberos then only prove the name that DNS gave. So it uses only
/// servers whose name is in the domain; for controllers under other names, give the list to
/// <see cref="ConnectAsync(LdapClientOptions, IReadOnlyList{string}, CancellationToken)"/>.
/// </para>
/// </remarks>
public sealed class DomainControllerLocator
{
    /// <summary>Looks up the SRV records: the DNS servers of the system by default.</summary>
    public ISrvResolver Resolver { get; init; } = new DnsSrvResolver();

    /// <summary>
    /// The site whose controllers to try first. Null to ask the first controller which site the client is in, and move
    /// to one of that site if there is one.
    /// </summary>
    public string? SiteName { get; init; }

    /// <summary>What the controller must be, such as <see cref="DomainControllerFlags.Writable"/>.</summary>
    public DomainControllerFlags Required { get; init; }

    /// <summary>
    /// The time for each server to accept the connection, start TLS and answer, if shorter than
    /// <see cref="LdapClientOptions.ConnectTimeout"/>, which is that of the bind here. It does not run while a
    /// certificate callback waits for the user. Nothing limits the time of all of them: with many controllers out of
    /// reach, cancel the whole call.
    /// </summary>
    public TimeSpan AttemptTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// The DNS names of domains whose controllers may know a domain that is given by its short name (NetBIOS): the domain
    /// itself, one of its forest, or one that has a trust with it. None by default.
    /// </summary>
    public IReadOnlyList<string> KnownDomains { get; init; } = [];

    /// <summary>
    /// What else knows the short names of domains: Windows itself by default there, nothing elsewhere. Null for nothing.
    /// </summary>
    public IShortNameResolver? ShortNames { get; init; } =
        OperatingSystem.IsWindows() ? new WindowsShortNameResolver() : null;

    /// <summary>
    /// The names of the controllers of a domain, in the order to try them (RFC 2782): by priority, then at random by
    /// weight. Those of <paramref name="siteName"/> come first. Empty when DNS has none.
    /// </summary>
    /// <param name="domain">The DNS name of the domain. For its short name, see <see cref="FindDomainAsync"/>.</param>
    /// <param name="siteName">A site, or null.</param>
    /// <param name="cancellationToken">Cancels the queries.</param>
    public async Task<IReadOnlyList<string>> FindAsync(
        string domain,
        string? siteName = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(domain);
        domain = domain.TrimEnd('.');
        var service = Required.HasFlag(DomainControllerFlags.PrimaryDomainController) ? "pdc" : "dc";
        List<string> names = [$"_ldap._tcp.{service}._msdcs.{domain}"];
        if (siteName is not null && service == "dc")
        {
            names.Insert(0, $"_ldap._tcp.{siteName}._sites.dc._msdcs.{domain}");
        }

        var answers = names.ConvertAll(name => ResolveAsync(name, cancellationToken));
        var all = Task.WhenAll(answers);
        try
        {
            await all.ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested
            && answers.Exists(answer => answer is { IsCompletedSuccessfully: true, Result.Count: > 0 }))
        {
            // The site's controllers are among those of the domain: either answer will do.
        }

        return
        [
            .. answers
                .Where(answer => answer.IsCompletedSuccessfully)
                .SelectMany(answer => Order(answer.Result))
                .Select(record => record.Target.TrimEnd('.'))
                .Where(target => IsIn(target, domain))
                .Distinct(StringComparer.OrdinalIgnoreCase),
        ];
    }

    /// <summary>
    /// The DNS name of the domain that <see cref="LdapClientOptions.ServerName"/> names: a name without a dot is a short one
    /// (NetBIOS), such as <c>CORP</c>, and another is a DNS name already.
    /// </summary>
    /// <remarks>
    /// It asks, in this order, until one knows: the controllers of <see cref="KnownDomains"/> for the name of their own domain;
    /// <see cref="ShortNames"/>; the same controllers for the other domains of their forest and those that they trust, for
    /// which it binds as the options say, if they do; and DNS, as there are domains without a dot in their DNS name. A
    /// password that a controller refuses ends the search.
    /// </remarks>
    /// <exception cref="LdapServerNotFoundException">Nothing knows the domain.</exception>
    public async Task<string> FindDomainAsync(LdapClientOptions options, CancellationToken cancellationToken = default)
    {
        Check(options);
        var name = options.ServerName.TrimEnd('.');
        if (name.Contains('.', StringComparison.Ordinal))
        {
            return name;
        }

        // Before anything that waits, after which this may run on another thread.
        using var user = CurrentUser.CaptureFor(options.Authentication);
        options = options with
        {
            Authentication = options.Authentication?.As(user),

            // A global catalog does not show the names of the domains.
            Port = options.Port is 3268 or 3269 ? null : options.Port,
        };

        // Any controller will do for a question.
        var asking = new DomainControllerLocator
        {
            Resolver = Resolver,
            SiteName = SiteName,
            AttemptTimeout = AttemptTimeout,
        };
        var failures = new List<(string, Exception)>();
        var reachable = new List<string>();
        foreach (var known in KnownDomains)
        {
            try
            {
                var controller = await asking.LocateAsync(options with { ServerName = known }, cancellationToken)
                    .ConfigureAwait(false);
                if (controller.Description.FindDnsDomain(name) is { Length: > 0 } domain)
                {
                    return domain;
                }

                reachable.Add(known);
            }
            catch (IOException e)
            {
                failures.Add((known, e));
            }
        }

        try
        {
            if (ShortNames is { } resolver
                && await resolver.ResolveAsync(name, cancellationToken).ConfigureAwait(false) is { Length: > 0 } domain)
            {
                return domain.TrimEnd('.');
            }
        }
        catch (IOException e)
        {
            failures.Add((name, e));
        }

        if (options.Authentication is not null)
        {
            foreach (var known in reachable)
            {
                var isBound = false;
                try
                {
                    await using var client = await asking
                        .ConnectAsync(options with { ServerName = known }, cancellationToken)
                        .ConfigureAwait(false);
                    isBound = true;
                    var domains = await client.GetForestDomainsAsync(cancellationToken).ConfigureAwait(false);
                    if (domains.FirstOrDefault(domain => domain.IsNamed(name)) is { } inForest)
                    {
                        return inForest.DnsName;
                    }

                    // A domain of Windows NT has no other name.
                    var trusts = await client.GetDomainTrustsAsync(cancellationToken).ConfigureAwait(false);
                    if (trusts.FirstOrDefault(trust =>
                        name.Equals(trust.NetbiosName, StringComparison.OrdinalIgnoreCase)
                        && trust.Partner.Contains('.', StringComparison.Ordinal)) is { } trusted)
                    {
                        return trusted.Partner;
                    }
                }
                catch (Exception e) when (IsUnreachable(e)
                    || (isBound && e is LdapResultException or LdapProtocolException))
                {
                    failures.Add((known, e));
                }
            }
        }

        try
        {
            if ((await FindAsync(name, null, cancellationToken).ConfigureAwait(false)).Count > 0)
            {
                return name;
            }
        }
        catch (IOException e)
        {
            failures.Add((name, e));
        }

        throw new LdapServerNotFoundException(name, failures);
    }

    /// <summary>
    /// Connects to a controller of the domain that <see cref="LdapClientOptions.ServerName"/> names, by its DNS name or its
    /// short one (<see cref="FindDomainAsync"/>), and binds as the options say. Each connection has the controller's own
    /// name as its server name.
    /// </summary>
    /// <exception cref="LdapServerNotFoundException">DNS names no controller, or none works.</exception>
    public async Task<LdapClient> ConnectAsync(LdapClientOptions options, CancellationToken cancellationToken = default)
    {
        Check(options);

        // Before anything that waits, after which this may run on another thread.
        using var user = CurrentUser.CaptureFor(options.Authentication);
        options = options with { Authentication = options.Authentication?.As(user) };
        var domain = await FindDomainAsync(options, cancellationToken).ConfigureAwait(false);
        var controllers = await FindAsync(domain, SiteName, cancellationToken).ConfigureAwait(false);
        return await ConnectAsync(options, controllers, domain, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Finds the controller that <see cref="ConnectAsync(LdapClientOptions, CancellationToken)"/> would use, without a
    /// bind (but see <see cref="FindDomainAsync"/> for a short name): what <c>DsGetDcName</c> does. It keeps nothing from one call to the next, so each looks again, as with
    /// <c>DS_FORCE_REDISCOVERY</c>: a caller that keeps the answer calls this again once the controller does not answer
    /// any more.
    /// </summary>
    /// <exception cref="LdapServerNotFoundException">DNS names no controller, or none works.</exception>
    public async Task<DomainController> LocateAsync(
        LdapClientOptions options,
        CancellationToken cancellationToken = default)
    {
        Check(options);
        var domain = await FindDomainAsync(options, cancellationToken).ConfigureAwait(false);
        var controllers = await FindAsync(domain, SiteName, cancellationToken).ConfigureAwait(false);
        var (client, name, ping) =
            await FindUsableAsync(options, controllers, domain, cancellationToken).ConfigureAwait(false);
        await client.DisposeAsync().ConfigureAwait(false);
        return new DomainController(name, ping!);
    }

    /// <summary>
    /// Connects to the first of these servers that works, in this order, and binds as the options say. They need not be
    /// domain controllers unless <see cref="Required"/> asks something of them.
    /// </summary>
    /// <param name="options">The options, whose server name is replaced by that of each server.</param>
    /// <param name="servers">The names of the servers, by which they are authenticated.</param>
    /// <param name="cancellationToken">Cancels the connection.</param>
    /// <exception cref="LdapServerNotFoundException">None works.</exception>
    public Task<LdapClient> ConnectAsync(
        LdapClientOptions options,
        IReadOnlyList<string> servers,
        CancellationToken cancellationToken = default)
    {
        Check(options);
        ArgumentNullException.ThrowIfNull(servers);
        return servers.Count == 0
            ? throw new ArgumentException("no server", nameof(servers))
            : ConnectAsync(options, servers, null, cancellationToken);
    }

    private static void Check(LdapClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.ServerName);
        if (options.Host is not null)
        {
            throw new ArgumentException("Host names one server: leave it out to choose among several", nameof(options));
        }
    }

    /// <summary>The records of a name; a resolver that throws at once fails like any other.</summary>
    private async Task<IReadOnlyList<SrvRecord>> ResolveAsync(string name, CancellationToken cancellationToken) =>
        await Resolver.ResolveAsync(name, cancellationToken).ConfigureAwait(false);

    /// <summary>Whether a name is one of a host in the domain.</summary>
    private static bool IsIn(string host, string domain) =>
        host.EndsWith($".{domain}", StringComparison.OrdinalIgnoreCase)
        && Uri.CheckHostName(host) == UriHostNameType.Dns;

    /// <summary>The order of RFC 2782: by priority, then drawn by weight.</summary>
    private static IEnumerable<SrvRecord> Order(IReadOnlyList<SrvRecord> records)
    {
        foreach (var priority in records.GroupBy(record => record.Priority).OrderBy(group => group.Key))
        {
            // Those without weight first, so that they have a chance, if small.
            var left = priority.OrderBy(record => record.Weight != 0).ToList();
            while (left.Count > 0)
            {
                var drawn = RandomNumberGenerator.GetInt32(left.Sum(record => record.Weight) + 1);
                var index = left[^1].Weight == 0
                    ? RandomNumberGenerator.GetInt32(left.Count)
                    : left.FindIndex(record => (drawn -= record.Weight) <= 0);
                yield return left[index];
                left.RemoveAt(index);
            }
        }
    }

    /// <summary>Whether an error says that the server cannot be talked to, not that it refused something.</summary>
    private static bool IsUnreachable(Exception error) => error is LdapResultException { ResultCode: var code }
        ? code == ResultCode.Busy || code == ResultCode.Unavailable
        : error is IOException or SocketException or TimeoutException;

    private async Task<LdapClient> ConnectAsync(
        LdapClientOptions options,
        IReadOnlyList<string> servers,
        string? domain,
        CancellationToken cancellationToken)
    {
        using var user = CurrentUser.CaptureFor(options.Authentication);
        var (client, _, _) = await FindUsableAsync(options, servers, domain, cancellationToken).ConfigureAwait(false);
        try
        {
            if (options.Authentication is { } authentication)
            {
                using var timeout = new ConnectTimeout(options.ConnectTimeout, cancellationToken);
                await client.BindAsync(authentication.As(user), timeout).ConfigureAwait(false);
            }

            return client;
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <param name="options">The options.</param>
    /// <param name="servers">The servers.</param>
    /// <param name="domain">The domain they must serve; null for any server.</param>
    /// <param name="cancellationToken">Cancels the connection.</param>
    /// <returns>
    /// A connection to one of the servers, without a bind, its name, and its answer if it was asked for one: always,
    /// with a domain.
    /// </returns>
    private async Task<(LdapClient Client, string Name, NetlogonResponse? Ping)> FindUsableAsync(
        LdapClientOptions options,
        IReadOnlyList<string> servers,
        string? domain,
        CancellationToken cancellationToken)
    {
        var failures = new List<(string, Exception)>();
        var left = new Queue<string>(servers);
        var tried = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var mayMove = domain is not null && SiteName is null;
        LdapClient? client = null;

        // With a controller at hand, no closer one is tried after the time of one attempt.
        var limit = AttemptTimeoutOf(options);
        long? movingSince = null;
        var (name, answer) = ("", (NetlogonResponse?)null);
        try
        {
            while (!(movingSince is { } since && Stopwatch.GetElapsedTime(since) >= limit)
                && left.TryDequeue(out var server))
            {
                if (!tried.Add(server))
                {
                    continue;
                }

                LdapClient? found;
                NetlogonResponse? ping;
                Exception? error;
                try
                {
                    (found, ping, error) =
                        await TryAsync(options with { ServerName = server }, domain, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (Exception) when (client is not null && !cancellationToken.IsCancellationRequested)
                {
                    // The first controller does, whatever is wrong with one that is only closer.
                    continue;
                }

                if (found is null)
                {
                    failures.Add((server, error!));
                    continue;
                }

                // One of the client's site, unless the first controller is, or no other works.
                var further = client;
                (client, name, answer) = (found, server, ping);
                if (further is not null)
                {
                    await further.DisposeAsync().ConfigureAwait(false);
                }

                if (!mayMove
                    || ping is not { ClientSiteName: { Length: > 0 } site }
                    || ping.Flags.HasFlag(DomainControllerFlags.ClosestSite)
                    || site.Contains('.', StringComparison.Ordinal))
                {
                    break;
                }

                mayMove = false;
                movingSince = Stopwatch.GetTimestamp();
                left = new Queue<string>(await FindInSiteAsync(domain!, site, cancellationToken).ConfigureAwait(false));
            }

            return client is null
                ? throw new LdapServerNotFoundException(domain ?? options.ServerName, failures)
                : (client, name, answer);
        }
        catch
        {
            if (client is not null)
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }

            throw;
        }
    }

    /// <summary>
    /// The controllers of the client's site alone. There is one connected already: errors do not matter.
    /// </summary>
    private async Task<IReadOnlyList<string>> FindInSiteAsync(
        string domain,
        string siteName,
        CancellationToken cancellationToken)
    {
        try
        {
            var records = await Resolver
                .ResolveAsync($"_ldap._tcp.{siteName}._sites.dc._msdcs.{domain}", cancellationToken)
                .ConfigureAwait(false);
            return
            [
                .. Order(records)
                    .Select(record => record.Target.TrimEnd('.'))
                    .Where(target => IsIn(target, domain)),
            ];
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return [];
        }
    }

    /// <summary>Connects to a server, without a bind, and asks it what it is.</summary>
    /// <returns>The connection, or why this server will not do. Throws when no other should be tried.</returns>
    private async Task<(LdapClient? Client, NetlogonResponse? Ping, Exception? Error)> TryAsync(
        LdapClientOptions options,
        string? domain,
        CancellationToken cancellationToken)
    {
        options = options with
        {
            Authentication = null,
            ConnectTimeout = AttemptTimeoutOf(options),
        };
        using var timeout = new ConnectTimeout(options.ConnectTimeout, cancellationToken);
        ConnectedStream stream;
        try
        {
            stream = await options.Connector
                .ConnectAsync(options.ServerName, options.PortOrDefault, timeout.Token)
                .ConfigureAwait(false);
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested)
        {
            // Whatever the connector throws: a gateway has its own errors for a server that it cannot reach.
            return (null, null, LdapClient.ConnectError(e, options, timeout) ?? e);
        }
        catch (Exception e) when (LdapClient.ConnectError(e, options, timeout) is { } error)
        {
            throw error;
        }

        LdapClient? client = null;
        try
        {
            client = await LdapClient.SetUpAsync(() => Task.FromResult(stream), options, timeout).ConfigureAwait(false);
            if (domain is null && Required == DomainControllerFlags.None)
            {
                return (client, null, null);
            }

            var ping = await client.PingAsync(domain, timeout.Token).ConfigureAwait(false);
            if (Objection(ping) is not { } objection)
            {
                return (client, ping, null);
            }

            await client.DisposeAsync().ConfigureAwait(false);
            return (null, null, new IOException(objection));
        }
        catch (Exception e)
        {
            if (client is not null)
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }

            var error = LdapClient.ConnectError(e, options, timeout);
            if (cancellationToken.IsCancellationRequested && error is not null)
            {
                throw error;
            }

            if (cancellationToken.IsCancellationRequested || !IsUnreachable(error ?? e))
            {
                throw;
            }

            return (null, null, error ?? e);
        }
    }

    private TimeSpan AttemptTimeoutOf(LdapClientOptions options) =>
        options.ConnectTimeout == Timeout.InfiniteTimeSpan || AttemptTimeout < options.ConnectTimeout
            ? AttemptTimeout
            : options.ConnectTimeout;

    private string? Objection(NetlogonResponse? ping) => ping switch
    {
        null => "not a domain controller of this domain",
        { IsPaused: true } => "the domain controller is not ready",
        _ when (Required & ~ping.Flags) is var missing and not DomainControllerFlags.None =>
            $"the domain controller is not {missing}",
        _ => null,
    };
}
