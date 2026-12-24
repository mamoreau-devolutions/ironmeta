using System.Net;
using System.Security.Cryptography;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap;

/// <summary>
/// A connection to an LDAP server. Requests can run concurrently, each response going to its request. Disposing it
/// sends an unbind request and closes the connection.
/// </summary>
public sealed class LdapClient : IAsyncDisposable
{
    private readonly LdapClientOptions _options;
    private readonly Connection _connection;
    private readonly byte[]? _channelBinding;

    /// <summary>Keeps binds one at a time.</summary>
    private readonly SemaphoreSlim _binding = new(1, 1);

    /// <summary>The account of this connection, instead of the one of any bind.</summary>
    private readonly NetworkCredential? _credential;

    /// <summary>The KDC of this connection, instead of the one of any bind.</summary>
    private readonly Uri? _kdcUrl;

    private LdapClient(LdapClientOptions options, Connection connection, Transport transport)
    {
        _options = options;
        _connection = connection;
        IsTls = transport.IsTls;
        _channelBinding = transport.ChannelBinding;
        _credential = transport.Credential;
        _kdcUrl = transport.KdcUrl;
    }

    /// <summary>Whether TLS protects the connection, here or by whoever opened it.</summary>
    public bool IsTls { get; }

    /// <summary>Whether a SASL security layer signs and encrypts the messages.</summary>
    public bool HasSaslLayer => _connection.HasSaslLayer;

    /// <summary>Whether the connection is closed.</summary>
    public bool IsClosed => _connection.IsClosed;

    /// <summary>The server and port of the options it connected with.</summary>
    internal LdapClientOptions Options => _options;

    internal (string ServerName, int Port) Server => (_options.ServerName, _options.PortOrDefault);

    /// <summary>Connects, starts TLS and binds, as the options say.</summary>
    public static async Task<LdapClient> ConnectAsync(
        LdapClientOptions options,
        CancellationToken cancellationToken = default)
    {
        Check(options);

        // Before anything that waits, after which this may run on another thread.
        using var user = CurrentUser.CaptureFor(options.Authentication);
        options = options with { Authentication = options.Authentication?.As(user) };
        using var timeout = new ConnectTimeout(options.ConnectTimeout, cancellationToken);
        return await SetUpAsync(
            async () => await options.Connector
                .ConnectAsync(options.Host ?? options.ServerName, options.PortOrDefault, timeout.Token)
                .ConfigureAwait(false),
            options,
            timeout).ConfigureAwait(false);
    }

    /// <summary>
    /// As <see cref="ConnectAsync(LdapClientOptions, CancellationToken)"/>, over a connection to the server that the
    /// caller opened. The client owns the stream, even if this fails.
    /// </summary>
    /// <remarks>Reading from the stream must return what has arrived, as usual, not wait to fill the buffer.</remarks>
    public static async Task<LdapClient> ConnectAsync(
        ConnectedStream stream,
        LdapClientOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream.Stream);
        Check(options);
        using var user = CurrentUser.CaptureFor(options.Authentication);
        options = options with { Authentication = options.Authentication?.As(user) };
        using var timeout = new ConnectTimeout(options.ConnectTimeout, cancellationToken);
        return await SetUpAsync(() => Task.FromResult(stream), options, timeout).ConfigureAwait(false);
    }

    /// <summary>
    /// Binds on this connection, for the first time or again; a SASL bind replaces the security layer.
    /// </summary>
    /// <remarks>
    /// The operations started during the bind are sent once it is over (RFC 4511 section 4.2.1). When the server refuses the bind, the connection is anonymous and, as Active Directory does,
    /// without security layer. A bind given up before the server's answer (timeout or cancellation), or whose success
    /// the client does not trust, closes the connection, whose identity nobody knows. Active Directory accepts a new
    /// SASL bind on a connection with a security layer only when its rootDSE lists
    /// <c>LDAP_CAP_ACTIVE_DIRECTORY_LDAP_INTEG_OID</c>.
    /// </remarks>
    public async Task BindAsync(LdapAuthentication authentication, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authentication);
        using var user = CurrentUser.CaptureFor(authentication);
        authentication = authentication.As(user);
        await _binding.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            using var bind = await CreateBindAsync(authentication, cancellationToken).ConfigureAwait(false);
            try
            {
                await RunBindAsync(bind, cancellationToken).ConfigureAwait(false);
            }
            catch (LdapResultException e) when (e.ResultCode == ResultCode.AuthMethodNotSupported
                && authentication is LdapAuthentication.ExternalBind
                && _options.Tls == LdapTlsMode.Ldaps)
            {
                // Active Directory, whose handshake bound the connection already (MS-ADTS 5.1.1.1.3)? Ask it.
                if ((await WhoAmIAsync(cancellationToken).ConfigureAwait(false)).Length == 0)
                {
                    throw;
                }
            }
        }
        finally
        {
            _binding.Release();
        }
    }

    /// <summary>
    /// Sends any request, whose responses the result reads as they come: for a proxy, or for an operation this class
    /// has no method for. Refuses what changes the connection itself: binds (<see cref="BindAsync"/>), unbind and
    /// StartTLS, and abandon (dispose the exchange instead).
    /// </summary>
    public LdapExchange Send(ProtocolOp operation, IReadOnlyList<Control>? controls = null)
    {
        ArgumentNullException.ThrowIfNull(operation);
        if (Relay.RequestRefusal(operation) is { } reason)
        {
            throw new ArgumentException(reason, nameof(operation));
        }

        return new LdapExchange(_connection, _connection.Send(operation, controls ?? []), _options.OperationTimeout);
    }

    /// <summary>
    /// Sends a request and waits for its final response, whatever its result; what comes before it is dropped. Given
    /// up, by the operation timeout or a cancellation, the request is abandoned: the server may have run it all the
    /// same.
    /// </summary>
    public async Task<LdapMessage> RequestAsync(
        ProtocolOp operation,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default)
    {
        using var exchange = Send(operation, controls);
        while (true)
        {
            var message = await exchange.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (message!.ProtocolOp.IsFinalResponse())
            {
                return message;
            }
        }
    }

    /// <summary>
    /// Starts a search, whose results the returned object reads as they come. Each must come within the operation
    /// timeout, except for a change notification search (<see cref="Notification"/>), which stays quiet until something
    /// changes.
    /// </summary>
    public LdapSearch Search(SearchRequest request, IReadOnlyList<Control>? controls = null)
    {
        var exchange = Send(request, controls);
        if (controls?.Any(control => control.Is<Notification>()) == true)
        {
            exchange.Timeout = null;
        }

        return new LdapSearch(exchange, _options);
    }

    /// <summary>Runs a search to its end. <inheritdoc cref="LdapSearch.ToResultsAsync" path="/summary"/></summary>
    public Task<LdapSearchResults> SearchAsync(
        SearchRequest request,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default) => Search(request, controls).ToResultsAsync(cancellationToken);

    /// <summary>For a call of several searches, whose limits are for all of them together.</summary>
    internal Task<LdapSearchResults> SearchAsync(
        SearchRequest request,
        IReadOnlyList<Control>? controls,
        ResultTally tally,
        CancellationToken cancellationToken) =>
        Search(request, controls).ToResultsAsync(tally, cancellationToken);

    /// <summary>
    /// The users, computers and groups that a text may mean, for a user to choose from: see
    /// <see cref="Principal.Request"/>. References to other servers are not followed.
    /// </summary>
    /// <param name="baseObject">Where to search; empty for the whole forest, on a global catalog.</param>
    /// <param name="text">The start of a name, not empty.</param>
    /// <param name="kinds">Which kinds to find.</param>
    /// <param name="limit">The most to return, 0 for the server's own limit.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    /// <returns>
    /// What was found, and whether there are more than the limit: a longer text finds fewer.
    /// </returns>
    public async Task<(IReadOnlyList<Principal> Principals, bool HasMore)> FindPrincipalsAsync(
        string baseObject,
        string text,
        PrincipalKinds kinds = PrincipalKinds.All,
        int limit = 0,
        CancellationToken cancellationToken = default)
    {
        using var search = Search(Principal.Request(baseObject, text, kinds, limit));
        var found = new List<Principal>();
        var tally = new ResultTally(_options);
        while (await search.ReadAnyAsync(tally, cancellationToken).ConfigureAwait(false) is { } item)
        {
            if (item is SearchItem.Entry { Value: var entry } && Principal.FromEntry(entry) is { } principal)
            {
                found.Add(principal);
            }
        }

        var hasMore = search.Response?.Result.ResultCode == ResultCode.SizeLimitExceeded;
        return !hasMore && search.Response is { Result.IsSuccess: false } failed
            ? throw new LdapResultException("search", failed.Result) { Controls = failed.Controls }
            : (found, hasMore);
    }

    /// <summary>
    /// The users, computers and groups with exactly this name: <c>DOMAIN\user</c>, <c>user@domain</c>, or <c>user</c>
    /// alone, below <paramref name="baseObject"/> as for <see cref="FindPrincipalsAsync"/>. More than one only for a
    /// name alone in several domains.
    /// </summary>
    /// <param name="baseObject">Where to search for a name alone, or for a <c>userPrincipalName</c>.</param>
    /// <param name="name">The name.</param>
    /// <param name="domains">
    /// Those of the forest (<see cref="GetForestDomainsAsync"/>), known by both of their names.
    /// </param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <remarks>
    /// For a domain that this server does not hold, the error is a referral: ask a global catalog, with an empty base and
    /// the same domains. For one that is not among them it finds nothing: ask a controller of that domain
    /// (<see cref="GetDomainTrustsAsync"/>).
    /// </remarks>
    /// <exception cref="ArgumentException">A part of the name is missing.</exception>
    public async Task<IReadOnlyList<Principal>> FindPrincipalsByNameAsync(
        string baseObject,
        string name,
        IReadOnlyList<ForestDomain> domains,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domains);
        var account = AccountName.TryParse(name)
            ?? throw new ArgumentException("no name of an account", nameof(name));
        if (account.Domain is null)
        {
            return await PrincipalsAsync(Principal.AccountRequest(baseObject, name)).ConfigureAwait(false);
        }

        if (account.IsUserPrincipalName
            && await PrincipalsAsync(Principal.UserPrincipalNameRequest(baseObject, name)).ConfigureAwait(false)
                is { Count: > 0 } found)
        {
            return found;
        }

        // Every account also has the name of its domain, which its userPrincipalName need not say.
        if (domains.FirstOrDefault(domain => domain.IsNamed(account.Domain)) is not { } known)
        {
            return [];
        }

        // On a global catalog, the search of a domain goes on in those below it.
        var accounts = await PrincipalsAsync(Principal.AccountRequest(known.NamingContext, account.User))
            .ConfigureAwait(false);
        return [.. accounts.Where(p => ForestDomain.OfEntry(domains, p.DistinguishedName) == known)];

        async Task<IReadOnlyList<Principal>> PrincipalsAsync(SearchRequest request) =>
            await ReadAllAsync(request, Principal.FromEntry, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The password of the local administrator of a computer that Windows LAPS manages, from its entry: the clear one,
    /// or else the encrypted one. Null when the entry has neither, or does not show them to this account.
    /// </summary>
    /// <param name="computerName">The distinguished name of the computer.</param>
    /// <param name="decrypt">
    /// Decrypts the blob: <c>DpapiNg.UnprotectAsync</c> of <c>Devolutions.IronMeta.Security</c>, with the options that
    /// say how to reach a domain controller, or <c>DpapiNg.UnprotectAsCurrentUserAsync</c>, which needs no password on a
    /// Windows computer of the domain. Its result is cleared.
    /// </param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <remarks>The clear one is as visible as the connection: use TLS, or a bind that encrypts.</remarks>
    /// <exception cref="LdapFormatException">A value is malformed.</exception>
    public async Task<LapsPassword?> ReadLapsPasswordAsync(
        string computerName,
        Func<byte[], CancellationToken, Task<byte[]>> decrypt,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(decrypt);
        var request = new SearchRequest(
            computerName,
            SearchScope.BaseObject,
            new Filter.Present("objectClass"),
            LapsPassword.AttributeName,
            LapsEncryptedPassword.AttributeName);
        var results = await SearchAsync(request, null, cancellationToken).ConfigureAwait(false);
        var entry = results.Entries.FirstOrDefault();
        if (entry?.Attribute(LapsPassword.AttributeName)?.FirstValue is { } json)
        {
            return LapsPassword.Parse(json);
        }

        if (entry?.Attribute(LapsEncryptedPassword.AttributeName)?.FirstValue is not { } value)
        {
            return null;
        }

        var plaintext = await decrypt(LapsEncryptedPassword.Decode(value).Blob, cancellationToken).ConfigureAwait(false);
        try
        {
            return LapsPassword.ParseDecrypted(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// The password of a group managed service account. Null when the entry has none, or does not show it to this account.
    /// </summary>
    /// <param name="accountName">The distinguished name of the account.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <remarks>
    /// The connection must be encrypted, with TLS or a bind that encrypts, or Active Directory does not give it.
    /// <see cref="ManagedAccount"/> logs in with it, and reads it again when it changes.
    /// </remarks>
    /// <exception cref="InvalidOperationException">The connection is not encrypted.</exception>
    /// <exception cref="LdapFormatException">The value is malformed.</exception>
    public async Task<ManagedPassword?> ReadManagedPasswordAsync(
        string accountName, CancellationToken cancellationToken = default)
    {
        if (!IsTls && !HasSaslLayer)
        {
            throw new InvalidOperationException("a managed password is read on an encrypted connection only");
        }

        var request = new SearchRequest(
            accountName, SearchScope.BaseObject, new Filter.Present("objectClass"), ManagedPassword.AttributeName);
        var results = await SearchAsync(request, null, cancellationToken).ConfigureAwait(false);
        if (results.Entries.FirstOrDefault()?.Attribute(ManagedPassword.AttributeName)?.FirstValue is not { } value)
        {
            return null;
        }

        try
        {
            return ManagedPassword.Decode(value);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(value);
        }
    }

    /// <summary>
    /// The domains of the forest, which every domain controller knows. Empty when the server has no configuration of a
    /// forest.
    /// </summary>
    /// <exception cref="LdapProtocolException">
    /// It shows none, as on the port of a global catalog: ask its LDAP port.
    /// </exception>
    public async Task<IReadOnlyList<ForestDomain>> GetForestDomainsAsync(CancellationToken cancellationToken = default)
    {
        var rootDse = await ReadRootDseAsync(cancellationToken).ConfigureAwait(false);
        if (rootDse.ConfigurationNamingContext is not { } configuration)
        {
            return [];
        }

        var domains = await ReadAllAsync(ForestDomain.Request(configuration), ForestDomain.FromEntry, cancellationToken)
            .ConfigureAwait(false);
        return domains.Count > 0
            ? domains
            : throw new LdapProtocolException(
                "the server shows no domain of the forest: a global catalog does so on its LDAP port only");
    }

    /// <summary>The optional features of the forest, and where they are enabled.</summary>
    public async Task<IReadOnlyList<OptionalFeature>> GetOptionalFeaturesAsync(
        CancellationToken cancellationToken = default)
    {
        var rootDse = await ReadRootDseAsync(cancellationToken).ConfigureAwait(false);
        return rootDse.ConfigurationNamingContext is { } configuration
            ? await ReadAllAsync(OptionalFeature.Request(configuration), OptionalFeature.FromEntry, cancellationToken)
                .ConfigureAwait(false)
            : [];
    }

    /// <summary>
    /// The trusts of the domain of this domain controller, inside its forest and outside: whose accounts can be used here
    /// (<see cref="DomainTrust.IsOutbound"/>), and where those of this domain can.
    /// The port of a global catalog does not show their short names.
    /// </summary>
    public async Task<IReadOnlyList<DomainTrust>> GetDomainTrustsAsync(CancellationToken cancellationToken = default)
    {
        var rootDse = await ReadRootDseAsync(cancellationToken).ConfigureAwait(false);
        var domain = rootDse.DefaultNamingContext ?? throw new LdapProtocolException("the server names no domain");
        return await ReadAllAsync(DomainTrust.Request(domain), DomainTrust.FromEntry, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// The sites of the forest, with their controllers, their subnets and the links between them. What it gives makes the
    /// requests that change them:
    /// <code>
    /// var topology = await client.GetSiteTopologyAsync();
    /// var subnet = SiteSubnet.Create(
    ///     topology.ConfigurationNamingContext, Subnet.Parse("10.1.0.0/16"), topology.FindSite("Paris"));
    /// await client.AddAsync(subnet.ToAddRequest());
    /// var link = topology.Links[0];
    /// if (link.ChangesTo(link with { IntervalMinutes = 15 }) is { } request)
    /// {
    ///     await client.ModifyAsync(request);
    /// }
    /// </code>
    /// </summary>
    /// <remarks>
    /// A subnet and a link are removed with <see cref="DeleteAsync"/>; a site is created and removed with
    /// <see cref="CreateSiteAsync"/> and <see cref="RemoveSiteAsync"/>.
    /// </remarks>
    public async Task<SiteTopology> GetSiteTopologyAsync(CancellationToken cancellationToken = default)
    {
        var rootDse = await ReadRootDseAsync(cancellationToken).ConfigureAwait(false);
        var configuration = rootDse.ConfigurationNamingContext
            ?? throw new LdapProtocolException("the server has no configuration of a forest");
        var results = await SearchPaged(SiteTopology.Request(configuration), 500).ToResultsAsync(cancellationToken)
            .ConfigureAwait(false);
        const string Attribute = SiteTopology.RangedAttribute;
        var entries = results.Entries.ToArray();
        for (var i = 0; i < entries.Length; i++)
        {
            if (entries[i].RangedAttribute(Attribute) is not { Range.High: not null })
            {
                continue;
            }

            var values = await ReadAllValuesAsync(entries[i].ObjectName, Attribute, null, cancellationToken)
                .ConfigureAwait(false);
            var others = entries[i].Attributes.Where(
                other => !other.AttributeType.StartsWith(Attribute, StringComparison.OrdinalIgnoreCase));
            entries[i] = entries[i] with { Attributes = [.. others, new(Attribute, values)] };
        }

        return SiteTopology.FromEntries(configuration, entries);
    }

    /// <summary>
    /// Creates a site with its settings and the container of its servers, and adds it to a link, without which its controllers
    /// do not replicate with others. When a step fails, removes what the others created.
    /// </summary>
    public async Task CreateSiteAsync(Site site, SiteLink? link = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(site);
        var created = new Stack<string>();
        try
        {
            foreach (var request in site.ToAddRequests())
            {
                await AddAsync(request, null, cancellationToken).ConfigureAwait(false);
                created.Push(request.Entry);
            }

            if (link?.ChangesTo(link with { Sites = [.. link.Sites, site.DistinguishedName] }) is { } change)
            {
                await ModifyAsync(change, null, cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            foreach (var dn in created)
            {
                try
                {
                    await DeleteAsync(dn, null, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception e) when (e is LdapResultException or IOException or TimeoutException or ObjectDisposedException)
                {
                    // What matters is why the site was not created.
                }
            }

            throw;
        }
    }

    /// <summary>
    /// Removes a site that has no controller; an error, with nothing removed, for one that has. Its subnets stay, without a
    /// site, and its links, without it.
    /// </summary>
    public async Task RemoveSiteAsync(string dn, CancellationToken cancellationToken = default)
    {
        var request = new SearchRequest(dn, SearchScope.SingleLevel, Filter.MatchAll, "objectClass");
        var children = await SearchAsync(request, null, cancellationToken).ConfigureAwait(false);

        // First the containers of servers: a server refuses to delete one that has any, and then nothing is lost.
        foreach (var child in children.Entries.OrderBy(entry => entry.Attribute("objectClass")?.StringValues
            .Contains("serversContainer", StringComparer.OrdinalIgnoreCase) != true))
        {
            await DeleteAsync(child.ObjectName, null, cancellationToken).ConfigureAwait(false);
        }

        await DeleteAsync(dn, null, cancellationToken).ConfigureAwait(false);
    }

    private async Task<IReadOnlyList<T>> ReadAllAsync<T>(
        SearchRequest request,
        Func<SearchResultEntry, T?> read,
        CancellationToken cancellationToken)
        where T : class
    {
        var results = await SearchAsync(request, null, cancellationToken).ConfigureAwait(false);
        return [.. results.Entries.Select(read).OfType<T>()];
    }

    /// <summary>
    /// A paged search: pages of <paramref name="pageSize"/> entries, each asked for as the previous one ends.
    /// </summary>
    /// <param name="request">The search.</param>
    /// <param name="pageSize">The entries in a page, at least one.</param>
    /// <param name="controls">Other controls, sent with every page.</param>
    public LdapPagedSearch SearchPaged(
        SearchRequest request,
        int pageSize = 1000,
        IReadOnlyList<Control>? controls = null)
    {
        ArgumentNullException.ThrowIfNull(request);

        // A page size of zero asks for no entry (RFC 2696): the search would succeed and find nothing.
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(pageSize);
        return new LdapPagedSearch(this, request, pageSize, controls ?? []);
    }

    /// <summary>Reads the rootDSE.</summary>
    public async Task<RootDse> ReadRootDseAsync(CancellationToken cancellationToken = default)
    {
        using var search = Search(RootDse.Request());
        SearchResultEntry? root = null;
        while (await search.ReadAsync(cancellationToken).ConfigureAwait(false) is { } item)
        {
            if (item is not SearchItem.Entry { Value: var entry })
            {
                continue;
            }

            // Any server is asked, before it has shown who it is: it does not get to send entries without end.
            root = root is null
                ? entry
                : throw new LdapProtocolException("more than one rootDSE entry");
        }

        return root is null ? throw new LdapProtocolException("no rootDSE entry") : RootDse.FromEntry(root);
    }

    /// <summary>
    /// The account this connection is bound as and all its groups: with a new connection, that checks a name and a password.
    /// </summary>
    /// <returns>
    /// Null when it is bound as nobody, which is a refused login: see <see cref="LogonIdentity.FromEntry"/>.
    /// </returns>
    public async Task<LogonIdentity?> GetLogonIdentityAsync(CancellationToken cancellationToken = default)
    {
        var results = await SearchAsync(LogonIdentity.Request(), null, cancellationToken).ConfigureAwait(false);
        return results.Entries is [var entry]
            ? LogonIdentity.FromEntry(entry)
            : throw new LdapProtocolException("not one rootDSE entry");
    }

    /// <summary>
    /// Asks a domain controller what it is, with an LDAP ping (MS-ADTS 6.3.3), for which it needs no bind: the names of
    /// its domain, its site and that of the client. Null when the server does not serve this domain, or is no domain
    /// controller.
    /// </summary>
    /// <param name="dnsDomain">The DNS name of the domain; null for the controller's own.</param>
    /// <param name="cancellationToken">Cancels the search.</param>
    public async Task<NetlogonResponse?> PingAsync(
        string? dnsDomain = null,
        CancellationToken cancellationToken = default)
    {
        var results = await SearchAsync(NetlogonResponse.Request(dnsDomain), null, cancellationToken)
            .ConfigureAwait(false);
        return results.Entries is [var entry, ..]
            && entry.Attribute(NetlogonResponse.AttributeName)?.FirstValue is { } value
                ? NetlogonResponse.Decode(value)
                : null;
    }

    /// <summary>
    /// Reads every value of an attribute of an entry, with ranged retrieval (MS-ADTS 3.1.1.3.1.3.3): Active Directory
    /// returns at most 1500 values, by default, of an attribute in a search, such as the members of a large group.
    /// </summary>
    /// <param name="dn">The entry.</param>
    /// <param name="attribute">The attribute.</param>
    /// <param name="pageSize">
    /// How many values to ask for in each search, of which the server may return fewer; null to let the server choose.
    /// </param>
    /// <param name="cancellationToken">Cancels the searches.</param>
    public async Task<IReadOnlyList<byte[]>> ReadAllValuesAsync(
        string dn,
        string attribute,
        int? pageSize = null,
        CancellationToken cancellationToken = default)
    {
        if (pageSize is { } size)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(size, nameof(pageSize));
        }

        // With this control, a last page that ends exactly at the last value is not an error.
        Control[] controls = [new Control(AdControlOids.RangeOption)];
        var values = new List<byte[]>();
        var tally = new ResultTally(_options);
        for (var low = 0u; ;)
        {
            var range = pageSize is { } count ? ValueRange.Sized(low, (uint)count) : ValueRange.From(low);
            var request = new SearchRequest(dn, SearchScope.BaseObject, Filter.MatchAll, range.Describe(attribute));
            var results = await SearchAsync(request, controls, tally, cancellationToken).ConfigureAwait(false);
            if (results.Entries is not [var entry, ..])
            {
                throw new LdapProtocolException($"no entry {dn}");
            }

            if (entry.RangedAttribute(attribute) is not var (found, returned))
            {
                // No value in this range: the attribute is empty, or the last range ended at the last value.
                return values;
            }

            // A range may come empty: a filtering proxy removes values.
            if (returned.Low != low || returned.High < low)
            {
                throw new LdapProtocolException($"the range {returned} of {attribute} does not go on from {low}");
            }

            values.AddRange(found.Values);
            if (returned.High is not { } high || high == uint.MaxValue)
            {
                return values;
            }

            low = high + 1;
        }
    }

    /// <summary>
    /// A DirSync search of Active Directory (MS-ADTS 3.1.1.3.4.1.3): what changed under the base of the request (a
    /// naming context) since the cookie, in as many rounds as the server needs.
    /// </summary>
    /// <returns>The changed entries, and the cookie to give the next call.</returns>
    public async Task<(IReadOnlyList<SearchResultEntry> Entries, byte[] Cookie)> DirSyncAsync(
        SearchRequest request,
        DirSyncFlags flags,
        byte[]? cookie = null,
        CancellationToken cancellationToken = default)
    {
        cookie ??= [];
        var entries = new List<SearchResultEntry>();
        var tally = new ResultTally(_options);
        while (true)
        {
            var control = Control.Create(new DirSyncRequest(new DirSyncRequestValue(flags, 0, cookie)), true);
            var round = await SearchAsync(request, [control], tally, cancellationToken).ConfigureAwait(false);
            entries.AddRange(round.Entries);
            var response = round.Controls.Find<DirSyncResponse>()
                ?? throw new LdapProtocolException("a DirSync search answered without its control");
            if (!response.MoreResults)
            {
                return (entries, response.Cookie);
            }

            if (response.Cookie.AsSpan().SequenceEqual(cookie))
            {
                throw new LdapProtocolException(
                    "a DirSync search with more results came back with the same cookie");
            }

            cookie = response.Cookie;
        }
    }

    public Task<LdapResponse> AddAsync(
        AddRequest request,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default) => RunAsync("add", request, controls, cancellationToken);

    public Task<LdapResponse> ModifyAsync(
        ModifyRequest request,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default) => RunAsync("modify", request, controls, cancellationToken);

    public Task<LdapResponse> DeleteAsync(
        string dn,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default) =>
        RunAsync("delete", new DelRequest(dn), controls, cancellationToken);

    /// <summary>Renames or moves an entry.</summary>
    public Task<LdapResponse> ModifyDnAsync(
        ModifyDnRequest request,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default) => RunAsync("modify DN", request, controls, cancellationToken);

    /// <summary>Whether the entry has this value of the attribute.</summary>
    public async Task<bool> CompareAsync(
        CompareRequest request,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default)
    {
        var message = await RequestAsync(request, controls, cancellationToken).ConfigureAwait(false);
        if (message.ProtocolOp is not CompareResponse { Result: var result })
        {
            throw new LdapProtocolException($"compare answered with {message.ProtocolOp.Name}");
        }

        return result.ResultCode == ResultCode.CompareTrue
            || (result.ResultCode == ResultCode.CompareFalse
                ? false
                : throw new LdapResultException("compare", result) { Controls = message.Controls });
    }

    /// <summary>
    /// Changes a password in Active Directory, knowing the old one. The connection must be encrypted, by TLS or a SASL
    /// layer: otherwise nothing is sent, unless <see cref="LdapClientOptions.AllowCleartextPassword"/> is set.
    /// </summary>
    public Task ChangePasswordAsync(
        string dn,
        string oldPassword,
        string newPassword,
        CancellationToken cancellationToken = default)
    {
        CheckEncrypted();
        return ModifyAsync(ModifyRequest.ChangePassword(dn, oldPassword, newPassword), null, cancellationToken);
    }

    /// <summary>
    /// Resets a password in Active Directory, which needs the "Reset Password" right on the account. The connection
    /// must be encrypted, as for <see cref="ChangePasswordAsync"/>.
    /// </summary>
    public Task ResetPasswordAsync(string dn, string newPassword, CancellationToken cancellationToken = default)
    {
        CheckEncrypted();
        return ModifyAsync(ModifyRequest.ResetPassword(dn, newPassword), null, cancellationToken);
    }

    /// <summary>Runs an extended operation. Throws unless its result is success.</summary>
    public async Task<(ExtendedResponse Response, IReadOnlyList<Control> Controls)> ExtendedAsync(
        ExtendedRequest request,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default)
    {
        var message = await RequestAsync(request, controls, cancellationToken).ConfigureAwait(false);
        if (message.ProtocolOp is not ExtendedResponse response)
        {
            throw new LdapProtocolException($"extended operation answered with {message.ProtocolOp.Name}");
        }

        return response.Result.IsSuccess
            ? (response, message.Controls)
            : throw new LdapResultException("extended operation", response.Result) { Controls = message.Controls };
    }

    /// <summary>
    /// The authorization identity of the connection (RFC 4532), such as <c>u:DOMAIN\user</c>; empty when anonymous.
    /// </summary>
    public async Task<string> WhoAmIAsync(CancellationToken cancellationToken = default)
    {
        var (response, _) = await ExtendedAsync(ExtendedRequest.WhoAmI(), null, cancellationToken)
            .ConfigureAwait(false);
        return response.DecodeWhoAmI();
    }

    /// <summary>
    /// Puts the connection in Active Directory's fast concurrent bind mode (MS-ADTS 3.1.1.3.4.2.1), before any bind:
    /// then <see cref="BindAsync"/> with <see cref="LdapAuthentication.Simple"/> checks a name and password without
    /// building a security context, and the connection stays anonymous. Other binds are refused. For validating many
    /// credentials on one connection, over TLS.
    /// </summary>
    public Task FastBindAsync(CancellationToken cancellationToken = default) =>
        ExtendedAsync(ExtendedRequest.FastBind(), null, cancellationToken);

    /// <summary>
    /// Sets the time to live of a dynamic object (RFC 2589), in seconds. Returns the one the server granted, which
    /// Active Directory raises to its minimum.
    /// </summary>
    public async Task<uint> RefreshTtlAsync(string dn, uint ttl, CancellationToken cancellationToken = default)
    {
        var (response, _) = await ExtendedAsync(ExtendedRequest.TtlRefresh(dn, ttl), null, cancellationToken)
            .ConfigureAwait(false);
        return TtlRefreshResponse.Decode(response).ResponseTtl;
    }

    /// <summary>
    /// Runs requests as one Active Directory batch (MS-ADTS 3.1.1.3.4.2.5): searches, adds, modifies and deletes run in
    /// order until one fails, which undoes the changes of the batch. <see cref="BatchResponse.Failure"/> names the
    /// request that failed, their message IDs being 1, 2, and so on.
    /// </summary>
    /// <remarks>
    /// Another operation fails the whole batch with <c>unwillingToPerform</c>. Domain controllers support batches
    /// without listing them in the rootDSE.
    /// </remarks>
    public async Task<BatchResponse> BatchAsync(
        IEnumerable<ProtocolOp> requests,
        CancellationToken cancellationToken = default)
    {
        LdapMessage[] messages = [.. requests.Select((request, index) => new LdapMessage(index + 1, request))];
        return await BatchAsync(messages, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// As <see cref="BatchAsync(IEnumerable{ProtocolOp}, CancellationToken)"/>, with requests that have controls.
    /// </summary>
    public async Task<BatchResponse> BatchAsync(
        IReadOnlyList<LdapMessage> requests,
        CancellationToken cancellationToken = default)
    {
        var (response, _) = await ExtendedAsync(ExtendedRequest.Batch(requests), null, cancellationToken)
            .ConfigureAwait(false);
        return BatchResponse.Decode(response);
    }

    public async ValueTask DisposeAsync() => await _connection.DisposeAsync().ConfigureAwait(false);

    private static void Check(LdapClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.ServerName);
    }

    /// <summary>
    /// Opens a connection and runs TLS over it, as the options say, for a client or for a proxy that relays the binds.
    /// </summary>
    internal static async Task<Transport> OpenAsync(
        Func<Task<ConnectedStream>> open,
        LdapClientOptions options,
        ConnectTimeout timeout)
    {
        Stream? stream = null;
        try
        {
            var connected = await open().ConfigureAwait(false);
            (stream, var isTls) = connected;
            if (options.Tls == LdapTlsMode.None || isTls)
            {
                return new Transport(stream, isTls, null, 1, connected.Credential, connected.KdcUrl);
            }

            var transport = stream;

            // Some streams do not cancel their reads.
            await using var closing = timeout.Token.Register(transport.Dispose).ConfigureAwait(false);
            var nextId = 1;
            if (options.Tls == LdapTlsMode.StartTls)
            {
                await StartTlsAsync(stream, nextId++, timeout.Token).ConfigureAwait(false);
            }

            var tls = await Tls.ConnectAsync(stream, options.ServerName, options.TlsOptions, timeout)
                .ConfigureAwait(false);
            stream = tls;
            var binding = tls.RemoteCertificate is { } certificate
                ? TlsChannelBinding.ServerEndPoint(certificate)
                : null;
            return new Transport(stream, true, binding, nextId, connected.Credential, connected.KdcUrl);
        }
        catch (Exception e)
        {
            if (stream is not null)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }

            if (ConnectError(e, options, timeout) is { } error)
            {
                throw error;
            }

            throw;
        }
    }

    internal static Exception? ConnectError(Exception e, LdapClientOptions options, ConnectTimeout timeout)
    {
        if (e is not (OperationCanceledException or IOException or ObjectDisposedException))
        {
            return null;
        }

        return timeout.HasExpired ? new TimeoutException($"no LDAP connection to {options.ServerName} in time", e)
            : timeout.Caller.IsCancellationRequested && e is not OperationCanceledException
                ? new OperationCanceledException("the connection was given up", e, timeout.Caller)
                : null;
    }

    internal static async Task<LdapClient> SetUpAsync(
        Func<Task<ConnectedStream>> open,
        LdapClientOptions options,
        ConnectTimeout timeout)
    {
        var transport = await OpenAsync(open, options, timeout).ConfigureAwait(false);
        var connection = new Connection(transport.Stream, transport.NextMessageId, options.MaxUnreadBytes);
        var client = new LdapClient(options, connection, transport);
        try
        {
            if (options.Authentication is { } authentication)
            {
                await client.BindAsync(authentication, timeout).ConfigureAwait(false);
            }

            return client;
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>The bind of a new connection, which ends with the time to set it up.</summary>
    internal async Task BindAsync(LdapAuthentication authentication, ConnectTimeout timeout)
    {
        try
        {
            // Some streams do not cancel their reads.
            await using var closing = timeout.Token
                .Register(() => _connection.Close("the time to connect is over"))
                .ConfigureAwait(false);
            await BindAsync(authentication, timeout.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (ConnectError(e, _options, timeout) is { } error)
        {
            throw error;
        }
    }

    private static async Task StartTlsAsync(Stream stream, int messageId, CancellationToken cancellationToken)
    {
        var request = new LdapMessage(messageId, ExtendedRequest.StartTls()).Encode();
        await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        var framer = new Framer();
        Received received;
        while (!framer.TryRead(out received))
        {
            var count = await stream.ReadAsync(framer.GetMemory(), cancellationToken).ConfigureAwait(false);
            if (count == 0)
            {
                throw new LdapConnectionClosedException("the server closed it instead of starting TLS");
            }

            framer.Advance(count);
        }

        var message = received.Message ?? throw received.Error!;
        if (message.IsUnsolicited)
        {
            throw new LdapConnectionClosedException(Connection.DisconnectionReason(message));
        }

        if (message.MessageId != messageId || message.ProtocolOp is not ExtendedResponse response)
        {
            throw new LdapProtocolException("StartTLS answered with another operation");
        }

        StartTls.CheckResponse(response);
        if (!framer.IsEmpty)
        {
            // The client speaks first in TLS: these bytes would pass for a message that TLS carried.
            throw new LdapProtocolException("the server sent data in clear after its StartTLS response");
        }
    }

    private async Task<LdapResponse> RunAsync(
        string name,
        ProtocolOp operation,
        IReadOnlyList<Control>? controls,
        CancellationToken cancellationToken)
    {
        var message = await RequestAsync(operation, controls, cancellationToken).ConfigureAwait(false);
        if (message.ProtocolOp is not ResultResponse { Result: var result })
        {
            throw new LdapProtocolException($"{name} answered with {message.ProtocolOp.Name}");
        }

        return result.IsSuccess
            ? new LdapResponse(result, message.Controls)
            : throw new LdapResultException(name, result) { Controls = message.Controls };
    }

    /// <summary>Active Directory refuses a password on a connection in clear, but only once it has it.</summary>
    private void CheckEncrypted()
    {
        if (!IsTls && !HasSaslLayer && !_options.AllowCleartextPassword)
        {
            throw new InvalidOperationException(
                "without TLS or a SASL layer the new password would go in clear (AllowCleartextPassword)");
        }
    }

    private async ValueTask<Bind> CreateBindAsync(
        LdapAuthentication authentication,
        CancellationToken cancellationToken)
    {
        switch (authentication)
        {
            case LdapAuthentication.SimpleBind simple:
                if (!IsTls && !_options.AllowCleartextPassword)
                {
                    throw new InvalidOperationException(
                        "a simple bind without TLS sends the password in clear (AllowCleartextPassword)");
                }

                if (_credential is not { } account)
                {
                    return Bind.Simple(simple.Name, simple.Password);
                }

                ArgumentException.ThrowIfNullOrEmpty(account.UserName);
                return Bind.Simple(
                    account.Domain.Length > 0 ? $@"{account.Domain}\{account.UserName}" : account.UserName,
                    account.Password);
            case LdapAuthentication.ExternalBind external:
                if (_channelBinding is null || _options.TlsOptions.ClientCertificate is null)
                {
                    throw new InvalidOperationException(
                        "a SASL EXTERNAL bind needs TLS and a client certificate (LdapTlsOptions.ClientCertificate)");
                }

                return Bind.External(external.AuthorizationId);
            case LdapAuthentication.SaslBind { Credentials: var credentials }:
                var serverName = credentials.ServicePrincipalName is null
                    ? await FindServerNameAsync(cancellationToken).ConfigureAwait(false)
                    : _options.ServerName;
                return Bind.Sasl(ForConnection(credentials), serverName, CreateSaslOptions());
            case LdapAuthentication.SicilyBind { Credentials: var credentials }:
                return Bind.Sicily(ForConnection(credentials), _options.ServerName, CreateSaslOptions());
            default:
                return Bind.Anonymous();
        }
    }

    /// <summary>The credentials, but for those that came with the connection.</summary>
    private LdapCredentials ForConnection(LdapCredentials credentials) => new()
    {
        Package = credentials.Package,

        // As ClientSecurityOptions.For: only the portable library takes what comes with a connection.
        Backend = credentials.Backend == SecurityBackend.System
            && (_credential is not null || (_kdcUrl is not null && !credentials.UseCurrentUser))
                ? SecurityBackend.Portable
                : credentials.Backend,
        Credential = _credential ?? credentials.Credential,
        UseCurrentUser = credentials.UseCurrentUser && _credential is null,
        KdcUrl = _kdcUrl ?? credentials.KdcUrl,
        KdcCertificateAuthorities = credentials.KdcCertificateAuthorities,
        ServicePrincipalName = credentials.ServicePrincipalName,
        SecurityContextFactory = credentials.SecurityContextFactory ?? SspiSecurityContextFactory.Instance,
    };

    private SaslOptions CreateSaslOptions() => new()
    {
        Mechanism = _options.SaslMechanism,
        SecurityLayer = IsTls ? SecurityLayer.None : _options.SecurityLayer,
        ChannelBinding = _options.ChannelBinding ? _channelBinding : null,
    };

    /// <summary>
    /// The name to authenticate the server by, for its service principal name. The rootDSE gives the full name, which
    /// Kerberos needs; but on a connection that nothing authenticates yet, anyone on the network can choose that name,
    /// and have the client trust another server. It then only completes a short name, or replaces an address.
    /// </summary>
    private async ValueTask<string> FindServerNameAsync(CancellationToken cancellationToken)
    {
        var given = _options.ServerName;
        var isAuthenticated = IsTls && !_options.TlsOptions.TrustServerCertificate;
        var isAddress = IPAddress.TryParse(given, out _);
        if (!isAuthenticated && !isAddress && given.Contains('.'))
        {
            return given;
        }

        var found = (await ReadRootDseAsync(cancellationToken).ConfigureAwait(false)).DnsHostName;
        return found is not null
            && (isAuthenticated || isAddress || found.Split('.')[0].Equals(given, StringComparison.OrdinalIgnoreCase))
                ? found
                : given;
    }

    private async Task RunBindAsync(Bind bind, CancellationToken cancellationToken)
    {
        var request = await bind.StartAsync(cancellationToken).ConfigureAwait(false);
        var isWaiting = false;
        LdapResult? final = null;
        try
        {
            while (true)
            {
                var route = _connection.Send(request, [], isBind: true);
                isWaiting = true;
                ClearCredentials(request);
                var (message, _) = await route.ReadAsync(_options.OperationTimeout, cancellationToken).ConfigureAwait(false);
                var response = message.ProtocolOp as BindResponse
                    ?? throw new LdapProtocolException($"bind answered with {message.ProtocolOp.Name}");
                isWaiting = false;
                final = bind.IsFinalResponse(response) ? response.Result : null;
                switch (await bind.HandleResponseAsync(response, cancellationToken).ConfigureAwait(false))
                {
                    case BindStep.Send next:
                        _connection.ContinueBind();
                        request = next.Request;
                        break;
                    case BindStep.Done done:
                        _connection.EndBind(done.SecurityLayer);
                        return;
                }
            }
        }
        catch
        {
            if (isWaiting)
            {
                _connection.Close("a bind was given up before the server answered it");
            }
            else if (final is null)
            {
                // The client gave up between two steps.
                _connection.GiveUpBind();
            }
            else if (final.IsSuccess)
            {
                _connection.Close("the client did not accept the server's answer to a bind");
            }
            else
            {
                _connection.EndBind(null);
            }

            throw;
        }
    }

    /// <summary>The request is encoded: the password of a simple bind is not needed any more.</summary>
    private static void ClearCredentials(BindRequest request)
    {
        if (request.Authentication is BindAuthentication.Simple { Password: var password })
        {
            CryptographicOperations.ZeroMemory(password);
        }
    }
}

/// <summary>An open connection to a server.</summary>
/// <param name="Stream">The connection.</param>
/// <param name="IsTls">Whether TLS protects it.</param>
/// <param name="ChannelBinding">That of the server's certificate, when TLS was run here.</param>
/// <param name="NextMessageId">The message ID of the next request.</param>
/// <param name="Credential">The account to authenticate with on it, if it came with one.</param>
/// <param name="KdcUrl">The KDC for it, if it came with one.</param>
internal readonly record struct Transport(
    Stream Stream,
    bool IsTls,
    byte[]? ChannelBinding,
    int NextMessageId,
    NetworkCredential? Credential,
    Uri? KdcUrl);
