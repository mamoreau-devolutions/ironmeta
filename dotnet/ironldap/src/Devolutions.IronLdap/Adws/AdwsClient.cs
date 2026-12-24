using System.Runtime.CompilerServices;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Adws;

/// <summary>
/// A client of Active Directory Web Services: the directory over SOAP, on port 9389, for a network that lets only that port
/// through. It takes the same searches and changes as <see cref="LdapClient"/>, and gives the same entries.
/// </summary>
/// <remarks>
/// Each service has its own session, opened when it is first used, and again after one was lost. A session answers one request
/// at a time: others wait for their turn. After an exception other than <see cref="AdwsFaultException"/>, the session is closed,
/// and the searches in progress with it. A request is never sent twice: a change that ended with such an exception may have been
/// made.
/// </remarks>
public sealed partial class AdwsClient : IAsyncDisposable
{
    private readonly AdwsClientOptions _options;
    private readonly CapturedUser? _user;
    private readonly Slot _resource;
    private readonly Slot _factory;
    private readonly Slot _enumeration;
    private readonly Slot _accounts;
    private readonly Slot _topology;
    private bool _isDisposed;

    /// <summary>
    /// This connects to nothing yet. Credentials of the current Windows user are those of the thread that calls it.
    /// </summary>
    public AdwsClient(AdwsClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.ServerName);
        ArgumentNullException.ThrowIfNull(options.Credentials);
        if (CurrentUser.IsAskedBy(options.Credentials) && CurrentUser.Capture() is { } user)
        {
            _user = user;
            options = options with { Credentials = CurrentUser.For(user, options.Credentials) };
        }

        _options = options;
        _resource = new(options, AdwsService.Resource);
        _factory = new(options, AdwsService.ResourceFactory);
        _enumeration = new(options, AdwsService.Enumeration);
        _accounts = new(options, AdwsService.AccountManagement);
        _topology = new(options, AdwsService.TopologyManagement);
    }

    /// <summary>Reads one object.</summary>
    /// <param name="reference">A DN, a GUID, or the empty name for the root DSE.</param>
    /// <param name="attributes">
    /// Null, none or <c>*</c> for those that LDAP gives by default. A name may have a range of values: see
    /// <see cref="ValueRange.Describe"/>. An attribute that the object does not have is absent from the result; Active Directory
    /// refuses one that its schema does not have.
    /// </param>
    /// <param name="controls">The LDAP controls.</param>
    /// <param name="cancellationToken">Gives the request up, and closes the session.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    /// <exception cref="AdwsLogonException">The server refused the credentials.</exception>
    public async Task<AdwsObject> GetAsync(
        string reference,
        IReadOnlyList<string>? attributes = null,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        var request = AdwsProtocol.Get(
            _resource.Address, NewId(), _options.DirectoryPort, reference, attributes ?? [], controls ?? []);
        var (response, _, _) = await _resource.ExchangeAsync(request, null, cancellationToken).ConfigureAwait(false);
        return AdwsProtocol.ReadObject(response);
    }

    /// <summary>Changes the attributes of an object: all the changes, or none.</summary>
    /// <remarks>
    /// The web services want values as text or as bytes, as the attribute has them. An attribute is sent as bytes when one of its
    /// values cannot be text; add <c>;binary</c> to the name of another one whose values are bytes.
    /// </remarks>
    /// <param name="request">The changes. The object may be a GUID.</param>
    /// <param name="controls">The LDAP controls.</param>
    /// <param name="cancellationToken">Gives the request up, and closes the session.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    /// <exception cref="ArgumentException">The web services do not have one of the changes.</exception>
    public Task ModifyAsync(
        ModifyRequest request,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default) => ChangeAsync(
            AdwsProtocol.Modify(_resource.Address, NewId(), _options.DirectoryPort, request, controls ?? []),
            cancellationToken);

    /// <summary>Gives an object another relative DN, or another parent.</summary>
    /// <param name="request">
    /// The names. The object and the parent may be GUIDs. The value of the old name is always removed:
    /// <see cref="ModifyDnRequest.DeleteOldRdn"/> has to be set.
    /// </param>
    /// <param name="controls">The LDAP controls.</param>
    /// <param name="cancellationToken">Gives the request up, and closes the session.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public Task RenameAsync(
        ModifyDnRequest request,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default) => ChangeAsync(
            AdwsProtocol.Rename(_resource.Address, NewId(), _options.DirectoryPort, request, controls ?? []),
            cancellationToken);

    /// <summary>Deletes an object, by DN or GUID.</summary>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public Task DeleteAsync(
        string reference,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default) => ChangeAsync(
            AdwsProtocol.Delete(_resource.Address, NewId(), _options.DirectoryPort, reference, controls ?? []),
            cancellationToken);

    /// <summary>Creates an object, with values as <see cref="ModifyAsync"/> takes them, and gives its GUID.</summary>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    public async Task<string> AddAsync(
        AddRequest request,
        IReadOnlyList<Control>? controls = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        var message = AdwsProtocol.Create(
            _factory.Address, NewId(), _options.DirectoryPort, request, controls ?? []);
        var (response, _, _) = await _factory.ExchangeAsync(message, null, cancellationToken).ConfigureAwait(false);
        return AdwsProtocol.ReadCreated(response);
    }

    /// <summary>Gives every object of a search, within the limits of the options.</summary>
    /// <param name="request">As for <see cref="SearchPagesAsync"/>.</param>
    /// <param name="options">The defaults when null.</param>
    /// <param name="cancellationToken">Gives the search up.</param>
    /// <exception cref="LdapLimitExceededException">There are more results than the limits allow.</exception>
    public async Task<IReadOnlyList<AdwsObject>> SearchAsync(
        SearchRequest request,
        AdwsSearchOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var objects = new List<AdwsObject>();
        long bytes = 0;
        await foreach (var (page, size) in PullAsync(request, options, cancellationToken).ConfigureAwait(false))
        {
            objects.AddRange(page.Objects);
            bytes += size;
            if (objects.Count > _options.MaxResults || bytes > _options.MaxResultBytes)
            {
                throw new LdapLimitExceededException("the search has more results than the options allow");
            }
        }

        return objects;
    }

    /// <summary>
    /// Gives the objects of a search as the server sends them. A page may be empty before the last one. Leaving the loop ends
    /// the search.
    /// </summary>
    /// <param name="request">
    /// The base, the scope, the filter and the attributes are used. The base may be a GUID.
    /// </param>
    /// <param name="options">The defaults when null.</param>
    /// <param name="cancellationToken">Gives the search up.</param>
    /// <exception cref="AdwsFaultException">The server refused.</exception>
    /// <exception cref="AdwsLogonException">The server refused the credentials.</exception>
    public async IAsyncEnumerable<AdwsPage> SearchPagesAsync(
        SearchRequest request,
        AdwsSearchOptions? options = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await foreach (var (page, _) in PullAsync(request, options, cancellationToken).ConfigureAwait(false))
        {
            yield return page;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (!_isDisposed)
        {
            _isDisposed = true;
            await _resource.DisposeAsync().ConfigureAwait(false);
            await _factory.DisposeAsync().ConfigureAwait(false);
            await _enumeration.DisposeAsync().ConfigureAwait(false);
            await _accounts.DisposeAsync().ConfigureAwait(false);
            await _topology.DisposeAsync().ConfigureAwait(false);
            _user?.Dispose();
        }
    }

    private async Task ChangeAsync(SoapMessage request, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        var (response, _, _) = await _resource.ExchangeAsync(request, null, cancellationToken).ConfigureAwait(false);
        response.Check();
    }

    /// <summary>The identifier of a request, which only has to differ from the others.</summary>
    private static string NewId() => $"urn:uuid:{Guid.NewGuid()}";

    private async IAsyncEnumerable<(AdwsPage Page, long Size)> PullAsync(
        SearchRequest request,
        AdwsSearchOptions? options,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        options ??= new AdwsSearchOptions();
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.PageSize, nameof(options));
        var (to, port) = (_enumeration.Address, _options.DirectoryPort);
        var start = AdwsProtocol.Enumerate(to, NewId(), port, request, options.Sort);
        var (response, _, session) = await _enumeration.ExchangeAsync(start, null, cancellationToken)
            .ConfigureAwait(false);
        var context = AdwsProtocol.ReadContext(response);
        var isOpen = true;
        try
        {
            while (isOpen)
            {
                var pull = AdwsProtocol.Pull(to, NewId(), port, context, options.PageSize, options.Controls);
                (response, var size, _) = await _enumeration.ExchangeAsync(pull, session, cancellationToken)
                    .ConfigureAwait(false);
                AdwsPage page;
                try
                {
                    page = AdwsProtocol.ReadPage(response);
                }
                catch (AdwsFaultException)
                {
                    // The server has ended it.
                    isOpen = false;
                    throw;
                }

                context = page.Context ?? context;
                isOpen = !page.IsLast;
                yield return (page, size);
            }
        }
        finally
        {
            if (isOpen && !session.IsClosed)
            {
                try
                {
                    // The caller waits for this one no more than for another request, even when it gave the search up.
                    var release = AdwsProtocol.Release(to, NewId(), port, context);
                    await _enumeration.ExchangeAsync(release, session, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception e) when (AdwsSession.IsLoss(e))
                {
                    // The search has ended with its session.
                }
            }
        }
    }

    /// <summary>The place of the session with a service.</summary>
    private sealed class Slot(AdwsClientOptions options, AdwsService service) : IAsyncDisposable
    {
        private readonly SemaphoreSlim _turn = new(1);
        private AdwsSession? _session;

        public string Address { get; } = service.GetAddress(options.ServerName, options.Port);

        /// <summary>
        /// Sends a request and gives the answer, with its size and the session that it came by.
        /// </summary>
        /// <param name="request">The request.</param>
        /// <param name="within">The session that the request is about; null for any, opened when there is none.</param>
        /// <param name="cancellationToken">Gives the request up.</param>
        public async Task<(SoapMessage Response, long Size, AdwsSession Session)> ExchangeAsync(
            SoapMessage request,
            AdwsSession? within,
            CancellationToken cancellationToken)
        {
            await _turn.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (within is { IsClosed: true })
                {
                    throw new LdapConnectionClosedException("the session of the search is lost");
                }

                var session = within ?? _session;
                if (session is null or { IsClosed: true })
                {
                    session = _session = await AdwsSession.OpenAsync(options, Address, cancellationToken)
                        .ConfigureAwait(false);
                }

                var (response, size) = await session.ExchangeAsync(request, options.OperationTimeout, cancellationToken)
                    .ConfigureAwait(false);
                return (response, size, session);
            }
            finally
            {
                _turn.Release();
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (_session is { } session)
            {
                await session.DisposeAsync().ConfigureAwait(false);
            }

            _turn.Dispose();
        }
    }
}
