using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap;

/// <summary>One result of a search.</summary>
public abstract record SearchItem
{
    private SearchItem()
    {
    }

    public sealed record Entry(SearchResultEntry Value) : SearchItem;

    /// <summary>A continuation reference: URLs, alternatives of one another, where the search can go on.</summary>
    public sealed record Reference(IReadOnlyList<string> Uris) : SearchItem;
}

/// <summary>The final result of an operation and the controls of its response.</summary>
public sealed record LdapResponse(LdapResult Result, IReadOnlyList<Control> Controls);

/// <summary>Everything a search returned.</summary>
/// <param name="Entries">The entries found.</param>
/// <param name="References">The continuation references: each a list of alternative URLs.</param>
/// <param name="Result">The final result.</param>
/// <param name="Controls">The controls of the final result.</param>
public sealed record LdapSearchResults(
    IReadOnlyList<SearchResultEntry> Entries,
    IReadOnlyList<IReadOnlyList<string>> References,
    LdapResult Result,
    IReadOnlyList<Control> Controls);

/// <summary>
/// The responses to a request sent with <see cref="LdapClient.Send"/>. Disposed before the final one, it abandons the
/// request.
/// </summary>
public sealed class LdapExchange : IDisposable
{
    private readonly Connection _connection;
    private readonly Route _route;
    private bool _isOver;
    private volatile bool _isGivenUp;

    internal LdapExchange(Connection connection, Route route, TimeSpan? timeout)
    {
        _connection = connection;
        _route = route;
        Timeout = timeout;
    }

    /// <summary>The message ID of the request on this connection.</summary>
    public int MessageId => _route.MessageId;

    /// <summary>
    /// How long to wait for each response: <see cref="LdapClientOptions.OperationTimeout"/> unless changed. Null for a
    /// request that may stay quiet, such as a change notification search.
    /// </summary>
    public TimeSpan? Timeout { get; set; }

    /// <summary>
    /// The next response, the final one last; null after it. After <see cref="TimeoutException"/> or a cancellation the
    /// request is still in progress: call this again to go on waiting. Disposed before the final one, this throws
    /// <see cref="InvalidOperationException"/>.
    /// </summary>
    public ValueTask<LdapMessage?> ReadAsync(CancellationToken cancellationToken = default) =>
        ReadAsync(null, cancellationToken);

    /// <summary>
    /// The next response, counted. Past the limits the request is still in progress: dispose this.
    /// </summary>
    internal async ValueTask<LdapMessage?> ReadAsync(ResultTally? tally, CancellationToken cancellationToken)
    {
        if (_isOver)
        {
            return null;
        }

        if (_isGivenUp)
        {
            throw GivenUp();
        }

        var (message, size) = await _route.ReadAsync(Timeout, cancellationToken).ConfigureAwait(false);
        _isOver = message.ProtocolOp.IsFinalResponse();
        tally?.Add(message, size);
        return message;
    }

    public void Dispose()
    {
        if (!_isOver && !_isGivenUp)
        {
            _isGivenUp = true;
            _connection.Abandon(_route);
        }
    }

    /// <summary>What a reader gets after a dispose before the end: no more results is not the same as all of them.</summary>
    internal static InvalidOperationException GivenUp() => new("the request was given up");
}

/// <summary>
/// A search in progress. Disposing it before the end abandons the search; so does leaving its enumeration.
/// </summary>
public sealed class LdapSearch : IAsyncEnumerable<SearchItem>, IDisposable
{
    private readonly LdapExchange _exchange;
    private readonly LdapClientOptions _options;

    internal LdapSearch(LdapExchange exchange, LdapClientOptions options)
    {
        _exchange = exchange;
        _options = options;
    }

    /// <inheritdoc cref="LdapExchange.MessageId"/>
    public int MessageId => _exchange.MessageId;

    /// <inheritdoc cref="LdapExchange.Timeout"/>
    public TimeSpan? Timeout
    {
        get => _exchange.Timeout;
        set => _exchange.Timeout = value;
    }

    /// <summary>The final result, once the search is over.</summary>
    public LdapResponse? Response { get; private set; }

    /// <summary>
    /// The next entry or reference; null once the search is done. Throws <see cref="LdapResultException"/> when it ends
    /// with a result other than success. After <see cref="TimeoutException"/> or a cancellation the search is still in
    /// progress: call this again to go on waiting.
    /// </summary>
    public async ValueTask<SearchItem?> ReadAsync(CancellationToken cancellationToken = default)
    {
        var item = await ReadAnyAsync(null, cancellationToken).ConfigureAwait(false);
        return item is null && Response is { Result.IsSuccess: false } failed
            ? throw new LdapResultException("search", failed.Result) { Controls = failed.Controls }
            : item;
    }

    /// <summary>
    /// Reads the rest of the search. Throws <see cref="LdapSearchException"/>, with what was found, when it ends with a
    /// result other than success, such as <c>sizeLimitExceeded</c>, and <see cref="LdapLimitExceededException"/> past
    /// <see cref="LdapClientOptions.MaxResults"/>.
    /// </summary>
    public Task<LdapSearchResults> ToResultsAsync(CancellationToken cancellationToken = default) =>
        ToResultsAsync(new ResultTally(_options), cancellationToken);

    internal async Task<LdapSearchResults> ToResultsAsync(ResultTally tally, CancellationToken cancellationToken)
    {
        using (this)
        {
            var collector = new SearchCollector();
            while (await ReadAnyAsync(tally, cancellationToken).ConfigureAwait(false) is { } item)
            {
                collector.Add(item);
            }

            return collector.Finish(Response);
        }
    }

    public async IAsyncEnumerator<SearchItem> GetAsyncEnumerator(CancellationToken cancellationToken = default)
    {
        using (this)
        {
            while (await ReadAsync(cancellationToken).ConfigureAwait(false) is { } item)
            {
                yield return item;
            }
        }
    }

    public void Dispose() => _exchange.Dispose();

    /// <summary>The next result; null at the end, whatever the final result.</summary>
    internal async ValueTask<SearchItem?> ReadAnyAsync(ResultTally? tally, CancellationToken cancellationToken)
    {
        while (await _exchange.ReadAsync(tally, cancellationToken).ConfigureAwait(false) is { } message)
        {
            switch (message.ProtocolOp)
            {
                case SearchResultEntry entry:
                    return new SearchItem.Entry(entry);
                case SearchResultReference reference:
                    return new SearchItem.Reference(reference.Uris);
                case IntermediateResponse:
                    break;
                case SearchResultDone done:
                    Response = new LdapResponse(done.Result, message.Controls);
                    return null;
                case var other:
                    throw new LdapProtocolException($"search answered with {other.Name}");
            }
        }

        return null;
    }
}

/// <summary>
/// A paged search (RFC 2696): goes through the entries of every page, asking for the next one as the previous one ends.
/// </summary>
public sealed class LdapPagedSearch : IAsyncEnumerable<SearchItem>, IDisposable
{
    private readonly object _gate = new();
    private readonly LdapClient _client;
    private readonly SearchRequest _request;
    private readonly int _pageSize;
    private readonly IReadOnlyList<Control> _controls;
    private LdapSearch? _current;
    private byte[] _cookie = [];
    private bool _isOver;
    private bool _isGivenUp;

    internal LdapPagedSearch(LdapClient client, SearchRequest request, int pageSize, IReadOnlyList<Control> controls)
    {
        _client = client;
        _request = request;
        _pageSize = pageSize;
        _controls = controls;
    }

    /// <summary>The number of pages received so far.</summary>
    public int Pages { get; private set; }

    /// <summary>The final result of the last page read, once it is over.</summary>
    public LdapResponse? Response { get; private set; }

    /// <summary>
    /// The next entry or reference of any page; null after the last page. Throws <see cref="LdapResultException"/> when
    /// a page ends with a result other than success.
    /// </summary>
    public async ValueTask<SearchItem?> ReadAsync(CancellationToken cancellationToken = default)
    {
        var item = await ReadAnyAsync(null, cancellationToken).ConfigureAwait(false);
        return item is null && Response is { Result.IsSuccess: false } failed
            ? throw new LdapResultException("search", failed.Result) { Controls = failed.Controls }
            : item;
    }

    /// <summary>
    /// Reads every page left. Throws <see cref="LdapSearchException"/> and <see cref="LdapLimitExceededException"/> as a
    /// search does: the limits are for all the pages together.
    /// </summary>
    public async Task<LdapSearchResults> ToResultsAsync(CancellationToken cancellationToken = default)
    {
        using (this)
        {
            var collector = new SearchCollector();
            var tally = new ResultTally(_client.Options);
            while (await ReadAnyAsync(tally, cancellationToken).ConfigureAwait(false) is { } item)
            {
                collector.Add(item);
            }

            return collector.Finish(Response);
        }
    }

    public async IAsyncEnumerator<SearchItem> GetAsyncEnumerator(CancellationToken cancellationToken = default)
    {
        using (this)
        {
            while (await ReadAsync(cancellationToken).ConfigureAwait(false) is { } item)
            {
                yield return item;
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _isGivenUp = !_isOver;
            _current?.Dispose();
        }
    }

    /// <summary>The page in progress, asked for now if there is none.</summary>
    private LdapSearch Current()
    {
        lock (_gate)
        {
            return _isGivenUp
                ? throw LdapExchange.GivenUp()
                : _current ??= _client.Search(
                    _request,
                    [.. _controls, Control.Create(new PagedResults(_pageSize, _cookie), true)]);
        }
    }

    private async ValueTask<SearchItem?> ReadAnyAsync(ResultTally? tally, CancellationToken cancellationToken)
    {
        while (!_isOver)
        {
            var current = Current();
            if (await current.ReadAnyAsync(tally, cancellationToken).ConfigureAwait(false) is { } item)
            {
                return item;
            }

            Response = current.Response;
            _current = null;
            Pages++;
            var isSuccess = Response?.Result.IsSuccess == true;

            // Over also when the control cannot be read: this page would come again.
            _isOver = true;
            var page = isSuccess ? Response!.Controls.Find<PagedResults>() : null;
            if (page is { HasMore: true })
            {
                _cookie = page.Cookie;
                _isOver = false;
                continue;
            }

            if (isSuccess && page is null && _cookie.Length > 0)
            {
                // The first page may lack it: Active Directory pages everything but its rootDSE.
                throw new LdapProtocolException(
                    "a page of a search came without its control: the entries after it are missing");
            }
        }

        return null;
    }
}

/// <summary>Gathers the results of a search.</summary>
internal sealed class SearchCollector
{
    private readonly List<SearchResultEntry> _entries = [];
    private readonly List<IReadOnlyList<string>> _references = [];

    public void Add(SearchItem item)
    {
        if (item is SearchItem.Entry entry)
        {
            _entries.Add(entry.Value);
        }
        else if (item is SearchItem.Reference reference)
        {
            _references.Add(reference.Uris);
        }
    }

    public LdapSearchResults Finish(LdapResponse? response)
    {
        if (response is null)
        {
            throw new InvalidOperationException("the search was given up, or its results already read");
        }

        var results = new LdapSearchResults(_entries, _references, response.Result, response.Controls);
        return response.Result.IsSuccess ? results : throw new LdapSearchException(results);
    }
}
