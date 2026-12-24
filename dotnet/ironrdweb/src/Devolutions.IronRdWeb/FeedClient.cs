using Devolutions.IronRdWeb.Pdu;

namespace Devolutions.IronRdWeb;

/// <summary>An HTTP client: gets one URL.</summary>
/// <remarks>
/// <list type="bullet">
/// <item>It does not follow redirects, and keeps no cookies: <see cref="FeedSession"/> does, and knows who may have
/// what.</item>
/// <item>It checks the certificate of the server.</item>
/// <item>It logs in after a 401 (NTLM, Kerberos, Basic), when <see cref="FeedRequest.AllowCredentials"/> is set and only
/// then.</item>
/// <item>It reads no more than a little over <see cref="FeedRequest.MaxLength"/> bytes of a body.</item>
/// </list>
/// </remarks>
public interface IFeedHttp
{
    Task<FeedResponse> GetAsync(FeedRequest request, CancellationToken cancellationToken = default);
}

/// <summary>A feed, and where it came from.</summary>
/// <param name="Feed">What is in it.</param>
/// <param name="Url">After redirects. The relative links of the feed start here.</param>
public sealed record FeedWorkspace(Feed Feed, Uri Url);

/// <summary>Gets a feed and its files through an <see cref="IFeedHttp"/>, such as <see cref="FeedHttpClient"/>.</summary>
/// <example>
/// <code>
/// using var http = new FeedHttpClient(new FeedHttpOptions { Credential = new("alice", password, "EXAMPLE") });
/// var client = new FeedClient(http, FeedDiscovery.FeedUrl("rds.example.com"));
/// var workspace = await client.GetFeedAsync();
/// foreach (var resource in workspace.Feed.Resources)
/// {
///     Console.WriteLine(resource.Name);
/// }
/// </code>
/// </example>
public sealed class FeedClient
{
    private readonly IFeedHttp _http;
    private readonly FeedSession _session;

    /// <exception cref="FeedException">The URL is not one of HTTPS.</exception>
    public FeedClient(IFeedHttp http, Uri feed, FeedOptions? options = null)
        : this(http, new FeedSession(feed, options))
    {
    }

    /// <summary>The session is this client's from then on.</summary>
    public FeedClient(IFeedHttp http, FeedSession session)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(session);
        _http = http;
        _session = session;
    }

    /// <summary>
    /// The cookie of the login, once there is one: a secret. Give it to <see cref="FeedSession.SetCookie"/> as
    /// <c>.ASPXAUTH</c> in another run.
    /// </summary>
    public string? LoginCookie
    {
        get
        {
            lock (_session)
            {
                return _session.LoginCookie;
            }
        }
    }

    /// <exception cref="FeedException">The server's answer is refused. What the HTTP client throws comes too.</exception>
    public async Task<FeedWorkspace> GetFeedAsync(CancellationToken cancellationToken = default)
    {
        var (url, body) = await RunAsync(_session.Feed(), cancellationToken).ConfigureAwait(false);
        return new FeedWorkspace(Feed.Parse(body), url);
    }

    /// <summary>The <c>.rdp</c> file of a resource. Files of other types are refused.</summary>
    /// <inheritdoc cref="GetFeedAsync" path="/exception"/>
    public async Task<RdpFile> GetRdpFileAsync(
        FeedWorkspace workspace,
        FeedFile file,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(workspace);
        ArgumentNullException.ThrowIfNull(file);
        var exchange = file.IsRdp
            ? _session.File(workspace.Url, file.Url, FeedFileKind.Rdp)
            : throw FeedException.UnsafeFile(file.Extension);
        return RdpFile.Parse((await RunAsync(exchange, cancellationToken).ConfigureAwait(false)).Body);
    }

    /// <summary>The bytes of an icon, as the server gives them: an ICO or a PNG, which nobody checked.</summary>
    /// <inheritdoc cref="GetFeedAsync" path="/exception"/>
    public async Task<byte[]> GetIconAsync(
        FeedWorkspace workspace,
        FeedIcon icon,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(workspace);
        ArgumentNullException.ThrowIfNull(icon);
        var exchange = _session.File(workspace.Url, icon.Url, FeedFileKind.Icon);
        return (await RunAsync(exchange, cancellationToken).ConfigureAwait(false)).Body;
    }

    private async Task<(Uri Url, byte[] Body)> RunAsync(FeedExchange exchange, CancellationToken cancellationToken)
    {
        while (true)
        {
            FeedRequest request;
            lock (_session)
            {
                request = exchange.CreateRequest();
            }

            var response = await _http.GetAsync(request, cancellationToken).ConfigureAwait(false);
            lock (_session)
            {
                if (exchange.Answer(response) is { } body)
                {
                    return (exchange.Url, body);
                }
            }
        }
    }
}
