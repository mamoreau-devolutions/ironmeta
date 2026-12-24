using System.Text;

namespace Devolutions.IronRdWeb.Pdu;

/// <summary>
/// What to do with links to another host than that of the feed. Neither the credentials nor the cookies ever go there.
/// </summary>
public enum OtherHosts
{
    /// <summary><see cref="FeedError.OtherHost"/>.</summary>
    Refuse,

    /// <summary>
    /// Gets icons and <c>.rdp</c> files from there, without logging in. A server can so have this client make requests in
    /// the network where it runs. Redirects of the feed itself are refused.
    /// </summary>
    WithoutCredentials,
}

/// <summary>What a <see cref="FeedSession"/> asks for and allows.</summary>
public sealed record FeedOptions
{
    /// <summary>
    /// The schema to ask for: with 2.0 (default), servers give 2.0 or 2.1; those that know only 1.1 give that.
    /// </summary>
    public SchemaVersion Version { get; init; } = SchemaVersion.V2_0;

    /// <summary>
    /// Takes <c>http://</c>, where anybody on the way reads the cookie and changes the files. For tests.
    /// </summary>
    public bool AllowHttp { get; init; }

    public OtherHosts OtherHosts { get; init; }
}

/// <summary>What a request is for.</summary>
public enum FeedFileKind
{
    Feed,
    Rdp,
    Icon,
}

/// <summary>
/// A <c>GET</c> for the HTTP client to send. It must not follow redirects, and has to keep the cookie to itself.
/// </summary>
public sealed class FeedRequest
{
    public required Uri Url { get; init; }

    /// <summary><c>Accept</c>, if any.</summary>
    public string? Accept { get; init; }

    /// <summary><c>Cookie</c>, if any: a secret.</summary>
    public string? Cookie { get; init; }

    /// <summary>
    /// The HTTP client may answer a 401 with the user's credentials. Never when this is false: the host is another one than
    /// that of the feed.
    /// </summary>
    public bool AllowCredentials { get; init; }

    /// <summary>The longest body to read.</summary>
    public required int MaxLength { get; init; }
}

/// <summary>The answer of a server.</summary>
public sealed class FeedResponse
{
    public required int Status { get; init; }

    public IReadOnlyList<(string Name, string Value)> Headers { get; init; } = [];

    /// <summary>It can be a cookie.</summary>
    public byte[] Body { get; init; } = [];

    public string? Header(string name) =>
        Headers.FirstOrDefault(header => header.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;

    internal bool IsType(string mediaType) =>
        Header("Content-Type")?.Split(';')[0].Trim().Equals(mediaType, StringComparison.OrdinalIgnoreCase) == true;
}

/// <summary>The feed that a client uses, and the cookies that it got there. Not thread-safe.</summary>
public sealed class FeedSession
{
    /// <summary>The media type of a feed whose version was asked for.</summary>
    public const string FeedType = "application/x-msts-radc+xml";

    /// <summary>The media type of the answer to a login, whose body is the cookie.</summary>
    public const string CookieType = "application/x-msts-webfeed-login";

    /// <summary>The longest icon that is read.</summary>
    public const int MaxIconLength = 4 * 1024 * 1024;

    /// <summary>The cookie that the login gives.</summary>
    internal const string LoginCookieName = ".ASPXAUTH";

    private const int MaxCookies = 50;
    private const int MaxCookieLength = 16 * 1024;

    private readonly List<(string Name, string Value)> _cookies = [];

    /// <exception cref="FeedException">The URL is not one of HTTPS.</exception>
    public FeedSession(Uri feed, FeedOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(feed);
        Options = options ?? new FeedOptions();
        Url = FeedDiscovery.Check(feed);
        if (!IsAllowed(Url))
        {
            throw FeedException.NotEncrypted(Url);
        }
    }

    public Uri Url { get; }

    /// <summary>The cookie of the login, to keep it for the next session: a secret.</summary>
    public string? LoginCookie => _cookies.Find(cookie => cookie.Name == LoginCookieName).Value;

    internal FeedOptions Options { get; }

    internal string? CookieHeader =>
        _cookies.Count > 0 ? string.Join("; ", _cookies.Select(cookie => $"{cookie.Name}={cookie.Value}")) : null;

    /// <summary>
    /// Adds a cookie, such as one that the user got from a login page or that was kept from before (<c>.ASPXAUTH</c>). An
    /// empty value takes it away.
    /// </summary>
    /// <exception cref="ArgumentException">There are characters that do not belong there, or too many.</exception>
    public void SetCookie(string name, string value)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(value);
        if (!TrySetCookie(name, value))
        {
            throw new ArgumentException("The cookie has characters that do not belong there, or too many.");
        }
    }

    /// <summary>Starts to get the feed.</summary>
    public FeedExchange Feed() => new(this, Url, FeedFileKind.Feed);

    /// <summary>
    /// Starts to get a file that the feed names with <paramref name="link"/>. <paramref name="document"/> is the URL that
    /// the feed came from, after redirects: links can be relative to it.
    /// </summary>
    /// <exception cref="FeedException">The link leads elsewhere.</exception>
    public FeedExchange File(Uri document, string link, FeedFileKind kind)
    {
        var url = Resolve(document, link);
        Check(url, kind);
        return new FeedExchange(this, url, kind);
    }

    internal static Uri Resolve(Uri document, string link)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(link);
        return Uri.TryCreate(document, link, out var url)
            ? FeedDiscovery.Check(url)
            : throw FeedDiscovery.Invalid("it cannot be read");
    }

    /// <summary>Whether <paramref name="url"/> is on the host of the feed, port and scheme included.</summary>
    internal bool IsHome(Uri url) =>
        url.Scheme == Url.Scheme
        && url.Port == Url.Port
        && url.IdnHost.Equals(Url.IdnHost, StringComparison.OrdinalIgnoreCase);

    internal void Check(Uri url, FeedFileKind kind)
    {
        if (IsHome(url))
        {
            return;
        }

        if (Options.OtherHosts == OtherHosts.Refuse || kind == FeedFileKind.Feed)
        {
            throw FeedException.OtherHost(url);
        }

        if (!IsAllowed(url))
        {
            throw FeedException.NotEncrypted(url);
        }
    }

    internal bool TrySetCookie(string name, string value)
    {
        if (name.Length == 0
            || !name.All(c => c is > ' ' and <= '~' and not ('=' or ';' or ',' or '"'))
            || !value.All(c => c is >= ' ' and <= '~' and not ';')
            || value.Length > MaxCookieLength)
        {
            return false;
        }

        _cookies.RemoveAll(cookie => cookie.Name == name);
        if (value.Length == 0)
        {
            return true;
        }

        if (_cookies.Count == MaxCookies)
        {
            _cookies.RemoveAt(0);
        }

        _cookies.Add((name, value));
        return true;
    }

    /// <summary>
    /// The cookies of an answer. Their attributes do not count: they go to the one host of the feed, for as long as the
    /// session lives.
    /// </summary>
    internal void KeepCookies(FeedResponse response)
    {
        foreach (var (name, value) in response.Headers)
        {
            if (name.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase)
                && value.Split(';')[0].Split('=', 2) is [var cookie, var content])
            {
                // One that cannot go back is as good as none.
                _ = TrySetCookie(cookie.Trim(), content.Trim());
            }
        }
    }

    private bool IsAllowed(Uri url) => url.Scheme == Uri.UriSchemeHttps || Options.AllowHttp;
}

/// <summary>
/// The requests until a feed or a file is there: through redirects and the login (MS-TSWP section 3.1.5).
/// </summary>
/// <remarks>
/// Send <see cref="CreateRequest"/>, give the response to <see cref="Answer"/>, and go on until that gives the file.
/// </remarks>
public sealed class FeedExchange
{
    private const int MaxRedirects = 10;

    private readonly FeedSession _session;
    private readonly FeedFileKind _kind;

    /// <summary>What was asked for: the login leads back to it.</summary>
    private readonly Uri _target;

    private int _redirects;
    private bool _hasLoggedIn;

    internal FeedExchange(FeedSession session, Uri target, FeedFileKind kind)
    {
        _session = session;
        _kind = kind;
        _target = target;
        Url = target;
    }

    /// <summary>Where the last request goes: relative links in a feed start there.</summary>
    public Uri Url { get; private set; }

    private int MaxLength => _kind switch
    {
        FeedFileKind.Feed => Pdu.Feed.MaxLength,
        FeedFileKind.Rdp => RdpFile.MaxLength,
        _ => FeedSession.MaxIconLength,
    };

    public FeedRequest CreateRequest()
    {
        var isHome = _session.IsHome(Url);

        // The parameter has these two values, and 2.0 stands for 2.1 too.
        var version = _session.Options.Version < SchemaVersion.V2_0 ? "1.1" : "2.0";
        return new FeedRequest
        {
            Url = Url,
            Accept = _kind == FeedFileKind.Feed ? $"{FeedSession.FeedType}; radc_schema_version={version}" : null,
            Cookie = isHome ? _session.CookieHeader : null,
            AllowCredentials = isHome,
            MaxLength = MaxLength,
        };
    }

    /// <summary>The body of the feed or the file. Null to send another request.</summary>
    /// <exception cref="FeedException">There is none.</exception>
    public byte[]? Answer(FeedResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        var isHome = _session.IsHome(Url);
        if (isHome)
        {
            _session.KeepCookies(response);
        }

        switch (response.Status)
        {
            case 200:
                break;
            case 301 or 302 or 303 or 307 or 308:
                Redirect(response);
                return null;
            case 401:
                throw new FeedException(FeedError.Unauthorized, "refused the credentials", Url);
            case 404:
                throw new FeedException(FeedError.NotFound, "is not there", Url);
            default:
                throw new FeedException(FeedError.Status, $"answered with the status {response.Status}", Url)
                {
                    Status = response.Status,
                };
        }

        if (response.Body.Length > MaxLength)
        {
            throw FeedException.TooLarge("the file", MaxLength);
        }

        if (response.IsType(FeedSession.CookieType))
        {
            LogIn(response, isHome);
            return null;
        }

        return response.IsType("text/html") || response.IsType("application/xhtml+xml")
            ? throw new FeedException(FeedError.WebPage, "is a page for a browser, not a feed", Url)
            : response.Body;
    }

    private void LogIn(FeedResponse response, bool isHome)
    {
        if (!isHome)
        {
            throw FeedException.OtherHost(Url);
        }

        if (_hasLoggedIn)
        {
            throw new FeedException(FeedError.LoginLoop, "asks to log in again after the login", Url);
        }

        // Latin-1 keeps what is not ASCII, which is refused.
        var cookie = Encoding.Latin1.GetString(response.Body).Trim();
        if (cookie.Length == 0 || !_session.TrySetCookie(FeedSession.LoginCookieName, cookie))
        {
            throw FeedException.Malformed("cookie", "characters that do not belong there, or too many or none");
        }

        _hasLoggedIn = true;
        Url = _target;
    }

    private void Redirect(FeedResponse response)
    {
        if (++_redirects > MaxRedirects)
        {
            throw new FeedException(FeedError.TooManyRedirects, "redirects too often", Url);
        }

        var location = response.Header("Location")
            ?? throw FeedException.Malformed("redirect", "it does not say where");
        var url = FeedSession.Resolve(Url, location);
        _session.Check(url, _kind);
        Url = url;
    }
}
