namespace Devolutions.IronRdWeb.Pdu;

/// <summary>Finding a feed: by the name of its server, or by the e-mail address of the user.</summary>
public static class FeedDiscovery
{
    /// <summary>Where RD Web Access has its feed.</summary>
    public const string FeedPath = "/RDWeb/Feed/webfeed.aspx";

    /// <summary>
    /// The feed of RD Web Access on <paramref name="host"/> (<c>rds.example.com</c>, or with a port).
    /// </summary>
    /// <exception cref="FeedException">This is not the name of a host.</exception>
    public static Uri FeedUrl(string host)
    {
        ArgumentNullException.ThrowIfNull(host);
        host = host.Trim();

        // An address, and nothing else of a URL.
        return host.Length > 0 && host.AsSpan().IndexOfAny("/\\?#@ ") < 0
            ? Parse($"https://{host}{FeedPath}")
            : throw Invalid("not the name of a host");
    }

    /// <summary>
    /// The name of the DNS record that has the feed of an e-mail address: ask for its TXT, and give the text to
    /// <see cref="UrlFromTxt"/>.
    /// </summary>
    /// <exception cref="FeedException">This is not an e-mail address.</exception>
    public static string TxtName(string email)
    {
        ArgumentNullException.ThrowIfNull(email);
        email = email.Trim();
        var at = email.LastIndexOf('@');
        var domain = email[(at + 1)..];
        return at > 0 && !string.IsNullOrWhiteSpace(email[..at]) && domain.Split('.').All(IsLabel)
            ? $"_msradc.{domain}"
            : throw FeedException.Malformed("e-mail address", "it is not user@domain");

        static bool IsLabel(string label) =>
            label.Length is > 0 and < 64 && !label.Any(c => char.IsWhiteSpace(c) || char.IsControl(c));
    }

    /// <summary>The feed that the text of a <c>_msradc</c> record names.</summary>
    /// <remarks>
    /// DNS is seldom protected: whoever answers in its place chooses the server that the user logs in to. Show the host to
    /// the user before that.
    /// </remarks>
    /// <exception cref="FeedException">This is not the URL of a feed.</exception>
    public static Uri UrlFromTxt(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var url = Parse(text.Trim().Trim('"').Trim());
        return url.Scheme == Uri.UriSchemeHttps ? url : throw FeedException.NotEncrypted(url);
    }

    /// <summary>HTTP or HTTPS, and no account in it: browsers used to show such a URL as another host.</summary>
    internal static Uri Check(Uri url)
    {
        if (!url.IsAbsoluteUri || (url.Scheme != Uri.UriSchemeHttp && url.Scheme != Uri.UriSchemeHttps))
        {
            throw Invalid("it is not one of HTTP");
        }

        return url.UserInfo.Length == 0 && url.Host.Length > 0 ? url : throw Invalid("a user name in it");
    }

    internal static FeedException Invalid(string reason) => new(FeedError.InvalidUrl, $"invalid URL: {reason}");

    private static Uri Parse(string text) =>
        Uri.TryCreate(text, UriKind.Absolute, out var url) ? Check(url) : throw Invalid("it cannot be read");
}
