namespace Devolutions.IronRdWeb.Pdu;

/// <summary>What a link of a rewritten feed stands for.</summary>
/// <param name="Url">On the server, for <see cref="FeedSession.File"/>.</param>
/// <param name="Kind"><see cref="FeedFileKind.Rdp"/> or <see cref="FeedFileKind.Icon"/>.</param>
public sealed record FeedDestination(Uri Url, FeedFileKind Kind);

/// <summary>A link that the client does not get to see.</summary>
/// <param name="Resource">The <see cref="FeedResource.Id"/>.</param>
/// <param name="Url">As the server wrote it.</param>
/// <param name="Reason">Why.</param>
public sealed record RemovedFeedLink(string Resource, string Url, FeedException Reason);

/// <summary>What <see cref="FeedRewriter"/> makes of a feed.</summary>
/// <param name="Feed">For the client.</param>
/// <param name="Links">
/// What the path and the query of a client's request stand for. A proxy asks the server for these and nothing else: it does
/// so with an account of its own, which may see more than the client should.
/// </param>
/// <param name="Removed">What is no longer in the feed.</param>
public sealed record RewrittenFeed(
    Feed Feed,
    IReadOnlyDictionary<string, FeedDestination> Links,
    IReadOnlyList<RemovedFeedLink> Removed);

/// <summary>For a proxy between a client and a feed: rewrites the feed so that its links lead to the proxy.</summary>
public sealed class FeedRewriter
{
    private readonly Uri _base;

    /// <param name="baseUrl">
    /// Where the client reaches the proxy, such as <c>https://gateway.example.com/feeds/office/</c>.
    /// </param>
    /// <exception cref="FeedException">The URL is not one of HTTP.</exception>
    public FeedRewriter(Uri baseUrl)
    {
        ArgumentNullException.ThrowIfNull(baseUrl);
        var path = FeedDiscovery.Check(baseUrl).GetLeftPart(UriPartial.Path);
        _base = new Uri(path.EndsWith('/') ? path : path + "/");
    }

    /// <summary>
    /// Leaves in <paramref name="feed"/>, which came from <paramref name="document"/>, the resources that
    /// <paramref name="isAllowed"/> lets through, and has their links lead to the proxy, under the paths that they have on
    /// the server. Links to other hosts, and files that are not <c>.rdp</c>, are taken out. What a feed says that this library
    /// does not know is not there either: it could hold a link.
    /// </summary>
    public RewrittenFeed Rewrite(Feed feed, Uri document, Func<FeedResource, bool>? isAllowed = null)
    {
        ArgumentNullException.ThrowIfNull(feed);

        // The session has the rules for links.
        var session = new FeedSession(document, new FeedOptions { AllowHttp = true });
        var links = new Dictionary<string, FeedDestination>(StringComparer.Ordinal);
        var removed = new List<RemovedFeedLink>();
        var publishers = feed.Publishers.Select(publisher => publisher with
        {
            Resources =
            [
                .. publisher.Resources.Where(resource => isAllowed?.Invoke(resource) ?? true).Select(RewriteResource),
            ],
        });
        return new RewrittenFeed(feed with { Publishers = [.. publishers] }, links, removed);

        FeedResource RewriteResource(FeedResource resource) => resource with
        {
            Hosts =
            [
                .. resource.Hosts.Select(host => host with
                {
                    File = host.File is { } file && Rewrite(resource.Id, file.Url, file.Extension) is { } url
                        ? file with { Url = url }
                        : null,
                }),
            ],
            Icons = RewriteIcons(resource.Id, resource.Icons),
            FileExtensions =
            [
                .. resource.FileExtensions.Select(extension =>
                    extension with { Icons = RewriteIcons(resource.Id, extension.Icons) }),
            ],
        };

        List<FeedIcon> RewriteIcons(string resource, IReadOnlyList<FeedIcon> icons)
        {
            var kept = new List<FeedIcon>();
            foreach (var icon in icons)
            {
                if (icon.Url.Length > 0 && Rewrite(resource, icon.Url, null) is { } url)
                {
                    kept.Add(icon with { Url = url });
                }
            }

            return kept;
        }

        string? Rewrite(string resource, string url, string? extension)
        {
            try
            {
                if (extension is not null && !extension.Equals(".rdp", StringComparison.OrdinalIgnoreCase))
                {
                    throw FeedException.UnsafeFile(extension);
                }

                var kind = extension is null ? FeedFileKind.Icon : FeedFileKind.Rdp;
                var target = session.File(document, url, kind).Url;
                var link = new Uri(_base.AbsoluteUri + target.PathAndQuery[1..]);
                links[link.PathAndQuery] = new FeedDestination(target, kind);
                return link.AbsoluteUri;
            }
            catch (FeedException e)
            {
                removed.Add(new RemovedFeedLink(resource, url, e));
                return null;
            }
        }
    }
}

/// <summary>When a client goes through the gateway (<c>gatewayusagemethod</c>).</summary>
public enum RdpGatewayUsage
{
    Always = 1,

    /// <summary>Only when the server cannot be reached without it.</summary>
    WhenNeeded = 2,
}

/// <summary>How a client logs in to the gateway (<c>gatewaycredentialssource</c>).</summary>
public enum RdpGatewayCredentials
{
    Password = 0,
    SmartCard = 1,

    /// <summary>The user chooses.</summary>
    Any = 4,

    /// <summary>The token in the file.</summary>
    Token = 5,
}

/// <summary>Has a <c>.rdp</c> file go through an RD gateway.</summary>
public sealed class RdpGatewayRewrite
{
    /// <summary><c>gateway.example.com</c>, or with a port.</summary>
    public required string Host { get; init; }

    public RdpGatewayUsage Usage { get; init; } = RdpGatewayUsage.Always;

    public RdpGatewayCredentials Credentials { get; init; } = RdpGatewayCredentials.Any;

    /// <summary>
    /// The token of the file, with <see cref="RdpGatewayCredentials.Token"/>: a secret. Any other token in the file is for
    /// another gateway, and is taken out.
    /// </summary>
    public string? AccessToken { get; init; }

    /// <summary>
    /// Changes <paramref name="file"/>, and takes out its signature, which would no longer be right. The client then warns
    /// that nobody signed the file, unless the proxy signs it again.
    /// </summary>
    /// <exception cref="ArgumentException">A value does not fit a line of the file.</exception>
    public void Apply(RdpFile file)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentException.ThrowIfNullOrWhiteSpace(Host);
        file.Set("gatewayhostname", Host.Trim());
        file.Set("gatewayusagemethod", (long)Usage);

        // The settings of the file, not those that the client has.
        file.Set("gatewayprofileusagemethod", 1);
        file.Set("gatewaycredentialssource", (long)Credentials);
        file.Remove("gatewayaccesstoken");
        if (AccessToken is { } token)
        {
            file.Set("gatewayaccesstoken", token);
        }

        file.RemoveSignature();
    }
}
