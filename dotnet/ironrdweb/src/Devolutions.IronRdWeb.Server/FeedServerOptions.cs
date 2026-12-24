using System.Net;
using System.Net.Security;
using Devolutions.IronMeta.Security;
using Devolutions.IronRdWeb.Pdu;

namespace Devolutions.IronRdWeb.Server;

/// <summary>How clients log in.</summary>
public enum FeedLogin
{
    /// <summary>
    /// The feed redirects to a page with Windows authentication, which gives a cookie: as RD Web Access.
    /// </summary>
    Cookie,

    /// <summary>Windows authentication at every address.</summary>
    Windows,

    None,
}

/// <summary>What a <see cref="FeedTestServer"/> has.</summary>
public sealed record FeedServerOptions
{
    public required IReadOnlyList<NetworkCredential> Accounts { get; init; }

    /// <summary>
    /// Creates the security contexts; <c>SspiSecurityContextFactory.Instance</c> of <c>Devolutions.IronMeta.Security</c>.
    /// Not needed with <see cref="FeedLogin.None"/>.
    /// </summary>
    public ISecurityContextFactory? SecurityContextFactory { get; init; }

    public FeedLogin Login { get; init; }

    /// <summary>The schemes in <c>WWW-Authenticate</c>.</summary>
    public IReadOnlyList<string> Schemes { get; init; } = ["Negotiate", "NTLM"];

    /// <summary>For HTTPS.</summary>
    public SslStreamCertificateContext? Certificate { get; init; }

    /// <summary>Refuses clients whose login is not bound to the TLS connection.</summary>
    public bool RequireChannelBinding { get; init; }

    /// <summary>
    /// In the highest version that the server has. A client that asks for no version gets 1.1.
    /// </summary>
    public required Feed Feed { get; init; }

    /// <summary>
    /// The resources that are in the feed of a user, whose name may be null; all when this is null.
    /// </summary>
    public Func<string?, FeedResource, bool>? IsVisible { get; init; }

    /// <summary><c>.rdp</c> files and icons, by their paths.</summary>
    public IReadOnlyDictionary<string, byte[]> Files { get; init; } = new Dictionary<string, byte[]>();

    /// <summary>Answers that come instead, by their paths, without a login.</summary>
    public IReadOnlyDictionary<string, FeedResponse> Pages { get; init; } = new Dictionary<string, FeedResponse>();

    /// <summary>Closes the connection after each answer.</summary>
    public bool Close { get; init; }
}

/// <summary>What a client asked for.</summary>
/// <param name="Connection">Which connection, from 0.</param>
/// <param name="Target">The path and the query.</param>
/// <param name="Headers">Its headers, with their secrets.</param>
/// <param name="Status">The status of the answer.</param>
public sealed record FeedServerRequest(
    int Connection,
    string Target,
    IReadOnlyList<(string Name, string Value)> Headers,
    int Status)
{
    public string? Header(string name) =>
        Headers.FirstOrDefault(header => header.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;
}
