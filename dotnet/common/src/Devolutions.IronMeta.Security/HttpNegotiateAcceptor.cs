using System.Diagnostics.CodeAnalysis;

namespace Devolutions.IronMeta.Security;

/// <summary>What to answer to a request with the <c>Negotiate</c> scheme.</summary>
/// <param name="IsAuthenticated">
/// Whether the client is authenticated: see <see cref="HttpNegotiateAcceptor.Client"/>. If not, answer with the status 401 and keep
/// the connection open.
/// </param>
/// <param name="WwwAuthenticate">
/// The <c>WWW-Authenticate</c> header of the response, whatever its status is; null for none. After a login, the client checks
/// with it that it talks to the right server.
/// </param>
public readonly record struct HttpNegotiateResponse(bool IsAuthenticated, string? WwwAuthenticate);

/// <summary>A client that is authenticated. It is not authorized to anything yet.</summary>
public sealed class HttpNegotiateClient
{
    internal HttpNegotiateClient(string name, KerberosIdentity? identity, bool? isChannelBound)
    {
        Name = name;
        Identity = identity;
        IsChannelBound = isChannelBound;
    }

    /// <summary>
    /// The name of the client, as in its ticket: <c>user@REALM</c>. It is for display: authorize on the SIDs of
    /// <see cref="Identity"/>, as <see cref="ISecurityContext.ClientName"/> tells.
    /// </summary>
    public string Name { get; }

    /// <summary>
    /// The SIDs of the account and of its groups. Null only if the ticket has none, which takes
    /// <see cref="HttpNegotiateAcceptor.AcceptMissingIdentity"/>: a client whose PAC failed a check is not authenticated.
    /// </summary>
    public KerberosIdentity? Identity { get; }

    /// <summary>
    /// Whether the login is bound to the TLS connection; null when the client sent a binding and the server has none to check it
    /// with.
    /// </summary>
    public bool? IsChannelBound { get; }
}

/// <summary>
/// The server side of the <c>Negotiate</c> scheme of HTTP (RFC 4559, MS-N2HT), for the client of <b>one connection</b>, without
/// I/O: it takes the <c>Authorization</c> header of a request and gives the <c>WWW-Authenticate</c> header of the response. It works
/// with any web server. Not thread-safe.
/// </summary>
/// <remarks>
/// <para>
/// Only Kerberos is supported, in SPNEGO or alone. A client that offers NTLM only is refused with an error that says so.
/// </para>
/// <para>
/// A login takes one request in most cases, and several ones when the client and the server have to agree on the mechanism. The
/// requests of a login are bound together only by the connection. So do not use this behind a reverse proxy, or over HTTP/2 or
/// HTTP/3 through an intermediary, that puts the requests of several clients on one connection: a client could then end the login
/// of another one, or use its identity. Dispose this with its connection, which <see cref="Client"/> must not outlive.
/// </para>
/// <para>
/// Use it over TLS, with <see cref="ServerSecurityOptions.ChannelBinding"/> where possible: <c>Negotiate</c> protects the login
/// and not the requests.
/// </para>
/// </remarks>
/// <example>
/// <code>
/// HttpNegotiateResponse response;
/// try
/// {
///     response = await acceptor.ProcessAsync(authorizationHeader);
/// }
/// catch (SecurityContextException e)
/// {
///     // Log it. The client may try again.
///     response = new(false, HttpNegotiateAcceptor.Scheme);
/// }
/// </code>
/// </example>
public sealed class HttpNegotiateAcceptor : IDisposable
{
    /// <summary>The name of the scheme, and the <c>WWW-Authenticate</c> header that asks for a login.</summary>
    public const string Scheme = "Negotiate";

    /// <summary>
    /// The longest token that is decoded, in base64: 64 KiB. Windows makes tokens of up to 48000 bytes unless it is configured for
    /// larger ones.
    /// </summary>
    private const int MaxTokenLength = ((64 * 1024) + 2) / 3 * 4;

    private readonly ServerSecurityOptions _options;

    /// <summary>The login that needs another request.</summary>
    private ISecurityContext? _context;
    private bool _disposed;

    /// <param name="options">
    /// The options of the server, the same for all its connections. <see cref="ServerSecurityOptions.KerberosKey"/> has the name of
    /// the service, such as <c>HTTP/web.example.com</c>. The channel binding is that of the connection. The package and the accounts
    /// are not used.
    /// </param>
    /// <exception cref="ArgumentException">There is no key, it cannot be used, or a required channel binding is missing.</exception>
    public HttpNegotiateAcceptor(ServerSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        if (options.KerberosKey is null)
        {
            throw new ArgumentException("a login over HTTP takes the key of the service", nameof(options));
        }

        // It checks the options now rather than with the first client.
        NewContext(SecurityPackage.Kerberos).Dispose();
    }

    /// <summary>
    /// Accepts a client whose ticket has no PAC, with no <see cref="HttpNegotiateClient.Identity"/>. Without this, its login fails.
    /// </summary>
    /// <remarks>
    /// It is for a realm whose KDC makes no PAC. In such a realm, authorize on <see cref="HttpNegotiateClient.Name"/>. Active
    /// Directory leaves the PAC out for an account of a service that is configured so.
    /// </remarks>
    public bool AcceptMissingIdentity { get; init; }

    /// <summary>
    /// Accepts a client whose ticket has a name that is not one of its account (<see cref="TicketNameKind.Other"/>). Without this,
    /// its login fails.
    /// </summary>
    /// <remarks>
    /// The name can be that of another account, so <see cref="HttpNegotiateClient.Name"/> must not be used to authorize. Some clients
    /// of Linux need this, when a user logs on with a <c>userPrincipalName</c> without its suffix that is not the
    /// <c>sAMAccountName</c>.
    /// </remarks>
    public bool AcceptOtherNames { get; init; }

    /// <summary>The client that the last call of <see cref="ProcessAsync"/> authenticated, or null.</summary>
    /// <remarks>
    /// Most clients send no <c>Authorization</c> header in the next requests of the connection if the response has
    /// <c>Persistent-Auth: true</c> (MS-N2HT 2.2.2). A server that sends it takes the client from here for a request without this
    /// header, and does not call <see cref="ProcessAsync"/> for it.
    /// </remarks>
    public HttpNegotiateClient? Client { get; private set; }

    /// <summary>
    /// Processes the <c>Authorization</c> header of a request, or null if the request has none. Without it, or with another scheme,
    /// the response asks for a login, and a login in progress is given up.
    /// </summary>
    /// <exception cref="SecurityContextException">
    /// The login failed. Answer with the status 401 and <see cref="Scheme"/> in the <c>WWW-Authenticate</c> header, and do not send the
    /// text of the error to the client. The next request starts a new login.
    /// </exception>
    public async ValueTask<HttpNegotiateResponse> ProcessAsync(
        string? authorization, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        Client = null;
        var context = _context;
        _context = null;
        try
        {
            if (!TryGetToken(authorization, out var encoded))
            {
                return new HttpNegotiateResponse(false, Scheme);
            }

            var token = Decode(encoded);
            context ??= NewContext(ChoosePackage(token));
            var step = await context.StepAsync(token, cancellationToken).ConfigureAwait(false);
            if (!step.IsComplete)
            {
                _context = context;
                context = null;
                return new HttpNegotiateResponse(false, Header(step.Token));
            }

            Client = new HttpNegotiateClient(context.ClientName!, CheckIdentity(context), context.IsChannelBound);
            return new HttpNegotiateResponse(true, step.Token.IsEmpty ? null : Header(step.Token));
        }
        finally
        {
            context?.Dispose();
            if (_disposed)
            {
                Dispose();
            }
        }
    }

    public void Dispose()
    {
        _disposed = true;
        Client = null;
        _context?.Dispose();
        _context = null;
    }

    private KerberosIdentity? CheckIdentity(ISecurityContext context) => context.GetClientIdentity() switch
    {
        null when !AcceptMissingIdentity => throw new SecurityContextException(
            SecurityError.LogonDenied, "the ticket has no PAC, and the identity of the client is required"),
        { TicketName: TicketNameKind.Other } when !AcceptOtherNames => throw new SecurityContextException(
            SecurityError.LogonDenied, "the name of the ticket is not one of the account of its PAC"),
        var identity => identity,
    };

    private ServerSspiContext NewContext(SecurityPackage package) =>
        new(
            new ServerSecurityOptions
            {
                Package = package,
                Accounts = [],
                KerberosKey = _options.KerberosKey,
                ChannelBinding = _options.ChannelBinding,
                RequireChannelBinding = _options.RequireChannelBinding,
            },
            acceptsNtlm: false);

    /// <summary>SPNEGO, or Kerberos alone.</summary>
    private static SecurityPackage ChoosePackage(byte[] token)
    {
        if (NtlmAuthenticateMessage.TypeOf(token) != 0)
        {
            throw NtlmOnly();
        }

        if (KerberosToken.IsFramed(token))
        {
            return SecurityPackage.Kerberos;
        }

        return NegotiationToken.ParseInit(token).Mechanisms.Exists(KerberosToken.IsMechanism)
            ? SecurityPackage.Negotiate
            : throw NtlmOnly();
    }

    private static SecurityContextException NtlmOnly() =>
        new(SecurityError.InvalidToken, "the client offers no Kerberos login, and NTLM is not supported");

    private static bool TryGetToken(string? authorization, [NotNullWhen(true)] out string? token)
    {
        token = null;
        var value = authorization.AsSpan().Trim(" \t");
        var end = value.IndexOf(' ');
        if (!(end < 0 ? value : value[..end]).Equals(Scheme, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        token = end < 0 ? string.Empty : value[end..].TrimStart(' ').ToString();
        return true;
    }

    private static byte[] Decode(string token)
    {
        if (token.Length is 0 or > MaxTokenLength)
        {
            throw new SecurityContextException(
                SecurityError.InvalidToken, "the Authorization header has no token or a too long one");
        }

        try
        {
            // Some clients leave the padding out.
            return Convert.FromBase64String(token.PadRight((token.Length + 3) / 4 * 4, '='));
        }
        catch (FormatException e)
        {
            throw new SecurityContextException(
                SecurityError.InvalidToken, "the Authorization header is not in base64", innerException: e);
        }
    }

    private static string Header(ReadOnlyMemory<byte> token) => $"{Scheme} {Convert.ToBase64String(token.Span)}";
}
