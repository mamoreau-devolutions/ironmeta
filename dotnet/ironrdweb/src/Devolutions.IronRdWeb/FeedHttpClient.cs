using System.Security.Authentication;
using Devolutions.IronMeta.Security;
using Devolutions.IronRdWeb.Pdu;

namespace Devolutions.IronRdWeb;

/// <summary>
/// HTTP/1.1 with Windows authentication, bound to the TLS connection. One connection is kept for the next request; several
/// requests at the same time have one each.
/// </summary>
public sealed class FeedHttpClient : IFeedHttp, IDisposable
{
    /// <summary>NTLM takes two, Kerberos one or two.</summary>
    private const int MaxLoginSteps = 8;

    private readonly FeedHttpOptions _options;
    private readonly CapturedUser? _user;
    private Connection? _idle;
    private volatile bool _isDisposed;

    /// <summary>
    /// With <see cref="FeedHttpOptions.UseCurrentUser"/>, all the connections are of the user of the thread that calls this.
    /// </summary>
    public FeedHttpClient(FeedHttpOptions? options = null)
    {
        _options = options ?? new FeedHttpOptions();
        if (!_options.UserAgent.All(c => c is >= ' ' and <= '~'))
        {
            throw new ArgumentException("The user agent has special characters.", nameof(options));
        }

        // Elsewhere, the login fails.
        _user = _options.UseCurrentUser && OperatingSystem.IsWindows() ? CapturedUser.Capture() : null;
    }

    /// <inheritdoc/>
    /// <exception cref="HttpRequestException">The answer is no HTTP, or the connection failed.</exception>
    /// <exception cref="IOException">The connection failed.</exception>
    /// <exception cref="System.Net.Sockets.SocketException">There is no connection.</exception>
    /// <exception cref="TimeoutException">The server did not answer in time.</exception>
    /// <exception cref="AuthenticationException">
    /// The server's certificate was refused, or, as <see cref="SecurityContextException"/>, the login failed on this side.
    /// </exception>
    public async Task<FeedResponse> GetAsync(FeedRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.Timeout);
        try
        {
            return await SendAsync(request, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("the server did not answer in time");
        }
    }

    public void Dispose()
    {
        _isDisposed = true;
        Interlocked.Exchange(ref _idle, null)?.Dispose();
        _user?.Dispose();
    }

    /// <summary>The token of the scheme in the challenge of a server.</summary>
    private static byte[]? Token(FeedResponse response, string scheme)
    {
        foreach (var challenge in Challenges(response))
        {
            if (challenge.StartsWith(scheme + " ", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    return Convert.FromBase64String(challenge[scheme.Length..].Trim());
                }
                catch (FormatException)
                {
                    return null;
                }
            }
        }

        return null;
    }

    private static bool Offers(FeedResponse response, string scheme) =>
        Challenges(response).Any(c => c.Split(' ')[0].Equals(scheme, StringComparison.OrdinalIgnoreCase));

    private static IEnumerable<string> Challenges(FeedResponse response) => response.Headers
        .Where(header => header.Name.Equals("WWW-Authenticate", StringComparison.OrdinalIgnoreCase))
        .SelectMany(header => header.Value.Split(',', StringSplitOptions.TrimEntries));

    private async Task<FeedResponse> SendAsync(FeedRequest request, CancellationToken cancellationToken)
    {
        // Only connections to the host of the feed are kept: another host never gets one that somebody logged in on.
        var connection = request.AllowCredentials ? Interlocked.Exchange(ref _idle, null) : null;
        try
        {
            if (connection?.IsTo(request.Url) == false)
            {
                connection.Dispose();
                connection = null;
            }

            FeedResponse? response = null;
            if (connection is not null)
            {
                try
                {
                    response = await connection.GetAsync(request, null, cancellationToken).ConfigureAwait(false);
                }
                catch (ConnectionGoneException)
                {
                    // The server closed it meanwhile. Asking again changes nothing there.
                    connection.Dispose();
                    connection = null;
                }
            }

            connection ??= await OpenAsync(request, cancellationToken).ConfigureAwait(false);
            response ??= await connection.GetAsync(request, null, cancellationToken).ConfigureAwait(false);
            if (response.Status == 401 && request.AllowCredentials && Choose(response) is var (scheme, package))
            {
                if (!connection.IsReusable)
                {
                    connection.Dispose();
                    connection = null;
                    connection = await OpenAsync(request, cancellationToken).ConfigureAwait(false);
                }

                if (_options.UseCurrentUser || (connection.Connected.Credential ?? _options.Credential) is not null)
                {
                    response = await LogInAsync(connection, request, scheme, package, cancellationToken)
                        .ConfigureAwait(false);
                }
            }

            if (connection.IsReusable && request.AllowCredentials && response.Body.Length <= request.MaxLength)
            {
                Interlocked.Exchange(ref _idle, connection)?.Dispose();
                connection = null;
                if (_isDisposed)
                {
                    Interlocked.Exchange(ref _idle, null)?.Dispose();
                }
            }

            return response;
        }
        finally
        {
            connection?.Dispose();
        }
    }

    private Task<Connection> OpenAsync(FeedRequest request, CancellationToken cancellationToken) =>
        Connection.OpenAsync(request.Url, _options, cancellationToken);

    /// <summary>The scheme of the server for the package of the options.</summary>
    private (string Scheme, SecurityPackage Package)? Choose(FeedResponse response)
    {
        var hasNtlm = Offers(response, "NTLM");
        return _options.Package switch
        {
            SecurityPackage.Ntlm when hasNtlm => ("NTLM", SecurityPackage.Ntlm),
            var package when Offers(response, "Negotiate") => ("Negotiate", package),
            SecurityPackage.Negotiate when hasNtlm => ("NTLM", SecurityPackage.Ntlm),
            _ => null,
        };
    }

    /// <summary>
    /// The exchange of tokens, on one connection (RFC 4559). A 401 in the end is the server's no.
    /// </summary>
    private async Task<FeedResponse> LogInAsync(
        Connection connection,
        FeedRequest request,
        string scheme,
        SecurityPackage package,
        CancellationToken cancellationToken)
    {
        var options = new ClientSecurityOptions
        {
            Package = package,
            Backend = _options.Backend,
            Credential = _options.Credential,
            UseCurrentUser = _options.UseCurrentUser,
            TargetName = $"HTTP/{request.Url.IdnHost}",
            KdcUrl = _options.KdcUrl,
            KdcCertificateAuthorities = _options.KdcCertificateAuthorities,
            ChannelBinding = connection.ChannelBinding,
        }.For(connection.Connected);
        var factory = _options.SecurityContextFactory;
        using var security = _user?.CreateClient(factory, options) ?? factory.CreateClient(options);
        ReadOnlyMemory<byte> token = default;
        for (var i = 0; i < MaxLoginSteps; i++)
        {
            var step = await security.StepAsync(token, cancellationToken).ConfigureAwait(false);
            var authorization = $"{scheme} {Convert.ToBase64String(step.Token.Span)}";
            var response = await connection.GetAsync(request, authorization, cancellationToken).ConfigureAwait(false);
            var answer = Token(response, scheme);
            if (response.Status == 401)
            {
                if (security.IsComplete || answer is null)
                {
                    return response;
                }

                if (!connection.IsReusable)
                {
                    throw new AuthenticationException("the server closes the connection in the middle of the login");
                }

                token = answer;
                continue;
            }

            if (answer is not null && !security.IsComplete)
            {
                await security.StepAsync(answer, cancellationToken).ConfigureAwait(false);
            }

            return security.IsComplete
                ? response
                : throw new AuthenticationException("the server did not prove who it is");
        }

        throw new AuthenticationException("the login does not end");
    }
}
