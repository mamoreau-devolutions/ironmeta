using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronRdWeb.Pdu;

namespace Devolutions.IronRdWeb;

/// <summary>The server closed the connection before it answered: the request can go out again on another one.</summary>
internal sealed class ConnectionGoneException() : IOException("the server closed the connection");

/// <summary>
/// One connection to a server, which the HTTP client of .NET speaks over: NTLM logs in a connection, so that it must be known
/// which one it is.
/// </summary>
internal sealed class Connection : IDisposable
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    private readonly HttpMessageInvoker _http;
    private readonly Uri _origin;
    private readonly string _userAgent;
    private Stream? _stream;

    private Connection(Uri origin, ConnectedStream connected, Stream stream, byte[]? binding, string userAgent)
    {
        _origin = origin;
        _stream = stream;
        _userAgent = userAgent;
        Connected = connected;
        ChannelBinding = binding;
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            MaxConnectionsPerServer = 1,
            UseCookies = false,
            UseProxy = false,

            // There is this one connection.
            ConnectCallback = (_, _) => Interlocked.Exchange(ref _stream, null) is { } first
                ? ValueTask.FromResult(first)
                : ValueTask.FromException<Stream>(new ConnectionGoneException()),
        };
        _http = new HttpMessageInvoker(handler);
    }

    /// <summary>What the connector gave.</summary>
    public ConnectedStream Connected { get; }

    /// <summary>What the login is bound to, over TLS.</summary>
    public byte[]? ChannelBinding { get; }

    /// <summary>Whether the server keeps it open after its last answer.</summary>
    public bool IsReusable { get; private set; }

    public static async Task<Connection> OpenAsync(Uri url, FeedHttpOptions options, CancellationToken cancellationToken)
    {
        var connected = await options.Connector.ConnectAsync(url.IdnHost, url.Port, cancellationToken)
            .ConfigureAwait(false);
        if (url.Scheme != Uri.UriSchemeHttps || connected.IsTlsTerminated)
        {
            return new Connection(url, connected, connected.Stream, null, options.UserAgent);
        }

        var stream = new TlsStream(connected.Stream);
        try
        {
            var settings = new SslClientAuthenticationOptions
            {
                TargetHost = url.IdnHost,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
                    Validate(sender, certificate, chain, errors, options.Tls),
            };

            // Windows may refuse TLS to a user whom the caller impersonates.
            await ProcessUser.RunAsync(() => stream.AuthenticateAsClientAsync(settings, cancellationToken))
                .ConfigureAwait(false);
            var binding = stream.RemoteCertificate is { } certificate
                ? ChannelBindings.TlsServerEndPoint(certificate.GetRawCertData())
                : null;
            return new Connection(url, connected, stream, binding, options.UserAgent);
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public bool IsTo(Uri url) =>
        url.Scheme == _origin.Scheme && url.Port == _origin.Port && url.IdnHost == _origin.IdnHost;

    /// <exception cref="ConnectionGoneException">It was closed before the request.</exception>
    public async Task<FeedResponse> GetAsync(
        FeedRequest request,
        string? authorization,
        CancellationToken cancellationToken)
    {
        var url = request.Url;
        IsReusable = false;

        // TLS is there already.
        var plain = new UriBuilder(url) { Scheme = Uri.UriSchemeHttp, Port = url.Port }.Uri;
        using var message = new HttpRequestMessage(HttpMethod.Get, plain);
        var host = url.HostNameType == UriHostNameType.IPv6 ? url.Host : url.IdnHost;
        message.Headers.Host = url.IsDefaultPort ? host : FormattableString.Invariant($"{host}:{url.Port}");
        Add("User-Agent", _userAgent);
        Add("Accept", request.Accept);
        Add("Cookie", request.Cookie);
        Add("Authorization", authorization);
        try
        {
            using var reply = await _http.SendAsync(message, cancellationToken).ConfigureAwait(false);
            var body = await ReadAsync(reply.Content, request.MaxLength, cancellationToken).ConfigureAwait(false);
            IsReusable = reply.Headers.ConnectionClose != true && reply.Version >= HttpVersion.Version11;
            return new FeedResponse
            {
                Status = (int)reply.StatusCode,
                Headers =
                [
                    .. reply.Headers.NonValidated.Concat(reply.Content.Headers.NonValidated)
                        .SelectMany(header => header.Value.Select(value => (header.Key, value))),
                ],
                Body = body,
            };
        }
        catch (HttpRequestException e) when (e.InnerException is ConnectionGoneException gone)
        {
            throw gone;
        }

        void Add(string name, string? value)
        {
            if (value is not null)
            {
                message.Headers.TryAddWithoutValidation(name, value);
            }
        }
    }

    public void Dispose()
    {
        _http.Dispose();
        Interlocked.Exchange(ref _stream, null)?.Dispose();
    }

    private static async Task<byte[]> ReadAsync(HttpContent content, int maxLength, CancellationToken cancellationToken)
    {
        var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            using var body = new MemoryStream();
            var chunk = new byte[16 * 1024];
            int count;
            while ((count = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
            {
                body.Write(chunk, 0, count);
                if (body.Length > maxLength)
                {
                    // One more byte than allowed is what the core refuses.
                    return body.ToArray();
                }
            }

            return body.ToArray();
        }
    }

    private static bool Validate(
        object sender,
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors errors,
        FeedTlsOptions options)
    {
        if (options.TrustServerCertificate)
        {
            return true;
        }

        if (options.ExcludeSystemRoots || (errors & SslPolicyErrors.RemoteCertificateChainErrors) != 0)
        {
            errors = IsIssuedBy(options.CertificateAuthorities, certificate, chain)
                ? errors & ~SslPolicyErrors.RemoteCertificateChainErrors
                : errors | SslPolicyErrors.RemoteCertificateChainErrors;
        }

        return options.CertificateValidationCallback is { } callback
            ? ProcessUser.RunAsCaller(() => callback(sender, certificate, chain, errors))
            : errors == SslPolicyErrors.None;
    }

    /// <summary>Whether the certificate is valid for a server, with these authorities alone as roots.</summary>
    private static bool IsIssuedBy(
        X509Certificate2Collection? authorities,
        X509Certificate? certificate,
        X509Chain? sent)
    {
        if (authorities is not { Count: > 0 } || certificate is null)
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(authorities);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthentication));
        if (sent is not null)
        {
            // The intermediates that the server sent.
            chain.ChainPolicy.ExtraStore.AddRange(sent.ChainPolicy.ExtraStore);
        }

        using var copy = new X509Certificate2(certificate);
        var isValid = chain.Build(copy);
        foreach (var element in chain.ChainElements)
        {
            element.Certificate.Dispose();
        }

        return isValid;
    }
}
