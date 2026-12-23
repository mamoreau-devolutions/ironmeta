using System.Net;
using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronMeta.Core;

/// <summary>
/// The WebSocket of one connection, and what the client needs to know about it. Its URL and its credential are secrets:
/// that is why this has no <see cref="object.ToString"/> of its own.
/// </summary>
public sealed class WebSocketTunnel
{
    /// <summary>
    /// The <c>wss://</c> URL to open, usually with a token for this destination alone. <c>ws://</c> also works, but shows the
    /// token to the network.
    /// </summary>
    public required Uri Url { get; init; }

    /// <inheritdoc cref="ConnectedStream.IsTlsTerminated"/>
    public bool IsTlsTerminated { get; init; }

    /// <inheritdoc cref="ConnectedStream.Credential"/>
    public NetworkCredential? Credential { get; init; }

    /// <inheritdoc cref="ConnectedStream.KdcUrl"/>
    public Uri? KdcUrl { get; init; }
}

/// <summary>How <see cref="WebSocketConnector"/> connects.</summary>
public sealed class WebSocketConnectorOptions
{
    /// <summary>
    /// Decides on the certificate of the WebSocket server, not that of the protocol's server. It may wait for the user: the
    /// <see cref="ConnectTimeout"/> does not run meanwhile, but that of the protocol client may. Null to accept only a valid
    /// certificate.
    /// </summary>
    public RemoteCertificateValidationCallback? CertificateValidationCallback { get; init; }

    /// <summary>
    /// How long opening a WebSocket may take, without the time the application takes to give its URL.
    /// <see cref="Timeout.InfiniteTimeSpan"/> for no limit.
    /// </summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>How often to send something on an idle tunnel, for the proxies on the way. Zero for never.</summary>
    public TimeSpan KeepAliveInterval { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>The HTTP proxy to go through; null for that of the system.</summary>
    public IWebProxy? Proxy { get; init; }

    /// <summary>What measures <see cref="ConnectTimeout"/>.</summary>
    internal TimeProvider Clock { get; init; } = TimeProvider.System;
}

/// <summary>
/// Opens one WebSocket per connection, as Devolutions Gateway forwards TCP (<c>/jet/fwd/tcp</c>, or <c>/jet/fwd/tls</c> where
/// it also does the TLS). TLS is 1.2 or 1.3.
/// </summary>
public sealed class WebSocketConnector : IStreamConnector
{
    private readonly Func<string, int, CancellationToken, ValueTask<WebSocketTunnel>> _open;
    private readonly WebSocketConnectorOptions _options;

    /// <param name="open">
    /// Gives the tunnel to a host and port. Called for every connection, possibly concurrently, since a token is for one
    /// destination and is usually good for one use.
    /// </param>
    /// <param name="options">Null for the defaults.</param>
    public WebSocketConnector(
        Func<string, int, CancellationToken, ValueTask<WebSocketTunnel>> open, WebSocketConnectorOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(open);
        _open = open;
        _options = options ?? new WebSocketConnectorOptions();
    }

    /// <inheritdoc/>
    /// <exception cref="WebSocketTunnelException">The WebSocket could not be opened.</exception>
    /// <exception cref="TimeoutException">Opening it took longer than <see cref="WebSocketConnectorOptions.ConnectTimeout"/>.</exception>
    public async ValueTask<ConnectedStream> ConnectAsync(
        string host, int port, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        var tunnel = await _open(host, port, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException("the application gave no tunnel");
        if (tunnel.Url is not { IsAbsoluteUri: true, Scheme: "wss" or "ws" })
        {
            throw new ArgumentException("the URL of a tunnel must be wss://");
        }

        using var timeout = new CancellationTokenSource(Timeout.InfiniteTimeSpan, _options.Clock);
        await using var cancelling = cancellationToken.UnsafeRegister(
            static timeout => ((CancellationTokenSource)timeout!).Cancel(), timeout).ConfigureAwait(false);
        var client = new HttpMessageInvoker(CreateHandler(timeout));
        var webSocket = new ClientWebSocket();
        try
        {
            webSocket.Options.KeepAliveInterval = _options.KeepAliveInterval;
            webSocket.Options.CollectHttpResponseDetails = true;
            timeout.CancelAfter(_options.ConnectTimeout);

            // Windows may refuse the TLS to a user whom the caller impersonates; but it is them whom an HTTP proxy may ask for.
            var connecting = _options.Proxy?.Credentials is null or NetworkCredential { UserName.Length: > 0 }
                ? ProcessUser.RunAsync(() => webSocket.ConnectAsync(tunnel.Url, client, timeout.Token))
                : webSocket.ConnectAsync(tunnel.Url, client, timeout.Token);
            await connecting.ConfigureAwait(false);
            return new ConnectedStream(new WebSocketTunnelStream(webSocket, client), tunnel.IsTlsTerminated)
            {
                Credential = tunnel.Credential,
                KdcUrl = tunnel.KdcUrl,
            };
        }
        catch (Exception exception)
        {
            var status = webSocket.HttpStatusCode;
            webSocket.Dispose();
            client.Dispose();
            cancellationToken.ThrowIfCancellationRequested();
            if (timeout.IsCancellationRequested)
            {
                throw new TimeoutException("the tunnel took too long to open", exception);
            }

            if (exception is not (WebSocketException or OperationCanceledException))
            {
                throw;
            }

            throw status == 0
                ? new WebSocketTunnelException("the tunnel could not be opened: the server cannot be reached", exception)
                : new WebSocketTunnelException($"the server refused to open the tunnel (HTTP {(int)status})", exception)
                {
                    StatusCode = status,
                };
        }
    }

    private SocketsHttpHandler CreateHandler(CancellationTokenSource timeout)
    {
        var handler = new SocketsHttpHandler
        {
            // A redirection would give the token to another server.
            AllowAutoRedirect = false,
            UseCookies = false,
            Proxy = _options.Proxy,
            SslOptions = { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 },
        };
        if (_options.CertificateValidationCallback is { } validate)
        {
            RemoteCertificateValidationCallback callback = (sender, certificate, chain, errors) =>
                ProcessUser.RunAsCaller(() => validate(sender, certificate, chain, errors));

            // An HTTPS proxy has a certificate too: the time of each decision is left out.
            var left = _options.ConnectTimeout;
            var started = _options.Clock.GetTimestamp();
            handler.SslOptions.RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
            {
                if (_options.ConnectTimeout == Timeout.InfiniteTimeSpan)
                {
                    return callback(sender, certificate, chain, errors);
                }

                left -= _options.Clock.GetElapsedTime(started);
                timeout.CancelAfter(Timeout.InfiniteTimeSpan);
                try
                {
                    return callback(sender, certificate, chain, errors);
                }
                finally
                {
                    started = _options.Clock.GetTimestamp();
                    timeout.CancelAfter(left > TimeSpan.Zero ? left : TimeSpan.Zero);
                }
            };
        }

        return handler;
    }
}
