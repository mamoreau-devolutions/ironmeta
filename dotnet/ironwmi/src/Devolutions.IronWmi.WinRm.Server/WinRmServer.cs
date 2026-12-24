using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronWmi.WinRm.Server;

/// <summary>
/// The server side of WinRM: it authenticates the clients, decrypts their messages, and has an
/// <see cref="IWinRmService"/> answer them.
/// </summary>
/// <remarks>
/// Over HTTP the messages must be encrypted, and over HTTPS TLS protects them. Clients authenticate with NTLM, alone or
/// in SPNEGO, with Kerberos when there is a <see cref="WinRmServerOptions.KerberosKey"/>, or with Basic when it is allowed.
/// </remarks>
public sealed class WinRmServer
{
    private readonly byte[]? _certificateBinding;

    /// <exception cref="ArgumentException">The options are not valid.</exception>
    /// <exception cref="NotSupportedException">The certificate has no channel binding: it is signed with SHA-224.</exception>
    public WinRmServer(WinRmServerOptions options, IWinRmService service)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(service);
        options.Validate();
        Options = options;
        Service = service;
        Operations = new RobustOperations(options.TimeProvider);
        _certificateBinding = options.Certificate is { TargetCertificate: var certificate }
            ? ChannelBindings.TlsServerEndPoint(certificate)
            : null;
    }

    public WinRmServerOptions Options { get; }

    public IWinRmService Service { get; }

    /// <summary>The requests that outlive their connection.</summary>
    internal RobustOperations Operations { get; }

    /// <summary>
    /// Serves the connections of a listener, already started, until canceled; then ends them all. An error of the
    /// listener itself ends this.
    /// </summary>
    /// <param name="listener">The listener, which the caller still owns.</param>
    /// <param name="useTls">Whether clients use HTTPS, which needs <see cref="WinRmServerOptions.Certificate"/>.</param>
    /// <param name="cancellationToken">Stops the server.</param>
    public Task ListenAsync(TcpListener listener, bool useTls = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        var tls = useTls ? WinRmServerTls.Accept : WinRmServerTls.None;
        CheckTls(tls, null);
        return Listening.RunAsync(
            listener,
            (stream, token) => ServeAsync(stream, tls, null, token),
            Options.OnFailure,
            cancellationToken);
    }

    /// <summary>
    /// Serves one connection, then closes it: any stream, such as the WebSocket of Devolutions Gateway. Returns when the
    /// client closes it or stays idle too long, and throws when it ends otherwise.
    /// </summary>
    /// <param name="stream">
    /// The connection, which the server closes. It reads and writes at the same time. For TLS that the caller did, pass a
    /// <see cref="TlsStream"/>: any other <see cref="SslStream"/> cannot end its writing while it reads, so the client is not
    /// told that nothing more comes, and only gets some time to close the connection.
    /// </param>
    /// <param name="tls">Who does TLS with the client.</param>
    /// <param name="channelBinding">
    /// With <see cref="WinRmServerTls.Terminated"/>, the channel binding of the certificate the client sees
    /// (<see cref="ChannelBindings.TlsServerEndPoint(System.Security.Cryptography.X509Certificates.X509Certificate2)"/>);
    /// null when it is not known, and then not checked.
    /// </param>
    /// <param name="cancellationToken">Ends the connection.</param>
    /// <exception cref="WireFormatException">The client does not speak HTTP.</exception>
    public async Task ServeAsync(
        Stream stream,
        WinRmServerTls tls = WinRmServerTls.None,
        byte[]? channelBinding = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        CheckTls(tls, channelBinding);

        // Some streams do not cancel their reads.
        await using var closing = cancellationToken.Register(stream.Dispose).ConfigureAwait(false);
        try
        {
            if (tls == WinRmServerTls.Accept)
            {
                stream = await AcceptTlsAsync(stream, cancellationToken).ConfigureAwait(false);
                channelBinding = _certificateBinding;
            }

            using var connection = new ServerConnection(this, stream, tls != WinRmServerTls.None, channelBinding, cancellationToken);
            try
            {
                await connection.RunAsync().ConfigureAwait(false);
            }
            catch (BadRequestException)
            {
                await EndAsync(stream, connection.Reading, cancellationToken).ConfigureAwait(false);
                throw;
            }

            await EndAsync(stream, connection.Reading, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (cancellationToken.IsCancellationRequested && e is not OperationCanceledException)
        {
            throw new OperationCanceledException("the server stopped", e, cancellationToken);
        }
        finally
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Lets the client have its last answer before the connection is closed. Does not fail. Other streams than those of TCP and TLS
    /// cannot end their writing alone: they are left as they are.
    /// </summary>
    /// <param name="stream">The connection, which nothing writes to anymore.</param>
    /// <param name="reading">A read under way, or null.</param>
    /// <param name="cancellationToken">Gives up.</param>
    private static Task EndAsync(Stream stream, Task? reading, CancellationToken cancellationToken) =>
        stream is NetworkStream or SslStream
            ? ProcessUser.RunAsync(() => LastWrites.CloseAsync(stream, reading, null, cancellationToken))
            : Task.CompletedTask;

    private void CheckTls(WinRmServerTls tls, byte[]? channelBinding)
    {
        if (tls == WinRmServerTls.Accept && Options.Certificate is null)
        {
            throw new InvalidOperationException("HTTPS needs a certificate (WinRmServerOptions.Certificate)");
        }

        if (tls != WinRmServerTls.Terminated && channelBinding is not null)
        {
            throw new ArgumentException("only TLS that the caller did has a channel binding to give", nameof(channelBinding));
        }

        if (tls == WinRmServerTls.Terminated && channelBinding is null && Options.RequireChannelBinding)
        {
            throw new ArgumentException("requiring a channel binding takes that of the connection", nameof(channelBinding));
        }
    }

    private async Task<TlsStream> AcceptTlsAsync(Stream inner, CancellationToken cancellationToken)
    {
        using var idle = Options.StartIdleTimeout();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, idle.Token);
        await using var closing = timeout.Token.Register(inner.Dispose).ConfigureAwait(false);
        var tls = new TlsStream(inner);
        try
        {
            var settings = new SslServerAuthenticationOptions
            {
                ServerCertificateContext = Options.Certificate,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,

                // Windows would also resume a session of another server of this process, which asks for certificates.
                AllowTlsResume = false,
            };

            // Not as a user whom the application impersonates, to whom Windows may refuse TLS.
            await ProcessUser.RunAsync(() => tls.AuthenticateAsServerAsync(settings, timeout.Token)).ConfigureAwait(false);
            return tls;
        }
        catch (Exception e)
        {
            if (e is AuthenticationException && !timeout.IsCancellationRequested)
            {
                // The client learns why from the alert.
                await EndAsync(inner, null, timeout.Token).ConfigureAwait(false);
            }

            await tls.DisposeAsync().ConfigureAwait(false);
            if (timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException("the client did not finish its TLS handshake in time", e);
            }

            throw;
        }
    }
}
