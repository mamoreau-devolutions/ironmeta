#if NET9_0_OR_GREATER
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Authentication;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;

namespace Devolutions.IronSmb.Server;

public sealed partial class SmbServer
{
    /// <summary>Listens for SMB over QUIC; serve it with
    /// <see cref="ListenAsync(QuicListener, CancellationToken)"/>.</summary>
    /// <param name="address">The UDP address; its port may be zero for any.</param>
    /// <param name="tls">
    /// The certificate of the server, and what it asks of its clients. The application protocols are set here.
    /// </param>
    /// <param name="cancellationToken">Gives up.</param>
    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public static ValueTask<QuicListener> ListenQuicAsync(
        IPEndPoint address, SslServerAuthenticationOptions tls, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(tls);
        tls.ApplicationProtocols = [SmbQuic.ApplicationProtocol];
        var options = new QuicServerConnectionOptions
        {
            DefaultCloseErrorCode = 0,
            DefaultStreamErrorCode = 0,
            MaxInboundBidirectionalStreams = 1,
            MaxInboundUnidirectionalStreams = 0,
            ServerAuthenticationOptions = tls,
        };
        var listening = new QuicListenerOptions
        {
            ListenEndPoint = address,
            ApplicationProtocols = [SmbQuic.ApplicationProtocol],
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(options),
        };

        // Windows may refuse it to a user whom the thread impersonates.
        return new ValueTask<QuicListener>(
            ProcessUser.RunAsync(() => QuicListener.ListenAsync(listening, cancellationToken).AsTask()));
    }

    /// <summary>
    /// Serves the QUIC connections of a listener until cancelled; then ends them all. An error of the listener itself
    /// ends this.
    /// </summary>
    /// <param name="listener">The listener, which the caller still owns.</param>
    /// <param name="cancellationToken">Stops the server.</param>
    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public Task ListenAsync(QuicListener listener, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        return ListenAsync(token => AcceptAsync(listener, token), ServeAsync, cancellationToken);
    }

    /// <summary>Accepts a connection. One whose handshake failed is not an error of the listener.</summary>
    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    private async Task<QuicConnection> AcceptAsync(QuicListener listener, CancellationToken cancellationToken)
    {
        while (true)
        {
            try
            {
                return await listener.AcceptConnectionAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is AuthenticationException
                or QuicException { QuicError: not (QuicError.OperationAborted or QuicError.InternalError) })
            {
                Options.OnConnectionFailed?.Invoke(e);
            }
        }
    }

    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    private async Task ServeAsync(QuicConnection connection, CancellationToken cancellationToken)
    {
        await using (connection.ConfigureAwait(false))
        {
            // The time that the client has to log in starts again with the stream.
            var stream = await connection.AcceptInboundStreamAsync(cancellationToken).AsTask()
                .WaitAsync(Options.LoginTimeout, cancellationToken).ConfigureAwait(false);
            await ServeAsync(SmbQuic.AsStream(connection, stream), connection.LocalEndPoint, true, cancellationToken)
                .ConfigureAwait(false);
        }
    }
}
#endif
