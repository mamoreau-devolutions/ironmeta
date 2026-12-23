#if NET9_0_OR_GREATER
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;

namespace Devolutions.IronSmb;

/// <summary>
/// Connects over QUIC instead of TCP: the <see cref="SmbClientOptions.Connector"/> of a client, whose
/// <see cref="SmbClientOptions.Port"/> is then <see cref="SmbQuic.DefaultPort"/>, or another one. Only SMB 3.1.1 runs
/// over QUIC.
/// </summary>
/// <remarks>
/// The certificate of the server has to be valid for the name of the server that the client is given, wherever
/// <see cref="SmbClientOptions.Host"/> connects to. A handshake that fails for it throws
/// <see cref="System.Security.Authentication.AuthenticationException"/>.
/// </remarks>
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
public sealed class SmbQuicConnector : IStreamConnector
{
    /// <summary>Well under the 30 seconds after which QUIC gives an idle connection up.</summary>
    private static readonly TimeSpan s_keepAlive = TimeSpan.FromSeconds(10);

    /// <summary>Whether this system has QUIC (MsQuic, with TLS 1.3).</summary>
    public static bool IsSupported => QuicConnection.IsSupported;

    /// <summary>
    /// Decides on the server's certificate; the system does when null. It runs on another thread, as the process:
    /// whoever the thread that connects impersonates.
    /// </summary>
    public RemoteCertificateValidationCallback? CertificateValidationCallback { get; init; }

    /// <summary>How the system checks the server's certificate: its own trusted roots, for instance.</summary>
    public X509ChainPolicy? CertificateChainPolicy { get; init; }

    /// <summary>
    /// The certificate to present, with its chain and private key, to a server that asks for one (client access
    /// control). The Windows user of the thread that connects must be able to use its key.
    /// </summary>
    public SslStreamCertificateContext? ClientCertificate { get; init; }

    /// <summary>
    /// Offers the server to rely on the TLS of QUIC instead of SMB encryption (SMB2_TRANSPORT_CAPABILITIES, [MS-SMB2]
    /// 2.2.3.1.5): when it accepts (<see cref="ConnectionInfo.AcceptTransportSecurity"/>), sessions and shares are not
    /// encrypted again. Not offered when <see cref="SmbClientOptions.Encryption"/> requires encryption.
    /// </summary>
    public bool AcceptTransportSecurity { get; init; }

    /// <summary>Connects to a host, whose certificate has to be valid for that name.</summary>
    public ValueTask<ConnectedStream> ConnectAsync(
        string host, int port, CancellationToken cancellationToken = default) =>
        ConnectAsync(host, port, host, cancellationToken);

    /// <summary>
    /// Connects to <paramref name="host"/>, whose certificate has to be valid for <paramref name="serverName"/>.
    /// </summary>
    internal async ValueTask<ConnectedStream> ConnectAsync(
        string host, int port, string serverName, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        if (!IsSupported)
        {
            throw new PlatformNotSupportedException("this system has no QUIC: MsQuic is missing or too old");
        }

        var options = new QuicClientConnectionOptions
        {
            RemoteEndPoint = IPAddress.TryParse(host, out var address)
                ? new IPEndPoint(address, port)
                : new DnsEndPoint(host, port),
            DefaultCloseErrorCode = 0,
            DefaultStreamErrorCode = 0,
            KeepAliveInterval = s_keepAlive,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                ApplicationProtocols = [SmbQuic.ApplicationProtocol],
                TargetHost = serverName,
                RemoteCertificateValidationCallback = CertificateValidationCallback,
                CertificateChainPolicy = CertificateChainPolicy,
                ClientCertificateContext = ClientCertificate,
            },
        };

        // Windows refuses TLS to a user whom the thread may only identify. Only they may have the key of a certificate.
        var connection = await (ClientCertificate is null
            ? ProcessUser.RunAsync(() => QuicConnection.ConnectAsync(options, cancellationToken).AsTask())
            : QuicConnection.ConnectAsync(options, cancellationToken).AsTask()).ConfigureAwait(false);
        try
        {
            var stream = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, cancellationToken)
                .ConfigureAwait(false);
            return new ConnectedStream(SmbQuic.AsStream(connection, stream));
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
#endif
