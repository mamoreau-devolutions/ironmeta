using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap;

/// <summary>The server side of TLS, for the test server and the proxy.</summary>
internal static class ServerTls
{
    private const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";

    /// <summary>
    /// Runs the handshake over <paramref name="inner"/>, which the result owns; it is closed on failure.
    /// </summary>
    /// <param name="inner">The connection.</param>
    /// <param name="certificate">The server's certificate.</param>
    /// <param name="clientAuthorities">
    /// With any, asks the client for a certificate, which must be from one of them; a client may have none.
    /// </param>
    /// <param name="cancellationToken">Gives up the handshake.</param>
    public static async Task<SslStream> AcceptAsync(
        Stream inner,
        SslStreamCertificateContext certificate,
        X509Certificate2Collection? clientAuthorities,
        CancellationToken cancellationToken)
    {
        var tls = new TlsStream(inner);
        try
        {
            var asksCertificate = clientAuthorities is { Count: > 0 };
            var settings = new SslServerAuthenticationOptions
            {
                ServerCertificateContext = certificate,
                ClientCertificateRequired = asksCertificate,

                // Windows would also resume a session of another server of this process, which asks for other certificates.
                AllowTlsResume = false,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                RemoteCertificateValidationCallback = asksCertificate
                    ? (_, client, sent, _) => client is null || IsValid(client, sent, clientAuthorities!)
                    : null,
            };

            // Windows may refuse TLS to a user whom the caller impersonates.
            await ProcessUser.RunAsync(() => tls.AuthenticateAsServerAsync(settings, cancellationToken))
                .ConfigureAwait(false);
            return tls;
        }
        catch
        {
            await tls.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static bool IsValid(X509Certificate client, X509Chain? sent, X509Certificate2Collection authorities)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(authorities);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuthentication));
        if (sent is not null)
        {
            chain.ChainPolicy.ExtraStore.AddRange(sent.ChainPolicy.ExtraStore);
        }

        using var copy = new X509Certificate2(client);
        return chain.Build(copy);
    }
}
