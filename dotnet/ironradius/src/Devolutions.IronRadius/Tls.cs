using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronRadius;

/// <summary>Both sides of TLS.</summary>
internal static class Tls
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";

    /// <summary>Runs the handshake over <paramref name="inner"/>, which the result owns; it is closed on failure.</summary>
    public static async Task<Stream> ConnectAsync(
        Stream inner,
        string host,
        RadiusTlsOptions options,
        CancellationToken cancellationToken)
    {
        var stream = new TlsStream(inner);
        try
        {
            var settings = new SslClientAuthenticationOptions
            {
                TargetHost = options.ServerName ?? host,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
                    Validate(sender, certificate, chain, errors, options),
            };
            if (options.ClientCertificate is { } client)
            {
                // As the caller: when they impersonate a Windows user, only that user may have the certificate's key.
                // Offline: on Windows, .NET installs the intermediates that it downloads in the user's certificate store.
                settings.ClientCertificateContext = SslStreamCertificateContext.Create(client, null, offline: true);
                await stream.AuthenticateAsClientAsync(settings, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                // Windows may refuse TLS to a user whom the caller impersonates.
                await ProcessUser.RunAsync(() => stream.AuthenticateAsClientAsync(settings, cancellationToken))
                    .ConfigureAwait(false);
            }

            return stream;
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// The server's side. With any <paramref name="clientAuthorities"/>, a client needs a certificate from one of them.
    /// </summary>
    public static async Task<Stream> AcceptAsync(
        Stream inner,
        SslStreamCertificateContext certificate,
        X509Certificate2Collection? clientAuthorities,
        CancellationToken cancellationToken)
    {
        var stream = new TlsStream(inner);
        try
        {
            var asksCertificate = clientAuthorities is not null;
            var settings = new SslServerAuthenticationOptions
            {
                ServerCertificateContext = certificate,
                ClientCertificateRequired = asksCertificate,

                // Windows would also resume a session of another port of this process, which asks for other certificates.
                AllowTlsResume = false,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                RemoteCertificateValidationCallback = asksCertificate
                    ? (_, client, sent, _) => IsIssuedBy(clientAuthorities, client, sent, ClientAuthentication)
                    : null,
            };
            await ProcessUser.RunAsync(() => stream.AuthenticateAsServerAsync(settings, cancellationToken))
                .ConfigureAwait(false);
            return stream;
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static bool Validate(
        object sender,
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors errors,
        RadiusTlsOptions options)
    {
        if (options.TrustServerCertificate)
        {
            return true;
        }

        if (options.ExcludeSystemRoots || (errors & SslPolicyErrors.RemoteCertificateChainErrors) != 0)
        {
            errors = IsIssuedBy(options.CertificateAuthorities, certificate, chain, ServerAuthentication)
                ? errors & ~SslPolicyErrors.RemoteCertificateChainErrors
                : errors | SslPolicyErrors.RemoteCertificateChainErrors;
        }

        return options.CertificateValidationCallback is { } callback
            ? ProcessUser.RunAsCaller(() => callback(sender, certificate, chain, errors))
            : errors == SslPolicyErrors.None;
    }

    /// <summary>Whether the certificate is valid for this use, with these authorities alone as roots.</summary>
    private static bool IsIssuedBy(
        X509Certificate2Collection? authorities,
        X509Certificate? certificate,
        X509Chain? sent,
        string use)
    {
        if (authorities is not { Count: > 0 } || certificate is null)
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(authorities);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(use));
        if (sent is not null)
        {
            // The intermediates that the peer sent.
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
