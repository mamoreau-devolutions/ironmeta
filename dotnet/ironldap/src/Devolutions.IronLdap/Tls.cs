using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap;

/// <summary>The client side of TLS.</summary>
internal static class Tls
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    /// <summary>
    /// Runs the handshake over <paramref name="inner"/>, which the result owns; on failure, the caller still owns it.
    /// </summary>
    public static async ValueTask<SslStream> ConnectAsync(
        Stream inner,
        string serverName,
        LdapTlsOptions options,
        ConnectTimeout timeout)
    {
        var stream = new TlsStream(inner);
        var settings = new SslClientAuthenticationOptions
        {
            TargetHost = serverName,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
                Validate(sender, certificate, chain, errors, options, timeout),
        };
        Task HandshakeAsync() => stream.AuthenticateAsClientAsync(settings, timeout.Token);
        if (options.ClientCertificate is { } client)
        {
            // As the caller: when they impersonate a Windows user, only that user may have the certificate's key.
            // Offline: on Windows, .NET installs the intermediates that it downloads in the user's certificate store.
            settings.ClientCertificateContext = SslStreamCertificateContext.Create(client, null, offline: true);
            await HandshakeAsync().ConfigureAwait(false);
        }
        else
        {
            // Windows may refuse TLS to a user whom the caller impersonates.
            await ProcessUser.RunAsync(HandshakeAsync).ConfigureAwait(false);
        }

        return stream;
    }

    private static bool Validate(
        object sender,
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors errors,
        LdapTlsOptions options,
        ConnectTimeout timeout)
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

        if (options.CertificateValidationCallback is not { } callback)
        {
            return errors == SslPolicyErrors.None;
        }

        using (timeout.Pause())
        {
            return ProcessUser.RunAsCaller(() => callback(sender, certificate, chain, errors));
        }
    }

    /// <summary>Whether the certificate is valid with these authorities alone as roots.</summary>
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
            // The intermediates the server sent.
            chain.ChainPolicy.ExtraStore.AddRange(sent.ChainPolicy.ExtraStore);
        }

        using var copy = certificate is X509Certificate2 ? null : new X509Certificate2(certificate);
        var valid = chain.Build(copy ?? (X509Certificate2)certificate);
        foreach (var element in chain.ChainElements)
        {
            element.Certificate.Dispose();
        }

        return valid;
    }
}
