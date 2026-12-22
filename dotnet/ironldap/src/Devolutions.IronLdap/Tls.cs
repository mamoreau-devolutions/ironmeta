using System.Formats.Asn1;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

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
        var stream = new SslStream(inner, leaveInnerStreamOpen: false);
        var settings = new SslClientAuthenticationOptions
        {
            TargetHost = serverName,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
                Validate(sender, certificate, chain, errors, options, timeout),
        };
        if (options.ClientCertificate is { } client)
        {
            settings.ClientCertificateContext = SslStreamCertificateContext.Create(client, null);
        }

        await stream.AuthenticateAsClientAsync(settings, timeout.Token).ConfigureAwait(false);
        return stream;
    }

    /// <summary>
    /// The hash of a certificate for <c>tls-server-end-point</c> (RFC 5929 section 4.1): with the hash algorithm of its
    /// signature, or SHA-256 when that is MD5 or SHA-1, or when the algorithm names no hash.
    /// </summary>
    public static byte[] CertificateHash(ReadOnlySpan<byte> certificate) => SignatureHash(certificate) switch
    {
        384 => SHA384.HashData(certificate),
        512 => SHA512.HashData(certificate),
        _ => SHA256.HashData(certificate),
    };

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
            return callback(sender, certificate, chain, errors);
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

    private static int SignatureHash(ReadOnlySpan<byte> certificate)
    {
        try
        {
            var outer = new AsnReader(certificate.ToArray(), AsnEncodingRules.BER).ReadSequence();
            outer.ReadEncodedValue();
            var algorithm = outer.ReadSequence();
            var id = algorithm.ReadObjectIdentifier();
            if (id == "1.2.840.113549.1.1.10" && algorithm.HasData)
            {
                // RSASSA-PSS-params (RFC 4055 section 3.1): the hash is the first of its optional fields.
                var parameters = algorithm.ReadSequence();
                var tag = new Asn1Tag(TagClass.ContextSpecific, 0);
                if (parameters.HasData && parameters.PeekTag().HasSameClassAndValue(tag))
                {
                    id = parameters.ReadSequence(tag).ReadSequence().ReadObjectIdentifier();
                }
            }

            return id switch
            {
                "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" or "2.16.840.1.101.3.4.2.2" => 384,
                "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" or "2.16.840.1.101.3.4.2.3" => 512,
                _ => 256,
            };
        }
        catch (AsnContentException)
        {
            return 256;
        }
    }
}
