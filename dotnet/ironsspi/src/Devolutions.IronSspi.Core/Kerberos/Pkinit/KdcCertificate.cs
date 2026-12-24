using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Devolutions.IronSspi.Kerberos.Pkinit;

/// <summary>
/// Whether a certificate is that of a KDC of the realm (RFC 4556 3.2.4, MS-PKCA 3.1.5.1). Without this, whoever has any
/// certificate could pass for the KDC, and then for the server.
/// </summary>
internal static class KdcCertificate
{
    /// <summary><c>id-pkinit-KPKdc</c>.</summary>
    internal const string KdcPurpose = "1.3.6.1.5.2.3.5";

    internal const string ServerPurpose = "1.3.6.1.5.5.7.3.1";

    /// <summary>A principal among the names of the certificate (<c>id-pkinit-san</c>).</summary>
    internal const string PrincipalNameOid = "1.3.6.1.5.2.2";

    private static readonly Asn1Tag s_otherName = KerberosAsn.Tag(0);

    /// <param name="realm">That of the KDC, which is the name of the domain.</param>
    /// <exception cref="Devolutions.IronMeta.Security.SecurityContextException">It is not.</exception>
    internal static void Check(CmsSignedData signed, string realm, PkinitCredential credential, DateTimeOffset now)
    {
        try
        {
            var purpose = CheckName(signed.Signer, realm, credential.KdcHostName);
            CheckChain(signed, purpose, credential.Authorities, now);
        }
        catch (CryptographicException e)
        {
            throw SspiError.UntrustedKdc("the certificate of the KDC is malformed", e);
        }
    }

    /// <param name="purpose">What every certificate of the chain must allow.</param>
    private static void CheckChain(
        CmsSignedData signed, string purpose, X509Certificate2Collection? authorities, DateTimeOffset now)
    {
        using var chain = new X509Chain();
        var policy = chain.ChainPolicy;

        // A certificate can name addresses to look things up, which nobody has checked at this point.
        policy.DisableCertificateDownloads = true;
        policy.RevocationMode = X509RevocationMode.NoCheck;
        policy.VerificationTime = now.LocalDateTime;
        policy.ApplicationPolicy.Add(new Oid(purpose));
        policy.ExtraStore.AddRange(signed.Others);
        if (authorities is not null)
        {
            policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            policy.CustomTrustStore.AddRange(authorities);
        }

        var isTrusted = chain.Build(signed.Signer);
        var status = string.Join(", ", chain.ChainStatus.Select(static status => status.Status));
        foreach (var element in chain.ChainElements)
        {
            element.Certificate.Dispose();
        }

        if (!isTrusted)
        {
            throw SspiError.UntrustedKdc($"the certificate of the KDC is not trusted ({status})");
        }
    }

    /// <returns>The purpose that makes it the certificate of a KDC.</returns>
    private static string CheckName(X509Certificate2 certificate, string realm, string? hostName)
    {
        if (certificate.Extensions.OfType<X509KeyUsageExtension>().Any(static usage =>
            (usage.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0))
        {
            throw SspiError.UntrustedKdc("the certificate of the KDC is not for signatures");
        }

        var purposes = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .SelectMany(static usage => usage.EnhancedKeyUsages.Cast<Oid>())
            .Select(static purpose => purpose.Value)
            .ToHashSet();
        if (purposes.Contains(KdcPurpose) && (GetDnsNames(certificate).Any(IsRealm) || NamesTicketGranting(certificate, realm)))
        {
            return KdcPurpose;
        }

        // Those that domain controllers had first are for any server, which only the name tells apart from others.
        if (hostName is null
            || !(purposes.Contains(ServerPurpose) || purposes.Contains(KdcPurpose))
            || !GetDnsNames(certificate).Contains(hostName, StringComparer.OrdinalIgnoreCase))
        {
            throw SspiError.UntrustedKdc("the certificate of the KDC is not for a KDC of the realm");
        }

        return purposes.Contains(ServerPurpose) ? ServerPurpose : KdcPurpose;

        bool IsRealm(string name) => name.Equals(realm, StringComparison.OrdinalIgnoreCase);
    }

    private static IEnumerable<string> GetDnsNames(X509Certificate2 certificate) =>
        certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>().SelectMany(static names => names.EnumerateDnsNames());

    /// <summary>Whether one of the names is <c>krbtgt/REALM@REALM</c>.</summary>
    private static bool NamesTicketGranting(X509Certificate2 certificate, string realm)
    {
        var expected = PrincipalName.OfTicketGranting(realm);
        foreach (var extension in certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>())
        {
            var names = KerberosAsn.ReadSequence(extension.RawData);
            while (names.HasData)
            {
                if (!names.PeekTag().HasSameClassAndValue(s_otherName))
                {
                    _ = names.ReadEncodedValue();
                    continue;
                }

                var name = names.ReadSequence(s_otherName);
                if (name.ReadObjectIdentifier() != PrincipalNameOid)
                {
                    continue;
                }

                var principal = KerberosAsn.ReadOnly(name.EnterRequired(0));
                if (principal.ReadText(0).Equals(realm, StringComparison.OrdinalIgnoreCase)
                    && PrincipalName.Read(principal, 1).Names(expected))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
