using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Kerberos.Pkinit;

namespace Devolutions.IronSspi.Tests.Kerberos;

/// <summary>Certificates that exist only here, with their keys.</summary>
internal static class TestPki
{
    internal const string KdcHostName = "kdc.example.com";

    private static readonly DateTimeOffset s_now = DateTimeOffset.UtcNow;

    internal static X509Certificate2 Authority { get; } = CreateAuthority("CN=Test root");

    /// <summary>As the "Kerberos Authentication" template has it.</summary>
    internal static X509Certificate2 Kdc { get; } = Issue(names: static names =>
    {
        names.AddDnsName(KdcHostName);
        names.AddDnsName("example.com");
    });

    internal static X509Certificate2 User { get; } = IssueUser("nistP256");

    /// <param name="key">The name of a curve, or <c>rsa</c>.</param>
    internal static X509Certificate2 IssueUser(string key, string? name = "alice@example.com") =>
        Issue(key, name is null ? null : names => names.AddUserPrincipalName(name), ["1.3.6.1.4.1.311.20.2.2"]);

    /// <param name="purposes">Those of a KDC when there are none.</param>
    /// <param name="principal">
    /// A Kerberos principal among the names, such as <c>krbtgt/EXAMPLE.COM</c>, in this realm.
    /// </param>
    /// <param name="issuer"><see cref="Authority"/> when there is none.</param>
    /// <param name="end">In days from now.</param>
    internal static X509Certificate2 Issue(
        string key = "nistP256",
        Action<SubjectAlternativeNameBuilder>? names = null,
        string[]? purposes = null,
        string? principal = null,
        X509KeyUsageFlags usage = X509KeyUsageFlags.DigitalSignature,
        X509Certificate2? issuer = null,
        double end = 30)
    {
        const string subject = "CN=Test";
        using var rsa = key == "rsa" ? RSA.Create(2048) : null;
        using var ecdsa = rsa is null ? ECDsa.Create(ECCurve.CreateFromFriendlyName(key)) : null;
        var request = rsa is not null
            ? new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(subject, ecdsa!, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, critical: true));
        var list = new OidCollection();
        foreach (var purpose in purposes ?? [KdcCertificate.KdcPurpose])
        {
            list.Add(new Oid(purpose));
        }

        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(list, critical: false));
        if (names is not null)
        {
            var builder = new SubjectAlternativeNameBuilder();
            names(builder);
            request.CertificateExtensions.Add(builder.Build());
        }
        else if (principal is not null)
        {
            request.CertificateExtensions.Add(new X509Extension("2.5.29.17", EncodePrincipal(principal), critical: false));
        }

        using var issued = Sign(request, issuer ?? Authority, end);
        return rsa is not null ? issued.CopyWithPrivateKey(rsa) : issued.CopyWithPrivateKey(ecdsa!);
    }

    /// <param name="issuer">Null for a root.</param>
    internal static X509Certificate2 CreateAuthority(string subject, X509Certificate2? issuer = null, bool isAuthority = true, string? purpose = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isAuthority, false, 0, critical: true));
        if (purpose is not null)
        {
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(purpose)], critical: false));
        }

        if (issuer is null)
        {
            return request.CreateSelfSigned(s_now.AddDays(-90), s_now.AddDays(90));
        }

        using var issued = Sign(request, issuer, 60);
        return issued.CopyWithPrivateKey(key);
    }

    /// <summary>A certificate for this key, signed with the same one: any that has it could be the issuer.</summary>
    internal static X509Certificate2 IssueWith(ECDsa key, string subject, string issuer, bool isAuthority)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isAuthority, false, 0, critical: true));
        if (!isAuthority)
        {
            request.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension([new Oid(KdcCertificate.KdcPurpose)], critical: false));
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("example.com");
            request.CertificateExtensions.Add(names.Build());
        }

        return request.Create(
            new X500DistinguishedName(issuer),
            X509SignatureGenerator.CreateForECDsa(key),
            s_now.AddDays(-1),
            s_now.AddDays(30),
            RandomNumberGenerator.GetBytes(12));
    }

    private static X509Certificate2 Sign(CertificateRequest request, X509Certificate2 issuer, double end)
    {
        using var key = issuer.GetECDsaPrivateKey()!;
        var number = RandomNumberGenerator.GetBytes(12);
        number[0] = 1;
        return request.Create(
            issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(key), s_now.AddDays(-60), s_now.AddDays(end), number);
    }

    private static byte[] EncodePrincipal(string principal) => KerberosAsn.Write(writer =>
    {
        using (writer.PushSequence(KerberosAsn.Tag(0)))
        {
            writer.WriteObjectIdentifier(KdcCertificate.PrincipalNameOid);
            writer.WriteField(0, () =>
            {
                using (writer.PushSequence())
                {
                    writer.WriteText(0, TestKdc.Realm);
                    new PrincipalName(PrincipalName.Service, principal.Split('/')).Write(writer, 1);
                }
            });
        }
    });
}
