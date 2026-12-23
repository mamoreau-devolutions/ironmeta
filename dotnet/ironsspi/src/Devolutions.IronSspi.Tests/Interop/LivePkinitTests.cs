using System.Net;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.Interop;

/// <summary>
/// Logons with a certificate at a Windows KDC. Besides the variables of <see cref="LiveServer"/>, they need
/// <c>IRONMETA_TEST_CERTIFICATE</c>, a PKCS #12 file with a certificate and the key of any user, its
/// <c>IRONMETA_TEST_CERTIFICATE_PASSWORD</c> and, when the machine does not trust the certificate of the KDC,
/// <c>IRONMETA_TEST_KDC_PROXY_CA</c> with its root.
/// </summary>
public sealed class LivePkinitTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task LogsOnToLdap(SecurityPackage package, bool isThroughProxy)
    {
        var server = LiveServer.Get();
        using var certificate = LoadCertificate();
        using var context = IronSspiSecurityContextFactory.Instance.CreateClient(
            new ClientSecurityOptions
            {
                Package = package,
                Credential = new NetworkCredential(string.Empty, string.Empty),
                TargetName = $"ldap/{server.Host}",
                KdcUrl = isThroughProxy ? new Uri(LiveServer.Variable("IRONMETA_TEST_KDC_PROXY")) : server.KdcUrl,
                KdcCertificateAuthorities = LiveServer.KdcProxyAuthorities(),
            },
            new KerberosClientOptions
            {
                Certificate = certificate,
                KdcAuthorities = LiveServer.KdcProxyAuthorities(),
                KdcHostName = isThroughProxy ? server.Host : null,
            });
        using var ldap = await LiveLdap.ConnectAsync(server.Host);
        if (package == SecurityPackage.Kerberos)
        {
            await ldap.BindGssApiAsync(context);
        }
        else
        {
            Assert.Equal(0, await ldap.BindAsync(context));
        }

        var user = await ldap.WhoAmIAsync(context);
        var name = certificate.GetNameInfo(X509NameType.UpnName, forIssuer: false).Split('@')[0];
        Assert.EndsWith('\\' + name, user, StringComparison.OrdinalIgnoreCase);
    }

    private static X509Certificate2 LoadCertificate() => X509CertificateLoader.LoadPkcs12FromFile(
        LiveServer.Variable("IRONMETA_TEST_CERTIFICATE"),
        LiveServer.Variable("IRONMETA_TEST_CERTIFICATE_PASSWORD"));
}
