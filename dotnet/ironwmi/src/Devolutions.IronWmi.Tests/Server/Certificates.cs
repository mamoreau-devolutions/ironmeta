using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>A certificate authority made for a test.</summary>
internal sealed class Certificates : IDisposable
{
    private readonly DateTimeOffset _from = DateTimeOffset.UtcNow.AddDays(-1);
    private readonly DateTimeOffset _to = DateTimeOffset.UtcNow.AddDays(30);
    private readonly X509Certificate2 _issuer;
    private byte _serial;

    public Certificates()
    {
        // Windows finds issuers by their name: that of another test must not pass for this one.
        var name = $"IronWMI test CA {Guid.NewGuid():N}";
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        _issuer = request.CreateSelfSigned(_from, _to);
        Authority = X509CertificateLoader.LoadCertificate(_issuer.RawData);
    }

    public X509Certificate2 Authority { get; }

    public X509Certificate2 Issue(string name, string? dnsName = null, HashAlgorithmName? hash = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, hash ?? HashAlgorithmName.SHA256);
        if (dnsName is not null)
        {
            var names = new SubjectAlternativeNameBuilder();
            if (IPAddress.TryParse(dnsName, out var address))
            {
                names.AddIpAddress(address);
            }
            else
            {
                names.AddDnsName(dnsName);
                names.AddIpAddress(System.Net.IPAddress.Loopback);
            }

            request.CertificateExtensions.Add(names.Build());
        }

        using var issuerKey = _issuer.GetECDsaPrivateKey()!;
        var generator = X509SignatureGenerator.CreateForECDsa(issuerKey);
        using var issued = request.Create(_issuer.SubjectName, generator, _from, _to, [1, ++_serial]);
        using var withKey = issued.CopyWithPrivateKey(key);

        // Schannel needs a key that is not ephemeral.
        return X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable);
    }

    /// <summary>
    /// Without the authority, which clients have: on Windows, .NET would install it in the user's certificate store.
    /// </summary>
    public SslStreamCertificateContext IssueServer(string name = "localhost", HashAlgorithmName? hash = null) =>
        SslStreamCertificateContext.Create(Issue(name, name, hash), null, offline: true);

    /// <summary>Also checks that the test left nothing in the user's certificate stores.</summary>
    public void Dispose()
    {
        var name = _issuer.Subject;
        _issuer.Dispose();
        Authority.Dispose();
        AssertNotInstalled(name);
    }

    /// <summary>
    /// The user's stores have no certificate of this authority, nor issued by it: its name is unique.
    /// </summary>
    private static void AssertNotInstalled(string name)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        foreach (var storeName in new[] { StoreName.CertificateAuthority, StoreName.Root, StoreName.My })
        {
            using var store = new X509Store(storeName, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            Assert.DoesNotContain(store.Certificates, c => c.Subject == name || c.Issuer == name);
        }
    }
}
