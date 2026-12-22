using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Devolutions.IronLdap.Tests.Server;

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
        var name = $"IronLDAP test CA {Guid.NewGuid():N}";
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        _issuer = request.CreateSelfSigned(_from, _to);
        Authority = X509CertificateLoader.LoadCertificate(_issuer.RawData);
    }

    public X509Certificate2 Authority { get; }

    public X509Certificate2 Issue(string name, string? dnsName = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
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
            }

            request.CertificateExtensions.Add(names.Build());
        }

        using var issued = request.Create(_issuer, _from, _to, [1, ++_serial]);
        using var withKey = issued.CopyWithPrivateKey(key);

        // Schannel needs a key that is not ephemeral.
        return X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable);
    }

    public SslStreamCertificateContext IssueServer(string name = "localhost") =>
        SslStreamCertificateContext.Create(Issue(name, name), [Authority], offline: true);

    public void Dispose()
    {
        _issuer.Dispose();
        Authority.Dispose();
    }
}
