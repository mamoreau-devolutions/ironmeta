using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronRdWeb;

/// <summary>TLS settings. By default, the system must trust the server's certificate.</summary>
public sealed record FeedTlsOptions
{
    /// <summary>More trusted issuers.</summary>
    public X509Certificate2Collection? CertificateAuthorities { get; init; }

    /// <summary>
    /// Trust only <see cref="CertificateAuthorities"/>, and not the issuers that the system trusts.
    /// </summary>
    public bool ExcludeSystemRoots { get; init; }

    /// <summary>Accept any certificate: only for tests, since anybody can then pose as the server.</summary>
    public bool TrustServerCertificate { get; init; }

    /// <summary>Decides about the server's certificate, with what the options above found.</summary>
    public RemoteCertificateValidationCallback? CertificateValidationCallback { get; init; }
}

/// <summary>Who logs in with a <see cref="FeedHttpClient"/>, and how it connects.</summary>
public sealed record FeedHttpOptions
{
    /// <summary>
    /// The account. Null with <see cref="UseCurrentUser"/>, or when a cookie logs in, the connector gives an account, or
    /// nothing asks for one.
    /// </summary>
    public NetworkCredential? Credential { get; init; }

    /// <summary>
    /// Authenticates as the current Windows user: see <see cref="ClientSecurityOptions.UseCurrentUser"/>.
    /// </summary>
    public bool UseCurrentUser { get; init; }

    public SecurityPackage Package { get; init; } = SecurityPackage.Negotiate;

    /// <summary>The security library: see <see cref="ClientSecurityOptions.Backend"/>.</summary>
    public SecurityBackend Backend { get; init; }

    /// <summary>The KDC or the KDC proxy: see <see cref="ClientSecurityOptions.KdcUrl"/>.</summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// More authorities to trust for a KDC proxy: see <see cref="ClientSecurityOptions.KdcCertificateAuthorities"/>.
    /// </summary>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>Creates the security contexts.</summary>
    public ISecurityContextFactory SecurityContextFactory { get; init; } = SspiSecurityContextFactory.Instance;

    public FeedTlsOptions Tls { get; init; } = new();

    /// <summary>Opens the connections: directly over TCP by default.</summary>
    public IStreamConnector Connector { get; init; } = TcpStreamConnector.Instance;

    /// <summary>For one request, its login included.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);

    public string UserAgent { get; init; } = "ironrdweb";
}
