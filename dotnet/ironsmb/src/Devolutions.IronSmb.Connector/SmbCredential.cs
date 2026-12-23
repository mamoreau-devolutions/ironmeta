using System.Net;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSmb.Connector;

/// <summary>Who authenticates a session, and how.</summary>
public sealed record SmbCredential
{
    public SmbCredential(NetworkCredential credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        Credential = credential;
    }

    /// <summary>
    /// <paramref name="userName"/> is <c>user</c>, <c>DOMAIN\user</c> or <c>user@realm</c>, sent as given: no domain is
    /// made up for a name without one.
    /// </summary>
    public SmbCredential(string userName, string password)
        : this(new NetworkCredential(userName, password))
    {
    }

    private SmbCredential()
    {
    }

    /// <summary>
    /// The Windows user of the thread that authenticates, whose credentials Windows keeps. Elsewhere, authenticating
    /// throws <see cref="PlatformNotSupportedException"/>.
    /// </summary>
    public static SmbCredential CurrentUser { get; } = new();

    /// <summary>
    /// Nobody: a null session, on every platform. A server lets it do little, if it takes it at all, and nothing signs
    /// or encrypts it. It is no guest: that is a user name which the server knows as such or does not know, given like
    /// any other (<see cref="SessionInfo.IsGuest"/> tells).
    /// </summary>
    public static SmbCredential Anonymous { get; } = new() { IsAnonymous = true };

    /// <summary>Whether this is <see cref="Anonymous"/>, for which the other properties mean nothing.</summary>
    public bool IsAnonymous { get; private init; }

    /// <summary>Negotiate (Kerberos, falling back to NTLM) by default.</summary>
    public SecurityPackage Package { get; init; } = SecurityPackage.Negotiate;

    /// <summary>The account, with its password and domain; null for <see cref="CurrentUser"/> and
    /// <see cref="Anonymous"/>.</summary>
    public NetworkCredential? Credential { get; }

    /// <summary>
    /// The KDC (<c>tcp://dc.example.com:88</c>) or the KDC proxy (<c>https://gateway.example.com/KdcProxy</c>). When
    /// null, the KDC is discovered, as it always is for <see cref="CurrentUser"/>.
    /// </summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// The root certificates to trust for a KDC proxy, besides those of the system. See
    /// <see cref="ClientSecurityOptions.KdcCertificateAuthorities"/>.
    /// </summary>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>The service principal name; <c>cifs/&lt;server&gt;</c> when null.</summary>
    public string? ServicePrincipalName { get; init; }

    /// <summary>The security context of a new authentication to <paramref name="serverName"/>.</summary>
    internal ISecurityContext CreateContext(string serverName, ISecurityContextFactory factory) => IsAnonymous
        ? new AnonymousContext()
        : factory.CreateClient(new ClientSecurityOptions
        {
            Package = Package,
            Credential = Credential,
            UseCurrentUser = Credential is null,
            TargetName = ServicePrincipalName ?? $"cifs/{serverName}",
            KdcUrl = KdcUrl,
            KdcCertificateAuthorities = KdcCertificateAuthorities,
        });

    /// <summary>Without the password.</summary>
    public override string ToString() => IsAnonymous
        ? "SmbCredential(anonymous)"
        : $"SmbCredential({Credential?.UserName ?? "current user"}, {Package})";
}
