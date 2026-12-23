using System.Net;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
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

    /// <summary>
    /// The Windows user that the caller captured, maybe on another thread or long before: like
    /// <see cref="CurrentUser"/>, but whoever the thread that authenticates runs as.
    /// </summary>
    /// <param name="user">
    /// Stays the caller's to dispose, once the sessions and resolvers that use it are closed: a session needs it again
    /// to reauthenticate, add a channel or reconnect, which then throws <see cref="ObjectDisposedException"/>.
    /// </param>
    public SmbCredential(CapturedUser user)
    {
        ArgumentNullException.ThrowIfNull(user);
        CapturedUser = user;
    }

    private SmbCredential()
    {
    }

    /// <summary>
    /// The Windows user of the thread that authenticates, whose credentials Windows keeps. The session stays with that
    /// user, also when it authenticates again on a thread that impersonates another. Elsewhere, authenticating throws
    /// <see cref="PlatformNotSupportedException"/>.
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

    /// <summary>
    /// The security library, also for what the session does later: channels, reauthentications, reconnections and the
    /// targets of DFS. By default, that of Windows for its current or captured user, and the portable one of
    /// <see cref="SmbClientOptions.SecurityContextFactory"/> for an account. What the chosen one cannot do, such as
    /// <see cref="KdcUrl"/> for that of Windows, is an error when a session authenticates. A credential or a KDC that comes
    /// with a connection is for the portable one (see <see cref="ClientSecurityOptions.For"/>).
    /// </summary>
    public SecurityBackend Backend { get; init; }

    /// <summary>The account, with its password and domain; null for <see cref="CurrentUser"/>, a captured user and
    /// <see cref="Anonymous"/>.</summary>
    public NetworkCredential? Credential { get; }

    /// <summary>
    /// The KDC (<c>tcp://dc.example.com:88</c>) or the KDC proxy (<c>https://gateway.example.com/KdcProxy</c>). When
    /// null, the KDC is discovered, as it always is for <see cref="CurrentUser"/> and with
    /// <see cref="SecurityBackend.System"/>.
    /// </summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// The root certificates to trust for a KDC proxy, besides those of the system. See
    /// <see cref="ClientSecurityOptions.KdcCertificateAuthorities"/>.
    /// </summary>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>The service principal name; <c>cifs/&lt;server&gt;</c> when null.</summary>
    public string? ServicePrincipalName { get; init; }

    /// <summary>
    /// The Windows user that the caller gave, or who <see cref="CurrentUser"/> is, once <see cref="WithCapturedUser"/>
    /// found out; null for other credentials. One that <see cref="WithCapturedUser"/> captured is not to be disposed,
    /// as sessions may share it: its handle closes when nothing refers to it any more.
    /// </summary>
    public CapturedUser? CapturedUser { get; private init; }

    /// <summary>
    /// Whether <see cref="WithCapturedUser"/> captured a user whom the thread could only identify: they may do less than
    /// the same user otherwise, and <see cref="CapturedUser"/> does not tell the two apart.
    /// </summary>
    public bool IsOnlyIdentified { get; private init; }

    /// <summary>
    /// When this is <see cref="CurrentUser"/>, the same for the user of the calling thread from now on, on any thread;
    /// itself otherwise, or when this was done already. The clients do this for a session.
    /// </summary>
    public SmbCredential WithCapturedUser() =>
        OperatingSystem.IsWindows() && Credential is null && !IsAnonymous && CapturedUser is null
            ? this with { CapturedUser = CapturedUser.Capture(), IsOnlyIdentified = IsThreadOnlyIdentified() }
            : this;

    [SupportedOSPlatform("windows")]
    private static bool IsThreadOnlyIdentified()
    {
        using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        return identity.ImpersonationLevel == TokenImpersonationLevel.Identification;
    }

    /// <summary>The security context of a new authentication to <paramref name="serverName"/>.</summary>
    internal ISecurityContext CreateContext(string serverName, ISecurityContextFactory factory)
    {
        if (IsAnonymous)
        {
            return new AnonymousContext();
        }

        var options = new ClientSecurityOptions
        {
            Package = Package,
            Backend = Backend,
            Credential = Credential,
            UseCurrentUser = Credential is null,
            TargetName = ServicePrincipalName ?? $"cifs/{serverName}",
            KdcUrl = KdcUrl,
            KdcCertificateAuthorities = KdcCertificateAuthorities,
        };

        return CapturedUser?.CreateClient(factory, options) ?? factory.CreateClient(options);
    }

    /// <summary>Without the password.</summary>
    public override string ToString() => IsAnonymous
        ? "SmbCredential(anonymous)"
        : $"SmbCredential({Credential?.UserName ?? "current user"}, {Package})";
}
