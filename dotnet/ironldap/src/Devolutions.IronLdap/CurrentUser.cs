using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap;

/// <summary>
/// Whom <see cref="LdapCredentials.UseCurrentUser"/> stands for: the user of the thread that made the call. The bind comes
/// later, when the operation may go on with a thread that impersonates nobody.
/// </summary>
internal static class CurrentUser
{
    /// <summary>The user of this thread, for a call to take before it waits for anything; null elsewhere than on Windows.
    /// </summary>
    public static CapturedUser? Capture() => OperatingSystem.IsWindows() ? CapturedUser.Capture() : null;

    /// <summary>As <see cref="Capture"/>, or null when the bind is not for the current user, or already for one.</summary>
    public static CapturedUser? CaptureFor(LdapAuthentication? authentication) =>
        authentication is { IsForCurrentUser: true } ? Capture() : null;

    /// <summary>Whether these are for the current user, whoever that will be.</summary>
    public static bool IsAskedBy(LdapCredentials credentials) =>
        credentials is { UseCurrentUser: true, SecurityContextFactory: not Factory };

    /// <summary>These credentials for a given user, who must not be disposed before the bind.</summary>
    public static LdapCredentials For(CapturedUser user, LdapCredentials credentials) => new()
    {
        Package = credentials.Package,
        Credential = credentials.Credential,
        UseCurrentUser = credentials.UseCurrentUser,
        KdcUrl = credentials.KdcUrl,
        KdcCertificateAuthorities = credentials.KdcCertificateAuthorities,
        ServicePrincipalName = credentials.ServicePrincipalName,
        SecurityContextFactory = new Factory(
            user, credentials.SecurityContextFactory ?? SspiSecurityContextFactory.Instance),
    };

    private sealed class Factory(CapturedUser user, ISecurityContextFactory inner) : ISecurityContextFactory
    {
        public ISecurityContext CreateClient(ClientSecurityOptions options) => user.CreateClient(inner, options);

        public ISecurityContext CreateServer(ServerSecurityOptions options) => inner.CreateServer(options);
    }
}
