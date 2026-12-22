namespace Devolutions.IronMeta.Security;

/// <summary>Creates security contexts backed by sspi-rs.</summary>
public static class SecurityContext
{
    /// <summary>Creates the client side of an exchange. The first <see cref="ISecurityContext.StepAsync"/> takes an empty token.</summary>
    public static ISecurityContext CreateClient(ClientSecurityOptions options) =>
        throw new NotImplementedException();

    /// <summary>Creates the server side of an exchange.</summary>
    public static ISecurityContext CreateServer(ServerSecurityOptions options) =>
        throw new NotImplementedException();
}
