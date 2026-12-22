namespace Devolutions.IronMeta.Security;

/// <summary>Creates security contexts backed by sspi-rs.</summary>
public static class SecurityContext
{
    /// <summary>Creates the client side of an exchange. The first <see cref="ISecurityContext.StepAsync"/> takes an empty token.</summary>
    public static ISecurityContext CreateClient(ClientSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new ClientSspiContext(options);
    }

    /// <summary>
    /// Creates the server side of an exchange: NTLM, or SPNEGO that chooses NTLM. Throws
    /// <see cref="NotSupportedException"/> for Kerberos.
    /// </summary>
    public static ISecurityContext CreateServer(ServerSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new ServerSspiContext(options);
    }
}
