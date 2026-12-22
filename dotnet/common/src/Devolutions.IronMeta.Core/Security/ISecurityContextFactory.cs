namespace Devolutions.IronMeta.Security;

/// <summary>
/// Creates security contexts. Clients and servers take one, so that an application or a test can supply its own; the one on
/// top of sspi-rs is <c>SspiSecurityContextFactory</c>, in the package <c>Devolutions.IronMeta.Security</c>.
/// </summary>
public interface ISecurityContextFactory
{
    /// <summary>
    /// Creates the client side of an exchange. The first <see cref="ISecurityContext.StepAsync"/> takes an empty token.
    /// </summary>
    /// <exception cref="NotSupportedException">The implementation cannot do what the options ask for.</exception>
    ISecurityContext CreateClient(ClientSecurityOptions options);

    /// <summary>Creates the server side of an exchange. <see cref="ServerSecurityOptions"/> has an example.</summary>
    /// <exception cref="NotSupportedException">
    /// The implementation cannot do what the options ask for, such as Kerberos without a key.
    /// </exception>
    ISecurityContext CreateServer(ServerSecurityOptions options);
}
