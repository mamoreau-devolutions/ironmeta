using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kdc;

namespace Devolutions.IronSspi;

/// <summary>
/// The security contexts of <see cref="ManagedSecurityContext"/>, for the clients and servers that take an
/// <see cref="ISecurityContextFactory"/>, with what they need from the network and the system.
/// </summary>
public sealed class IronSspiSecurityContextFactory : ISecurityContextFactory
{
    private IronSspiSecurityContextFactory()
    {
    }

    public static IronSspiSecurityContextFactory Instance { get; } = new();

    /// <summary>
    /// Creates the client side of an exchange, which contacts the KDC of <see cref="ClientSecurityOptions.KdcUrl"/>, or
    /// those that the system and DNS tell, when it uses Kerberos.
    /// </summary>
    /// <exception cref="NotSupportedException">
    /// The URL of the KDC is not one of <c>tcp://</c>, <c>udp://</c> or <c>https://</c>, or the options ask for
    /// something else that is not supported.
    /// </exception>
    /// <exception cref="ArgumentException">A name, the credential or its NT hash cannot be used.</exception>
    public ISecurityContext CreateClient(ClientSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        // Not in the message: the URL of a proxy may have a token in it.
        return options.KdcUrl is { } url && !KdcTransport.IsSupported(url)
            ? throw new NotSupportedException("the URL of the KDC must be tcp:// or udp://, or https:// for a KDC proxy")
            : ManagedSecurityContext.CreateClient(
                options,
                () => new KdcClient(
                    options.KdcUrl, KdcLocator.Instance, new KdcTransport(options.KdcCertificateAuthorities)));
    }

    /// <inheritdoc cref="ManagedSecurityContext.CreateServer"/>
    public ISecurityContext CreateServer(ServerSecurityOptions options) => ManagedSecurityContext.CreateServer(options);
}
