using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kdc;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Windows;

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
    /// <exception cref="ArgumentException">
    /// A name, the credential or its NT hash cannot be used, or there is a credential besides
    /// <see cref="ClientSecurityOptions.UseCurrentUser"/>.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">
    /// <see cref="ClientSecurityOptions.UseCurrentUser"/> is set, but this is not Windows.
    /// </exception>
    /// <exception cref="SecurityContextException">The current user has no credentials to use.</exception>
    public ISecurityContext CreateClient(ClientSecurityOptions options) => CreateClient(options, new KerberosClientOptions());

    /// <inheritdoc cref="CreateClient(ClientSecurityOptions)"/>
    /// <param name="kerberos">
    /// What else to ask of Kerberos. It is not for the current user, whom Windows signs in.
    /// </param>
    public ISecurityContext CreateClient(ClientSecurityOptions options, KerberosClientOptions kerberos)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(kerberos);
        if (options.UseCurrentUser)
        {
            return kerberos.UserToUser || kerberos.Forwardable
                ? throw new NotSupportedException("the current user has no options for Kerberos")
                : CreateCurrentUser(options);
        }

        return ManagedSecurityContext.CreateClient(
            options, GetKdc(options.KdcUrl, options.KdcCertificateAuthorities), kerberos);
    }

    /// <summary>Creates the server side of an exchange.</summary>
    /// <exception cref="NotSupportedException">The options ask for Kerberos without a key for it.</exception>
    /// <exception cref="ArgumentException">
    /// A name, the NT hash of an account or the Kerberos key cannot be used, or a required channel binding is missing.
    /// </exception>
    public ISecurityContext CreateServer(ServerSecurityOptions options) => ManagedSecurityContext.CreateServer(options);

    /// <inheritdoc cref="CreateServer(ServerSecurityOptions)"/>
    /// <param name="kerberos">What else to do with Kerberos.</param>
    /// <param name="kdcUrl">
    /// The KDC of the service's account, as in <see cref="ClientSecurityOptions.KdcUrl"/>, for
    /// <see cref="KerberosServerOptions.AcceptUserToUser"/> only.
    /// </param>
    /// <param name="kdcCertificateAuthorities">
    /// What <see cref="ClientSecurityOptions.KdcCertificateAuthorities"/> is for a client.
    /// </param>
    public ISecurityContext CreateServer(
        ServerSecurityOptions options,
        KerberosServerOptions kerberos,
        Uri? kdcUrl = null,
        X509Certificate2Collection? kdcCertificateAuthorities = null)
    {
        ArgumentNullException.ThrowIfNull(kerberos);
        return ManagedSecurityContext.CreateServer(options, kerberos, GetKdc(kdcUrl, kdcCertificateAuthorities));
    }

    private static Func<KdcClient> GetKdc(Uri? url, X509Certificate2Collection? authorities)
    {
        if (url is not null && !KdcTransport.IsSupported(url))
        {
            // Not in the message: the URL of a proxy may have a token in it.
            throw new NotSupportedException("the URL of the KDC must be tcp:// or udp://, or https:// for a KDC proxy");
        }

        return () => new KdcClient(url, KdcLocator.Instance, new KdcTransport(authorities));
    }

    private static SecurityExchangeContext CreateCurrentUser(ClientSecurityOptions options)
    {
        ManagedSecurityContext.CheckTargetName(options);
        if (options.Credential is not null)
        {
            throw new ArgumentException("the options have a credential and also ask for the current user", nameof(options));
        }

        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("only Windows can authenticate as its current user");
        }

        return options.KdcUrl is null
            ? new SecurityExchangeContext(new CurrentUserClient(options), isClient: true)
            : throw new NotSupportedException("Windows finds the KDC of the current user itself: do not give its URL");
    }
}
