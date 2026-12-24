namespace Devolutions.IronMeta.Security;

/// <summary>Creates security contexts backed by sspi-rs, or by the system itself: see <see cref="SecurityBackend"/>.</summary>
public static class SecurityContext
{
    /// <summary>Creates the client side of an exchange. The first <see cref="ISecurityContext.StepAsync"/> takes an empty token.</summary>
    /// <exception cref="PlatformNotSupportedException">
    /// <see cref="SecurityBackend.System"/> is set with an account, but this is not Windows, or
    /// <see cref="ClientSecurityOptions.UseCurrentUser"/>, but this is not Windows, Linux nor macOS.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// The security library cannot do what the options ask for: see <see cref="ClientSecurityOptions.ResolveBackend"/>.
    /// </exception>
    /// <exception cref="ArgumentException">A name or the credential cannot be used.</exception>
    public static ISecurityContext CreateClient(ClientSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.TargetName, nameof(options));

        // The native libraries would take the name before it, which is that of another service.
        if (options.TargetName.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("the target name has a null character", nameof(options));
        }

        if (options.ResolveBackend() != SecurityBackend.System)
        {
            return new ClientSspiContext(options);
        }

        return OperatingSystem.IsWindows() ? new WindowsClientContext(options) : new GssapiClientContext(options);
    }

    /// <summary>
    /// Creates the server side of an exchange. Kerberos, alone or chosen by SPNEGO, takes a
    /// <see cref="ServerSecurityOptions.KerberosKey"/>: <see cref="ServerSecurityOptions"/> has an example.
    /// </summary>
    /// <exception cref="NotSupportedException">The package is Kerberos, without a key.</exception>
    /// <exception cref="ArgumentException">A key or a name cannot be used, or a required channel binding is missing.</exception>
    public static ISecurityContext CreateServer(ServerSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new ServerSspiContext(options);
    }
}
