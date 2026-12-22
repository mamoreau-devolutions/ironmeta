namespace Devolutions.IronMeta.Security;

/// <summary>Creates security contexts backed by sspi-rs, or by Windows itself for its current user.</summary>
public static class SecurityContext
{
    /// <summary>Creates the client side of an exchange. The first <see cref="ISecurityContext.StepAsync"/> takes an empty token.</summary>
    /// <exception cref="PlatformNotSupportedException">
    /// <see cref="ClientSecurityOptions.UseCurrentUser"/> is set, but this is not Windows.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// <see cref="ClientSecurityOptions.Delegate"/> is set without <see cref="ClientSecurityOptions.UseCurrentUser"/>.
    /// </exception>
    public static ISecurityContext CreateClient(ClientSecurityOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.TargetName, nameof(options));

        // The native libraries would take the name before it, which is that of another service.
        if (options.TargetName.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("the target name has a null character", nameof(options));
        }

        if (!options.UseCurrentUser)
        {
            if (options.Delegate)
            {
                throw new NotSupportedException("only the current user can be delegated");
            }

            return new ClientSspiContext(options);
        }

        if (options.Credential is not null)
        {
            throw new ArgumentException("the options have a credential and also ask for the current user", nameof(options));
        }

        return OperatingSystem.IsWindows()
            ? new CurrentUserContext(options)
            : throw new PlatformNotSupportedException("only Windows can authenticate as its current user");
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
