namespace Devolutions.IronMeta.Security;

/// <summary>The security contexts of <see cref="SecurityContext"/>, backed by sspi-rs or the system.</summary>
public sealed class SspiSecurityContextFactory : ISecurityContextFactory
{
    private SspiSecurityContextFactory()
    {
    }

    public static SspiSecurityContextFactory Instance { get; } = new();

    /// <inheritdoc/>
    public ISecurityContext CreateClient(ClientSecurityOptions options) => SecurityContext.CreateClient(options);

    /// <inheritdoc cref="SecurityContext.CreateServer"/>
    public ISecurityContext CreateServer(ServerSecurityOptions options) => SecurityContext.CreateServer(options);
}
