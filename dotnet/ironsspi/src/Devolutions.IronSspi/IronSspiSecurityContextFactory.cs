using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi;

/// <summary>
/// The security contexts of <see cref="ManagedSecurityContext"/>, for the clients and servers that take an
/// <see cref="ISecurityContextFactory"/>.
/// </summary>
public sealed class IronSspiSecurityContextFactory : ISecurityContextFactory
{
    private IronSspiSecurityContextFactory()
    {
    }

    public static IronSspiSecurityContextFactory Instance { get; } = new();

    /// <inheritdoc cref="ManagedSecurityContext.CreateClient"/>
    public ISecurityContext CreateClient(ClientSecurityOptions options) => ManagedSecurityContext.CreateClient(options);

    /// <inheritdoc cref="ManagedSecurityContext.CreateServer"/>
    public ISecurityContext CreateServer(ServerSecurityOptions options) => ManagedSecurityContext.CreateServer(options);
}
