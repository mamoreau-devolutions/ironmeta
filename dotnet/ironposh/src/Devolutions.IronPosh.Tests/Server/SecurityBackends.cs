using System.Collections.Concurrent;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>Notes which security library each connection logs in with.</summary>
internal sealed class SecurityBackends : ISecurityContextFactory
{
    public ConcurrentQueue<SecurityBackend> Used { get; } = new();

    public ISecurityContext CreateClient(ClientSecurityOptions options)
    {
        Used.Enqueue(options.ResolveBackend());
        return SspiSecurityContextFactory.Instance.CreateClient(options);
    }

    public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
}
