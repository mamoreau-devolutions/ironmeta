using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;

namespace Devolutions.IronMsrpc.Interfaces.Netlogon;

/// <summary>
/// Locates domain controllers and lists domain trusts, on a connection bound to
/// <see cref="NetlogonService.Interface"/>:
/// <code>
/// var netlogon = new NetlogonClient(rpc);
/// var controller = await netlogon.LocateDomainControllerAsync(flags: LocatorFlags.ReturnDnsName);
/// Console.WriteLine($"{controller.Name} at {controller.Address} in {controller.SiteName}");
/// </code>
/// A failed call throws an <see cref="RpcException"/> with its Win32 error (<see cref="NetlogonStatus"/>).
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class NetlogonClient(RpcClient rpc)
{
    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>
    /// Locates a domain controller. Fails with <see cref="NetlogonStatus.NoSuchDomain"/> if none meets the
    /// requirements.
    /// </summary>
    /// <param name="domainName">Its domain, by DNS or NetBIOS name; the domain of the server if null.</param>
    /// <param name="siteName">Its site; any, preferably that of the server, if null.</param>
    /// <param name="flags">What it must be, and how to name it.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<DomainControllerInformation> LocateDomainControllerAsync(
        string? domainName = null,
        string? siteName = null,
        LocatorFlags flags = LocatorFlags.None,
        CancellationToken cancellationToken = default)
    {
        var (controller, status) = await Rpc.CallAsync(
            NetlogonService.GetDomainControllerName,
            (null, null, 0, domainName, null, siteName, (uint)flags),
            cancellationToken).ConfigureAwait(false);
        return Returned(NetlogonService.GetDomainControllerName.Name, controller, status);
    }

    /// <summary>The site of the server. Fails with <see cref="NetlogonStatus.NoSiteName"/> if it has none.</summary>
    public async Task<string> GetSiteNameAsync(CancellationToken cancellationToken = default)
    {
        var (siteName, status) = await Rpc.CallAsync(NetlogonService.GetSiteName, null, cancellationToken)
            .ConfigureAwait(false);
        return Returned(NetlogonService.GetSiteName.Name, siteName, status);
    }

    /// <summary>The domains that match one of the flags at least.</summary>
    public async Task<IReadOnlyList<DomainTrust>> GetDomainTrustsAsync(
        DomainTrustFlags flags = DomainTrustFlags.All, CancellationToken cancellationToken = default)
    {
        var (domains, status) = await Rpc
            .CallAsync(NetlogonService.EnumerateDomainTrusts, (null, (uint)flags), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(NetlogonService.EnumerateDomainTrusts.Name, status);
        return domains.Domains ?? [];
    }

    private static T Returned<T>(string operation, T? value, uint status)
        where T : class
    {
        RpcException.ThrowIfFailed(operation, status);
        return value ?? throw new WireFormatException($"{operation} did not return what it was asked for");
    }
}
