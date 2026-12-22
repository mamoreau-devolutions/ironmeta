using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Netlogon;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// Locates domain controllers and reads trusts, over the named pipe. Nothing here uses or changes a secure channel.
/// </summary>
public class NetlogonLiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task LocatorAndTrusts(SecurityPackage package)
    {
        var domain = LiveServer.Credential.UserName.Split('\\')[0];
        await using var rpc = await LiveServer.ConnectPipeAsync(
            NetlogonService.Pipe, NetlogonService.Interface, AuthLevel.None, package);
        var client = new NetlogonClient(rpc);
        var controller = await client.LocateDomainControllerAsync(
            flags: LocatorFlags.DirectoryServiceRequired | LocatorFlags.ReturnDnsName);
        Assert.StartsWith(@"\\", controller.Name!, StringComparison.Ordinal);
        Assert.True(controller.Flags.HasFlag(DomainControllerFlags.DirectoryService | DomainControllerFlags.Kdc));
        Assert.Contains('.', controller.DomainName!);

        // The same domain by its NetBIOS name, with NetBIOS names back.
        var flat = await client.LocateDomainControllerAsync(
            domain, flags: LocatorFlags.IsNetBiosName | LocatorFlags.ReturnNetBiosName);
        Assert.Equal(domain, flat.DomainName, ignoreCase: true);
        Assert.Equal(controller.DomainGuid, flat.DomainGuid);

        Assert.Equal(controller.SiteName, await client.GetSiteNameAsync());

        var primary = Assert.Single(
            await client.GetDomainTrustsAsync(), t => t.Flags.HasFlag(DomainTrustFlags.Primary));
        Assert.Equal(domain, primary.NetBiosName, ignoreCase: true);
        Assert.Equal(controller.DomainName, primary.DnsName, ignoreCase: true);
        Assert.StartsWith("S-1-5-21-", primary.Sid!.ToString(), StringComparison.Ordinal);

        var error = await Assert.ThrowsAsync<RpcException>(
            () => client.LocateDomainControllerAsync("no-such-domain.invalid"));
        Assert.Equal((RpcError.Status, NetlogonStatus.NoSuchDomain), (error.Error, error.Status));
    }
}
