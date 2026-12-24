using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DirectoryReplication;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>Reads names and domain controllers over TCP. Nothing here replicates, or changes the directory.</summary>
public class DirectoryReplicationLiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task NamesAndDomainControllers(SecurityPackage package)
    {
        var user = LiveServer.Credential.UserName;
        await using var rpc = await RpcConnection.ConnectAsync(
            LiveServer.Host, DirectoryReplicationService.Interface, LiveServer.OptionsFor(package));
        await using var directory = await new DirectoryReplicationClient(rpc).BindAsync();
        Assert.True(directory.ServerExtensions.Capabilities.HasFlag(DirectoryCapabilities.Base));
        Assert.NotNull(directory.ServerExtensions.SiteObjectGuid);

        // The account to a DN, and back in other formats.
        var found = await directory.TranslateNamesAsync(
            DirectoryNameFormat.AccountName,
            DirectoryNameFormat.DistinguishedName,
            [user, @"NOSUCHDOMAIN\nobody"]);
        Assert.Equal(DirectoryNameStatus.Success, found[0].Status);
        Assert.StartsWith("CN=", found[0].Name!, StringComparison.Ordinal);
        Assert.NotEqual(DirectoryNameStatus.Success, found[1].Status);
        foreach (var format in (DirectoryNameFormat[])
            [DirectoryNameFormat.AccountName, DirectoryNameFormat.CanonicalName, DirectoryNameFormat.UniqueId])
        {
            var back = Assert.Single(await directory.TranslateNamesAsync(
                DirectoryNameFormat.DistinguishedName, format, [found[0].Name!]));
            Assert.Equal(DirectoryNameStatus.Success, back.Status);
            Assert.True(format != DirectoryNameFormat.AccountName
                || user.Equals(back.Name, StringComparison.OrdinalIgnoreCase));
            Assert.True(format != DirectoryNameFormat.UniqueId || Guid.TryParseExact(back.Name, "B", out _));
        }

        var controllers = await directory.GetDomainControllersAsync(found[0].DomainName!);
        Assert.Single(controllers, c => c.IsPrimary);
        Assert.All(controllers, c => Assert.True(c.DnsHostName is not null && c.SiteName is not null));
        Assert.Contains(controllers, c => c.SiteObjectGuid == directory.ServerExtensions.SiteObjectGuid);
        Assert.Contains(controllers, c => c.SettingsObjectGuid != Guid.Empty);

        // The older structure tells the same.
        var (_, reply, status) = await rpc.CallAsync(
            DirectoryReplicationService.GetDomainControllerInfo,
            (directory.Handle, 1u, new DomainControllerInfoRequest { DomainName = found[0].DomainName, Level = 1 }));
        Assert.Equal(0u, status);
        Assert.IsType<DomainControllerInfoReplyV1>(reply);
        Assert.Equal(controllers.Select(c => c.ServerObjectName), reply.Items!.Select(c => c.ServerObjectName));

        var error = await Assert.ThrowsAsync<RpcException>(
            () => directory.GetDomainControllersAsync("no-such-domain.invalid"));
        Assert.Equal(RpcError.Status, error.Error);

        // The state of the replication; a domain with one domain controller has no partners.
        var domain = string.Join(',', found[0].Name!.Split(',').Where(p => p.StartsWith("DC=", StringComparison.Ordinal)));
        Assert.All(await directory.GetReplicationPartnersAsync(), p => Assert.NotNull(p.SettingsObjectName));
        await directory.GetNotifiedPartnersAsync(domain);
        await directory.GetReplicationFailuresAsync();
        Assert.NotNull((await directory.GetReplicationQueueAsync()).Items);
        Assert.Contains(await directory.GetReplicationCursorsAsync(domain), c => c.Usn > 0);
        var change = Assert.Single(
            await directory.GetAttributeChangesAsync(found[0].Name!), c => c.AttributeName == "objectClass");
        Assert.True(change.Version >= 1 && change.Changed is not null);
        Assert.Contains(
            await directory.GetValueChangesAsync($"CN=Administrators,CN=Builtin,{domain}", "member"),
            m => m.Deleted is null && m.AttributeName == "member" && m.Created is not null);

        // The server closes the handle.
        Assert.Equal((default, 0u), await rpc.CallAsync(DirectoryReplicationService.Unbind, directory.Handle));
    }
}
