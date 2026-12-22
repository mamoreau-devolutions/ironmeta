using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Interfaces.DirectoryRoles;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>Reads the role of a machine of a domain, over the named pipe.</summary>
public class DirectoryRolesLiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task RoleAndDomain(SecurityPackage package)
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(
            DirectoryRoleService.Pipe, DirectoryRoleService.Interface, AuthLevel.None, package);
        var client = new DirectoryRoleClient(rpc);
        var role = await client.GetDomainRoleAsync();
        Assert.True(role.IsDomainController || role.MachineRole is MachineRole.MemberServer
            or MachineRole.MemberWorkstation);
        Assert.Equal(role.IsDomainController, role.Flags.HasFlag(DirectoryRoleFlags.DirectoryRunning));
        Assert.Contains('.', role.DnsName!);
        Assert.False(string.IsNullOrEmpty(role.NetBiosName));
        Assert.NotNull(role.ForestName);
        Assert.NotNull(role.DomainGuid);
        Assert.NotEqual(Guid.Empty, role.DomainGuid);

        Assert.Equal(0u, (await client.GetUpgradeInformationAsync()).OperationState);
        Assert.Equal(RoleOperationState.Idle, (await client.GetOperationInformationAsync()).State);
    }
}
