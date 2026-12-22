using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Interfaces.Workstation;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// Reads the workstation service, which Windows offers on its named pipe only, and without RPC authentication: the SMB
/// session has the caller.
/// </summary>
public class WorkstationLiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task InformationAndUsers(SecurityPackage package)
    {
        var credential = LiveServer.Credential;
        await using var rpc = await LiveServer.ConnectPipeAsync(
            WorkstationService.Pipe, WorkstationService.Interface, AuthLevel.None, package);
        var client = new WorkstationServiceClient(rpc);
        var information = await client.GetInformationAsync();
        Assert.Equal(500u, information.PlatformId);
        Assert.StartsWith(information.ComputerName!, LiveServer.Host, StringComparison.OrdinalIgnoreCase);

        var join = await client.GetJoinInformationAsync();
        Assert.Equal(JoinStatus.Domain, join.Status);
        Assert.Equal(information.DomainName, join.Name, ignoreCase: true);
        Assert.StartsWith(join.Name!, credential.UserName, StringComparison.OrdinalIgnoreCase);

        // For administrators; the account of the machine is always logged on.
        Assert.Contains(await client.GetLoggedOnUsersAsync(), u => u.UserName.EndsWith('$'));
        await client.GetTransportsAsync();
        var names = await client.GetComputerNamesAsync(ComputerNameType.Primary);
        Assert.Contains(
            names, n => n.StartsWith($"{information.ComputerName}.", StringComparison.OrdinalIgnoreCase));
    }
}
