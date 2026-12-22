using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DirectoryRoles;
using Devolutions.IronMsrpc.NamedPipes;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.NamedPipes;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The tests of the Rust crate <c>ironmsrpc-dssp</c>: its unit tests, and its client against a domain controller and a
/// member server in memory.
/// </summary>
public class DirectoryRolesTests
{
    private const uint InvalidParameter = 87;

    private static readonly Guid DomainGuid = new(1, 2, 3, [4, 4, 4, 4, 4, 4, 4, 4]);

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Stubs(NdrSyntax syntax)
    {
        var operation = DirectoryRoleService.GetPrimaryDomainInformation;
        CheckRequest("Basic", operation, syntax)((ushort)DirectoryRoleLevel.Basic);
        Assert.Equal(
            syntax == NdrSyntax.Ndr20 ? [1, 0] : [1, 0, 0, 0],
            operation.Request.Encode(syntax, (ushort)DirectoryRoleLevel.Basic));

        var member = new DomainRole
        {
            MachineRole = MachineRole.MemberServer,
            Flags = DirectoryRoleFlags.DomainGuidPresent,
            NetBiosName = "CONTOSO",
            DnsName = "contoso.com",
            ForestName = "contoso.com",
            DomainGuid = DomainGuid,
        };
        var decoded = CheckResponse("BasicResponse", operation, syntax)((member, 0)).Information;
        Assert.Equal(member, decoded);
        Assert.Equal(DomainGuid, Assert.IsType<DomainRole>(decoded).DomainGuid);

        // Without the flag, the GUID means nothing.
        var workgroup = new DomainRole
        {
            MachineRole = MachineRole.StandaloneServer,
            NetBiosName = "WORKGROUP",
            DomainGuid = DomainGuid,
        };
        decoded = CheckResponse("WorkgroupResponse", operation, syntax)((workgroup, 0)).Information;
        Assert.Null(Assert.IsType<DomainRole>(decoded).DomainGuid);

        var upgrade = new UpgradeInformation
        {
            OperationState = (uint)DirectoryRoleFlags.UpgradeInProgress,
            PreviousRole = PreviousServerRole.Primary,
        };
        Assert.Equal(upgrade, CheckResponse("UpgradeResponse", operation, syntax)((upgrade, 0)).Information);
        var change = new OperationInformation { State = RoleOperationState.NeedsReboot };
        Assert.Equal(change, CheckResponse("OperationResponse", operation, syntax)((change, 0)).Information);
        Assert.Null(CheckResponse("Failed", operation, syntax)((null, InvalidParameter)).Information);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task DomainControllerWithAuthentication(NdrSyntax syntax)
    {
        await using var rpc = await ConnectAsync(
            Machine(
                MachineRole.PrimaryDomainController,
                DirectoryRoleFlags.DirectoryRunning | DirectoryRoleFlags.DomainGuidPresent),
            syntax);
        var role = await new DirectoryRoleClient(rpc).GetDomainRoleAsync();
        Assert.Equal(MachineRole.PrimaryDomainController, role.MachineRole);
        Assert.True(role.IsDomainController);
        Assert.Equal(
            ("CONTOSO", "contoso.example", "example", DomainGuid),
            (role.NetBiosName, role.DnsName, role.ForestName, role.DomainGuid));
        await CheckLevelsAsync(rpc);
    }

    /// <summary>As Windows clients reach it: with the authentication of the SMB session only.</summary>
    [Fact]
    public async Task MemberServerOverANamedPipe()
    {
        var server = new RpcServer([Machine(MachineRole.MemberServer, DirectoryRoleFlags.None)]);
        using var smb = new SmbPipes((pipe, token) => server.ServeAsync(pipe, token), SmbPipes.Account);
        var ipc = await smb.ConnectAsync(SmbPipes.Account);
        await using var smbClient = ipc.Session.Client;
        await using var rpc = await PipeConnection.BindAsync(ipc, SmbPipes.Name, DirectoryRoleService.Interface);
        Assert.Equal(AuthLevel.None, rpc.AuthLevel);
        var role = await new DirectoryRoleClient(rpc).GetDomainRoleAsync();
        Assert.Equal(MachineRole.MemberServer, role.MachineRole);
        Assert.False(role.IsDomainController);
        Assert.Null(role.DomainGuid);
        await CheckLevelsAsync(rpc);
    }

    [Fact]
    public async Task HostileServers()
    {
        (DirectoryRoleInformation?, uint) response = (null, 0);
        await using var rpc = await TestServer.ConnectAsync(
            new RpcService(DirectoryRoleService.Interface).Serve(
                DirectoryRoleService.GetPrimaryDomainInformation, (_, _) => response));
        var client = new DirectoryRoleClient(rpc);

        // Nothing, and the information of another level.
        await Assert.ThrowsAsync<WireFormatException>(() => client.GetDomainRoleAsync());
        response = (new OperationInformation(), 0);
        await Assert.ThrowsAsync<WireFormatException>(() => client.GetDomainRoleAsync());
        await Assert.ThrowsAsync<WireFormatException>(() => client.GetUpgradeInformationAsync());
        response = (new DomainRole(), 0);
        await Assert.ThrowsAsync<WireFormatException>(() => client.GetOperationInformationAsync());

        // A role that does not exist is no domain controller.
        response = (new DomainRole { MachineRole = (MachineRole)6 }, 0);
        Assert.False((await client.GetDomainRoleAsync()).IsDomainController);
        response = (new DomainRole(), 5);
        await FailsAsync(5, () => client.GetDomainRoleAsync());
    }

    private static async Task CheckLevelsAsync(RpcClient rpc)
    {
        var client = new DirectoryRoleClient(rpc);
        Assert.Equal(new UpgradeInformation(), await client.GetUpgradeInformationAsync());
        Assert.Equal(RoleOperationState.Active, (await client.GetOperationInformationAsync()).State);
        Assert.Equal(
            (null, InvalidParameter), await rpc.CallAsync(DirectoryRoleService.GetPrimaryDomainInformation, (ushort)9));
    }

    private static RpcService Machine(MachineRole role, DirectoryRoleFlags flags) =>
        new RpcService(DirectoryRoleService.Interface).Serve(
            DirectoryRoleService.GetPrimaryDomainInformation,
            (_, level) => (DirectoryRoleLevel)level switch
            {
                DirectoryRoleLevel.Basic => (
                    new DomainRole
                    {
                        MachineRole = role,
                        Flags = flags,
                        NetBiosName = "CONTOSO",
                        DnsName = "contoso.example",
                        ForestName = "example",
                        DomainGuid = DomainGuid,
                    },
                    0u),
                DirectoryRoleLevel.UpgradeStatus => (new UpgradeInformation(), 0u),
                DirectoryRoleLevel.OperationState => (
                    new OperationInformation { State = RoleOperationState.Active }, 0u),
                _ => ((DirectoryRoleInformation?)null, InvalidParameter),
            });

    /// <summary>With NTLM and packet privacy.</summary>
    private static async Task<RpcClient> ConnectAsync(RpcService service, NdrSyntax syntax)
    {
        var options = new RpcServerOptions
        {
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Accounts = [EchoService.Alice],
            MinimumAuthLevel = AuthLevel.PacketPrivacy,
        };
        var config = new BindConfig(service.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 };
        var rpc = await TestServer.ConnectAsync(new RpcServer([service], options), TestServer.Authenticated(config));
        Assert.Equal(syntax, rpc.Context(service.Interface).Syntax);
        return rpc;
    }

    private static async Task FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    /// <summary>Checks what the request encodes to, then decodes and encodes it again.</summary>
    private static Action<TRequest> CheckRequest<TRequest, TResponse>(
        string name, RpcOperation<TRequest, TResponse> operation, NdrSyntax syntax) => request =>
    {
        var expected = DirectoryRolesVectors.Get(name, syntax);
        Assert.Equal(expected, operation.Request.Encode(syntax, request));
        Assert.Equal(expected, operation.Request.Encode(syntax, operation.Request.Decode(syntax, expected)));
        CheckHostile(operation.Request, syntax, expected);
    };

    /// <summary>Checks what the response encodes to, and returns it decoded.</summary>
    private static Func<TResponse, TResponse> CheckResponse<TRequest, TResponse>(
        string name, RpcOperation<TRequest, TResponse> operation, NdrSyntax syntax) => response =>
    {
        var expected = DirectoryRolesVectors.Get(name, syntax);
        Assert.Equal(expected, operation.Response.Encode(syntax, response));
        CheckHostile(operation.Response, syntax, expected);
        var decoded = operation.Response.Decode(syntax, expected);
        Assert.Equal(expected, operation.Response.Encode(syntax, decoded));
        return decoded;
    };

    /// <summary>A stub cut short or with a wrong byte decodes to something, or fails as malformed.</summary>
    private static void CheckHostile<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        for (var i = 0; i < stub.Length; i++)
        {
            Assert.ThrowsAny<WireFormatException>(() => parameters.Decode(syntax, stub.AsMemory(0, i)));
            foreach (var value in (byte[])[0, 1, 0x7F, 0x80, 0xFF])
            {
                var changed = (byte[])stub.Clone();
                changed[i] = value;
                try
                {
                    parameters.Decode(syntax, changed);
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }
}
