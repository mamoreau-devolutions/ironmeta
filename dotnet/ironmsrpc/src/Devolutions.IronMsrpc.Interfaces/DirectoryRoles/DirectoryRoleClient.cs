using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;

namespace Devolutions.IronMsrpc.Interfaces.DirectoryRoles;

/// <summary>
/// The role of a machine in its domain, on a connection bound to <see cref="DirectoryRoleService.Interface"/>:
/// <code>
/// var role = await new DirectoryRoleClient(rpc).GetDomainRoleAsync();
/// Console.WriteLine($"{role.MachineRole} of {role.DnsName}");
/// </code>
/// A failed call throws an <see cref="RpcException"/> with its Win32 error.
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class DirectoryRoleClient(RpcClient rpc)
{
    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The role of the machine, and its domain.</summary>
    public Task<DomainRole> GetDomainRoleAsync(CancellationToken cancellationToken = default) =>
        GetAsync<DomainRole>(DirectoryRoleLevel.Basic, cancellationToken);

    /// <summary>Whether the upgrade of a domain controller is not over.</summary>
    public Task<UpgradeInformation> GetUpgradeInformationAsync(CancellationToken cancellationToken = default) =>
        GetAsync<UpgradeInformation>(DirectoryRoleLevel.UpgradeStatus, cancellationToken);

    /// <summary>Whether the machine is becoming, or ceasing to be, a domain controller.</summary>
    public Task<OperationInformation> GetOperationInformationAsync(CancellationToken cancellationToken = default) =>
        GetAsync<OperationInformation>(DirectoryRoleLevel.OperationState, cancellationToken);

    private async Task<T> GetAsync<T>(DirectoryRoleLevel level, CancellationToken cancellationToken)
        where T : DirectoryRoleInformation
    {
        var operation = DirectoryRoleService.GetPrimaryDomainInformation;
        var (information, status) = await Rpc.CallAsync(operation, (ushort)level, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation.Name, status);
        return information as T
            ?? throw new WireFormatException($"{operation.Name} did not return what it was asked for");
    }
}
