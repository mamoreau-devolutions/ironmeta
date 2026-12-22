using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DirectoryRoles;

/// <summary>
/// The operation of <c>dssetup</c>, the directory services setup (MS-DSSP 3.2.5), on the named pipe
/// <see cref="Pipe"/>. Its status is a Win32 error.
/// </summary>
public static class DirectoryRoleService
{
    /// <summary>The named pipe, which it shares with the local security authority.</summary>
    public const string Pipe = "lsarpc";

    public static readonly SyntaxId Interface = new("3919286a-b10c-11d0-9ba8-00c04fd92ef5", 0, 0);

    /// <summary>
    /// <c>DsRolerGetPrimaryDomainInformation</c>, at a <see cref="DirectoryRoleLevel"/>. The information is null when
    /// it fails.
    /// </summary>
    public static readonly RpcOperation<ushort, (DirectoryRoleInformation? Information, uint Status)>
        GetPrimaryDomainInformation = new(
            Interface,
            0,
            "DsRolerGetPrimaryDomainInformation",
            Parameters(Enum16),
            Parameters(Unique(DirectoryRoleInformation.Ndr), U32));
}
