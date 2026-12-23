using System.Net;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary><c>TSVIPSession</c>: the address that a server gave to a session of its own.</summary>
public sealed record SessionAddress
{
    /// <summary><c>TSVIP_MAX_ADAPTER_ADDRESS_LENGTH</c>.</summary>
    private const int MaxPhysicalAddress = 16;

    /// <summary><c>TSVIPAddress</c>, whose socket address is laid out as that of <c>RCM_REMOTEADDRESS</c>.</summary>
    private static readonly NdrType<SessionAddress> AddressNdr = Struct<SessionAddress>()
        .Field(U32, _ => 1u, (_, _) => { })
        .Field(RemoteAddress.Ndr, a => new IPEndPoint(a.Address, 0), (a, v) => a.Address = v.Address)
        .Field(U32, a => a.PrefixOrSubnetMask, (a, v) => a.PrefixOrSubnetMask = v)
        .Field(Ranged(U32, 0, MaxPhysicalAddress), a => (uint)a.PhysicalAddress.Length, (_, _) => { })
        .Field(Varying(U8, MaxPhysicalAddress), a => a.PhysicalAddress, (a, v) => a.PhysicalAddress = v)
        .Field(U32, a => a.LeaseExpires, (a, v) => a.LeaseExpires = v)
        .Field(U32, a => a.T1, (a, v) => a.T1 = v)
        .Field(U32, a => a.T2, (a, v) => a.T2 = v);

    internal static readonly NdrType<SessionAddress> Ndr = Struct<SessionAddress>()
        .Field(U32, _ => 1u, (_, _) => { })
        .Field(U32, a => a.SessionId, (a, v) => a.SessionId = v)
        .Field(AddressNdr, a => a, (a, v) => a.CopyAddress(v));

    public uint SessionId { get; set; }

    public IPAddress Address { get; set; } = IPAddress.Any;

    /// <summary>For IPv4 the mask in network byte order, for IPv6 the length of the prefix.</summary>
    public uint PrefixOrSubnetMask { get; set; }

    /// <summary>The address of the adapter, of up to 16 bytes.</summary>
    public byte[] PhysicalAddress { get; set; } = [];

    /// <summary>When the lease ends, as the server's DHCP client counts it.</summary>
    public uint LeaseExpires { get; set; }

    /// <summary>When to renew the lease.</summary>
    public uint T1 { get; set; }

    /// <summary>When to ask any server for the lease.</summary>
    public uint T2 { get; set; }

    private void CopyAddress(SessionAddress other)
    {
        Address = other.Address;
        PrefixOrSubnetMask = other.PrefixOrSubnetMask;
        PhysicalAddress = other.PhysicalAddress;
        LeaseExpires = other.LeaseExpires;
        T1 = other.T1;
        T2 = other.T2;
    }
}

/// <summary>The operation of <c>TSVIPPublic</c> (MS-TSTS 3.9), on the named pipe <see cref="Pipe"/>.</summary>
public static class VirtualIp
{
    public const string Pipe = "TSVIP_Service";

    public static readonly SyntaxId Interface = new("53b46b02-c73b-4a3e-8dee-b16b80672fc0", 1, 0);

    /// <summary>The family is 2, IPv4.</summary>
    public static readonly RpcOperation<
        (ushort Family, uint SessionId), (SessionAddress Session, uint Status)> GetSessionIP =
        new(Interface, 0, "RpcGetSessionIP", Parameters(U16, U32), Parameters(SessionAddress.Ndr, U32));
}

/// <summary>
/// The addresses that a server gives to its sessions, on a connection bound to <see cref="VirtualIp.Interface"/>. The
/// service only runs when virtual IP addresses are configured: without it there is no such pipe.
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class VirtualIpClient(RpcClient rpc)
{
    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The IPv4 address of a session. The caller is its user or an administrator.</summary>
    public async Task<SessionAddress> GetSessionIPAsync(int sessionId, CancellationToken cancellationToken = default)
    {
        var (address, status) = await Rpc
            .CallAsync(VirtualIp.GetSessionIP, ((ushort)2, (uint)sessionId), cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(VirtualIp.GetSessionIP.Name, status);
        return address;
    }
}
