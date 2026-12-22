using System.Buffers.Binary;
using System.Net;
using System.Text;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Server;

/// <summary>
/// An endpoint mapper: answers <c>ept_map</c> (C706 appendix O, MS-RPCE 2.2.1.2) for the endpoints registered with it.
/// </summary>
public sealed class EndpointMapper : IRpcService
{
    private readonly object _lock = new();
    private readonly List<Registration> _endpoints = [];

    public SyntaxId Interface => Epm.Interface;

    /// <summary>Registers a TCP endpoint of an interface.</summary>
    /// <param name="syntax">The interface.</param>
    /// <param name="endpoint">Its address, IPv4, and port.</param>
    /// <param name="objectId">The object UUID that clients must ask for; none by default.</param>
    public EndpointMapper Add(SyntaxId syntax, IPEndPoint endpoint, Guid objectId = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        var port = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(port, (ushort)endpoint.Port);
        return Add(
            syntax,
            objectId,
            new Floor(TowerProtocol.Tcp, port),
            new Floor(TowerProtocol.Ip, endpoint.Address.MapToIPv4().GetAddressBytes()));
    }

    /// <summary>Registers a named pipe of an interface.</summary>
    /// <param name="syntax">The interface.</param>
    /// <param name="pipe">The pipe, such as <c>\PIPE\lsass</c>.</param>
    /// <param name="host">The name of the server, such as <c>\\SERVER</c>.</param>
    /// <param name="objectId">The object UUID that clients must ask for; none by default.</param>
    public EndpointMapper Add(SyntaxId syntax, string pipe, string host, Guid objectId = default) => Add(
        syntax,
        objectId,
        new Floor(TowerProtocol.NamedPipe, Encoding.ASCII.GetBytes(pipe + "\0")),
        new Floor(TowerProtocol.NetBios, Encoding.ASCII.GetBytes(host + "\0")));

    public ValueTask<byte[]> CallAsync(RpcCall call, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(call);
        if (call.Opnum != Epm.OpnumMap)
        {
            throw RpcException.Fault($"opnum {call.Opnum}", RpcStatus.NcaSOpRngError);
        }

        var request = EptMapRequest.Decode(call.Syntax, stub);
        var towers = Find(request);
        var response = new EptMapResponse
        {
            // The lookup is complete: there is no handle to go on with.
            Towers = towers,
            Status = towers.Count == 0 ? Epm.NotRegistered : 0,
        };
        return ValueTask.FromResult(response.Encode(call.Syntax, request.MaxTowers));
    }

    private EndpointMapper Add(SyntaxId syntax, Guid objectId, Floor protocol, Floor host)
    {
        var tower = new Tower(
            new Floor(syntax), new Floor(SyntaxId.Ndr20), new Floor(TowerProtocol.Ncacn, 0, 0), protocol, host);
        lock (_lock)
        {
            _endpoints.Add(new Registration(syntax, objectId, protocol.Protocol, tower));
        }

        return this;
    }

    /// <summary>The towers of the interface asked for, over the same protocol.</summary>
    private IReadOnlyList<Tower> Find(EptMapRequest request)
    {
        if (request.Tower.Interface is not { } wanted)
        {
            return [];
        }

        var protocol = request.Tower.Floors.Any(f => f.Protocol == TowerProtocol.NamedPipe)
            ? TowerProtocol.NamedPipe
            : TowerProtocol.Tcp;
        lock (_lock)
        {
            return
            [
                .. _endpoints
                    .Where(e => e.Interface.Uuid == wanted.Uuid
                        && e.Interface.Major == wanted.Major
                        && e.Protocol == protocol
                        && (e.ObjectId == Guid.Empty || e.ObjectId == request.Object))
                    .Select(e => e.Tower)
                    .Take((int)Math.Min(request.MaxTowers, int.MaxValue)),
            ];
        }
    }

    private sealed record Registration(SyntaxId Interface, Guid ObjectId, TowerProtocol? Protocol, Tower Tower);
}
