using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>
/// The client connected to a session: the start of <c>WINSTATIONCLIENT</c> (MS-TSTS 2.2.2.19), a C structure in a buffer.
/// </summary>
public sealed record SessionClient
{
    private const int MinimumSize = 1268;

    /// <summary>The name of the client's computer.</summary>
    public string ComputerName { get; init; } = "";

    public string Domain { get; init; } = "";

    public string UserName { get; init; } = "";

    public string WorkingDirectory { get; init; } = "";

    public string InitialProgram { get; init; } = "";

    /// <summary>The address that the client gives as its own, which may be a private one behind a NAT.</summary>
    public string Address { get; init; } = "";

    public ushort HorizontalResolution { get; init; }

    public ushort VerticalResolution { get; init; }

    public ushort ColorDepth { get; init; }

    /// <summary>0 for the console, 2 for RDP.</summary>
    public ushort ProtocolType { get; init; }

    /// <summary>Reads the structure. The password it may hold is ignored.</summary>
    internal static SessionClient Decode(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < MinimumSize)
        {
            throw new IronMeta.Core.WireFormatException("WINSTATIONCLIENT is cut short");
        }

        return new SessionClient
        {
            ComputerName = Text(buffer, 4, 21),
            Domain = Text(buffer, 46, 18),
            UserName = Text(buffer, 82, 21),
            WorkingDirectory = Text(buffer, 154, 257),
            InitialProgram = Text(buffer, 668, 257),
            Address = Text(buffer, 1196, 31),
            HorizontalResolution = BinaryPrimitives.ReadUInt16LittleEndian(buffer[1258..]),
            VerticalResolution = BinaryPrimitives.ReadUInt16LittleEndian(buffer[1260..]),
            ColorDepth = BinaryPrimitives.ReadUInt16LittleEndian(buffer[1262..]),
            ProtocolType = BinaryPrimitives.ReadUInt16LittleEndian(buffer[1264..]),
        };

        static string Text(ReadOnlySpan<byte> buffer, int offset, int length) =>
            WindowsTypes.Text(MemoryMarshal.Cast<byte, ushort>(buffer.Slice(offset, length * 2)));
    }
}

/// <summary>
/// The operations of the remote connection manager, <c>RCMPublic</c> (MS-TSTS 3.5), on the named pipe <see cref="Pipe"/>.
/// </summary>
public static class RemoteConnectionManager
{
    public const string Pipe = "TermSrv_API_service";

    public static readonly SyntaxId Interface = new("bde95fdf-eee0-45de-9e12-e5a61cd0d4fe", 1, 0);

    public static readonly RpcOperation<uint, (byte[]? Buffer, uint Length, uint Status)> GetClientData =
        new(Interface, 0, "RpcGetClientData", Parameters(U32), Parameters(Unique(ConformantBytes), U32, U32));

    public static readonly RpcOperation<uint, (DateTime? Time, uint Status)> GetLastInputTime =
        new(Interface, 3, "RpcGetLastInputTime", Parameters(U32), Parameters(WindowsTypes.FileTime, U32));

    public static readonly RpcOperation<uint, (IPEndPoint Address, uint Status)> GetRemoteAddress =
        new(Interface, 4, "RpcGetRemoteAddress", Parameters(U32), Parameters(RemoteAddress.Ndr, U32));
}

/// <summary><c>RCM_REMOTEADDRESS</c>: a union of <c>sockaddr</c> structures. The port is in network byte order.</summary>
internal abstract record RemoteAddress
{
    public static readonly NdrType<IPEndPoint> Ndr = Map<IPEndPoint, RemoteAddress>(
        Union<RemoteAddress>(NdrDiscriminant.UInt16)
            .Arm<V4, V4>(2, V4.Members, v => v, v => v)
            .Arm<V6, V6>(23, V6.Members, v => v, v => v),
        FromEndPoint,
        address => address.ToEndPoint());

    public ushort Port { get; set; }

    protected abstract IPAddress ToAddress();

    private static RemoteAddress FromEndPoint(IPEndPoint endPoint)
    {
        var bytes = endPoint.Address.GetAddressBytes();
        var port = BinaryPrimitives.ReverseEndianness((ushort)endPoint.Port);
        return bytes.Length == 4
            ? new V4 { Port = port, Address = BinaryPrimitives.ReadUInt32LittleEndian(bytes) }
            : new V6
            {
                Port = port,
                Address = MemoryMarshal.Cast<byte, ushort>(bytes).ToArray(),
                Scope = (uint)endPoint.Address.ScopeId,
            };
    }

    private IPEndPoint ToEndPoint() => new(ToAddress(), BinaryPrimitives.ReverseEndianness(Port));

    private sealed record V4 : RemoteAddress
    {
        public static readonly NdrType<V4> Members = Struct<V4>()
            .Field(U16, a => a.Port, (a, v) => a.Port = v)
            .Field(U32, a => a.Address, (a, v) => a.Address = v)
            .Field(FixedBytes(8), _ => new byte[8], (_, _) => { });

        public uint Address { get; set; }

        protected override IPAddress ToAddress() => new(Address);
    }

    private sealed record V6 : RemoteAddress
    {
        public static readonly NdrType<V6> Members = Struct<V6>()
            .Field(U16, a => a.Port, (a, v) => a.Port = v)
            .Field(U32, a => a.Flow, (a, v) => a.Flow = v)
            .Field(Fixed(U16, 8), a => a.Address, (a, v) => a.Address = v)
            .Field(U32, a => a.Scope, (a, v) => a.Scope = v);

        public uint Flow { get; set; }

        public ushort[] Address { get; set; } = new ushort[8];

        public uint Scope { get; set; }

        protected override IPAddress ToAddress() => new(MemoryMarshal.AsBytes(Address.AsSpan()), Scope);
    }
}

/// <summary>
/// The clients of the sessions of a server, on a connection bound to <see cref="RemoteConnectionManager.Interface"/>.
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class RemoteConnectionClient(RpcClient rpc)
{
    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The client connected to a session, with the name of its computer.</summary>
    public async Task<SessionClient> GetSessionClientAsync(
        int sessionId, CancellationToken cancellationToken = default)
    {
        var (buffer, _, status) = await Rpc
            .CallAsync(RemoteConnectionManager.GetClientData, (uint)sessionId, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(RemoteConnectionManager.GetClientData.Name, status);
        return SessionClient.Decode(buffer);
    }

    /// <summary>When the user of a session last typed or moved the mouse, in UTC; null if unknown.</summary>
    public async Task<DateTime?> GetLastInputTimeAsync(int sessionId, CancellationToken cancellationToken = default)
    {
        var (time, status) = await Rpc
            .CallAsync(RemoteConnectionManager.GetLastInputTime, (uint)sessionId, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(RemoteConnectionManager.GetLastInputTime.Name, status);
        return time;
    }

    /// <summary>The address from which the client of a session is connected, as the server sees it.</summary>
    /// <remarks>
    /// For a session without a remote client, Windows fails to marshal an address of no family: that is a fault with
    /// <c>nca_s_fault_invalid_tag</c> (0x1C000006).
    /// </remarks>
    public async Task<IPEndPoint> GetRemoteAddressAsync(int sessionId, CancellationToken cancellationToken = default)
    {
        var (address, status) = await Rpc
            .CallAsync(RemoteConnectionManager.GetRemoteAddress, (uint)sessionId, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(RemoteConnectionManager.GetRemoteAddress.Name, status);
        return address;
    }
}
