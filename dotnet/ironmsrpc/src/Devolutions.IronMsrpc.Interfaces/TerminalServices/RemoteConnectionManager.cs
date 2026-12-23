using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary><c>LISTENERENUM</c>: a listener, which takes the connections of clients.</summary>
public sealed record Listener
{
    /// <summary>The IDL has an empty default arm: a level other than 1 is a structure without a listener.</summary>
    internal static readonly NdrType<Listener> Ndr = new LeveledType<Listener>(
        l => l.Level,
        (l, v) => l.Level = v,
        (1, Struct<Listener>()
            .Field(I32, l => l.Id, (l, v) => l.Id = v)
            .Field(Bool32, l => l.IsListening, (l, v) => l.IsListening = v)
            .Field(TerminalServicesTypes.FixedText(33), l => l.Name, (l, v) => l.Name = v)))
    {
        HasDefault = true,
    };

    /// <summary>The level of the structure, which is 1.</summary>
    public uint Level { get; set; } = 1;

    public int Id { get; set; }

    public bool IsListening { get; set; }

    /// <summary>The WinStation, such as <c>RDP-Tcp</c>.</summary>
    public string Name { get; set; } = "";
}

/// <summary><c>QUERY_SESSION_DATA_TYPE</c>.</summary>
public enum SessionDataType : ushort
{
    Module,

    /// <summary><c>WDCONFIG</c>, which <see cref="DriverConfiguration.Decode"/> reads.</summary>
    DriverConfiguration,

    /// <summary>The state of a virtual channel, whose name is the input.</summary>
    VirtualChannel,
    License,
    DeviceId,

    /// <summary>
    /// <c>WINSTATIONVALIDATIONINFORMATION</c>, which <see cref="TerminalServices.LicenseValidation.Decode"/> reads
    /// when it is whole.
    /// </summary>
    LicenseValidation,
}

/// <summary>
/// The operations of the remote connection manager, <c>RCMPublic</c> (MS-TSTS 3.5), on the named pipe
/// <see cref="Pipe"/>.
/// </summary>
public static class RemoteConnectionManager
{
    public const string Pipe = "TermSrv_API_service";

    public static readonly SyntaxId Interface = new("bde95fdf-eee0-45de-9e12-e5a61cd0d4fe", 1, 0);

    public static readonly RpcOperation<uint, (byte[]? Buffer, uint Length, uint Status)> GetClientData =
        new(Interface, 0, "RpcGetClientData", Parameters(U32), Parameters(Unique(ConformantBytes), U32, U32));

    /// <summary>The largest input and output of <c>RpcQuerySessionData</c>.</summary>
    internal const uint MaxSessionData = 8192;

    /// <summary>
    /// The buffer is a <c>WINSTATIONCONFIG</c>, which <see cref="WinStationConfiguration.DecodeStructure"/> reads.
    /// </summary>
    public static readonly RpcOperation<uint, (byte[]? Buffer, uint Status)> GetConfigData =
        new(
            Interface,
            1,
            "RpcGetConfigData",
            Parameters(U32),
            Parameters(TerminalServicesTypes.CountedBytes(), U32));

    /// <summary>The information type is 0 for <c>PROTOCOLSTATUS</c> and 1 for <c>PROTOCOLSTATUSEX</c>.</summary>
    public static readonly RpcOperation<
        (uint SessionId, ushort InformationType), (byte[]? ProtocolStatus, uint Status)> GetProtocolStatus =
        new(
            Interface,
            2,
            "RpcGetProtocolStatus",
            Parameters(U32, Enum16),
            Parameters(TerminalServicesTypes.CountedBytes(), U32));

    public static readonly RpcOperation<uint, (DateTime? Time, uint Status)> GetLastInputTime =
        new(Interface, 3, "RpcGetLastInputTime", Parameters(U32), Parameters(WindowsTypes.FileTime, U32));

    public static readonly RpcOperation<uint, (IPEndPoint Address, uint Status)> GetRemoteAddress =
        new(Interface, 4, "RpcGetRemoteAddress", Parameters(U32), Parameters(RemoteAddress.Ndr, U32));

    /// <summary>For level 1.</summary>
    public static readonly RpcOperation<uint, (Listener[]? Listeners, uint Status)> GetAllListeners =
        new(
            Interface,
            8,
            "RpcGetAllListeners",
            Parameters(U32),
            Parameters(TerminalServicesTypes.CountedArray(Listener.Ndr), U32));

    public static readonly RpcOperation<
        (uint SessionId, ushort InformationType),
        (byte[]? ProtocolStatus, DateTime? Time, uint Status)> GetSessionProtocolLastInputTime =
        new(
            Interface,
            9,
            "RpcGetSessionProtocolLastInputTime",
            Parameters(U32, Enum16),
            Parameters(TerminalServicesTypes.CountedBytes(), WindowsTypes.FileTime, U32));

    public static readonly RpcOperation<
        uint, (uint Count, byte[]? Certificates, uint Status)> GetUserCertificates =
        new(
            Interface,
            10,
            "RpcGetUserCertificates",
            Parameters(U32),
            Parameters(U32, TerminalServicesTypes.CountedBytes(), U32));

    public static readonly RpcOperation<
        (uint SessionId, ushort Type, byte[]? Input, uint MaximumLength),
        (ConformantVaryingArray<byte> Data, uint Length, uint RequiredLength, uint Status)> QuerySessionData =
        new(
            Interface,
            11,
            "RpcQuerySessionData",
            Parameters(U32, Enum16, TerminalServicesTypes.CountedBytes(MaxSessionData), Ranged(U32, 0, MaxSessionData)),
            Parameters(ConformantVarying(U8), U32, U32, U32));
}

/// <summary>
/// <c>RCM_REMOTEADDRESS</c>: a union of <c>sockaddr</c> structures. The port is in network byte order.
/// </summary>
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
        TerminalServicesTypes.ThrowIfFailed(RemoteConnectionManager.GetClientData.Name, status);
        return SessionClient.Decode(buffer);
    }

    /// <summary>When the user of a session last typed or moved the mouse, in UTC; null if unknown.</summary>
    public async Task<DateTime?> GetLastInputTimeAsync(int sessionId, CancellationToken cancellationToken = default)
    {
        var (time, status) = await Rpc
            .CallAsync(RemoteConnectionManager.GetLastInputTime, (uint)sessionId, cancellationToken)
            .ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(RemoteConnectionManager.GetLastInputTime.Name, status);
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
        TerminalServicesTypes.ThrowIfFailed(RemoteConnectionManager.GetRemoteAddress.Name, status);
        return address;
    }

    /// <summary>The configuration of the WinStation of a session.</summary>
    public async Task<WinStationConfiguration> GetConfigurationAsync(
        int sessionId, CancellationToken cancellationToken = default)
    {
        var (buffer, status) = await Rpc
            .CallAsync(RemoteConnectionManager.GetConfigData, (uint)sessionId, cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(RemoteConnectionManager.GetConfigData.Name, status);
        return WinStationConfiguration.DecodeStructure(buffer);
    }

    /// <summary>The traffic of a session.</summary>
    /// <param name="sessionId">The session.</param>
    /// <param name="extended">Whether to ask for <see cref="ProtocolStatus.ExtendedCounters"/> too.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<ProtocolStatus> GetProtocolStatusAsync(
        int sessionId, bool extended = false, CancellationToken cancellationToken = default)
    {
        var request = ((uint)sessionId, extended ? (ushort)1 : (ushort)0);
        var (buffer, status) = await Rpc
            .CallAsync(RemoteConnectionManager.GetProtocolStatus, request, cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(RemoteConnectionManager.GetProtocolStatus.Name, status);
        return ProtocolStatus.Decode(buffer);
    }

    /// <summary>The listeners that the caller may query.</summary>
    public async Task<IReadOnlyList<Listener>> GetListenersAsync(CancellationToken cancellationToken = default)
    {
        var (listeners, status) = await Rpc
            .CallAsync(RemoteConnectionManager.GetAllListeners, 1u, cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(RemoteConnectionManager.GetAllListeners.Name, status);
        return listeners ?? [];
    }

    /// <summary>The traffic of a session, and when its protocol last had input, in UTC.</summary>
    public async Task<(ProtocolStatus Status, DateTime? LastInputTime)> GetProtocolLastInputTimeAsync(
        int sessionId, bool extended = false, CancellationToken cancellationToken = default)
    {
        var request = ((uint)sessionId, extended ? (ushort)1 : (ushort)0);
        var (buffer, time, status) = await Rpc
            .CallAsync(RemoteConnectionManager.GetSessionProtocolLastInputTime, request, cancellationToken)
            .ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(RemoteConnectionManager.GetSessionProtocolLastInputTime.Name, status);
        return (ProtocolStatus.Decode(buffer), time);
    }

    /// <summary>
    /// The certificates with which the client of a session connected: how many, and their bytes, whose format the
    /// protocol does not give. Windows Server 2025 fails with 0x80090302 when there are none.
    /// </summary>
    public async Task<(uint Count, byte[] Certificates)> GetUserCertificatesAsync(
        int sessionId, CancellationToken cancellationToken = default)
    {
        var (count, certificates, status) = await Rpc
            .CallAsync(RemoteConnectionManager.GetUserCertificates, (uint)sessionId, cancellationToken)
            .ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(RemoteConnectionManager.GetUserCertificates.Name, status);
        return (count, certificates ?? []);
    }

    /// <summary>Data that the protocol driver of a session has. The largest answer is 8192 bytes.</summary>
    /// <remarks>
    /// Windows Server 2025 has <see cref="SessionDataType.DriverConfiguration"/> and
    /// <see cref="SessionDataType.DeviceId"/>. It answers 0x80070057 for <see cref="SessionDataType.License"/>, and
    /// <c>E_NOTIMPL</c> (0x80004001) for the others.
    /// </remarks>
    /// <param name="sessionId">The session.</param>
    /// <param name="type">What to ask for.</param>
    /// <param name="input">
    /// For <see cref="SessionDataType.VirtualChannel"/>, the name of the channel. The protocol does not give its
    /// encoding.
    /// </param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<byte[]> QuerySessionDataAsync(
        int sessionId, SessionDataType type, byte[]? input = null, CancellationToken cancellationToken = default)
    {
        var request = ((uint)sessionId, (ushort)type, input, RemoteConnectionManager.MaxSessionData);
        var (data, length, _, status) = await Rpc
            .CallAsync(RemoteConnectionManager.QuerySessionData, request, cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(RemoteConnectionManager.QuerySessionData.Name, status);
        return data.Items.Length == length
            ? data.Items
            : throw new WireFormatException($"a length of {length} for {data.Items.Length} bytes");
    }
}
