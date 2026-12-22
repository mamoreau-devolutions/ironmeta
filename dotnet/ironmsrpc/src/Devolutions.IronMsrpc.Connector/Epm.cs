using System.Buffers.Binary;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Connector;

/// <summary>
/// The endpoint mapper (<c>ept_map</c>, C706 appendix O and MS-RPCE 2.2.1.2): which port or pipe serves an interface.
/// </summary>
public static class Epm
{
    /// <summary><c>ept_map</c>.</summary>
    public const ushort OpnumMap = 3;

    /// <summary>The endpoint mapper's well-known TCP port.</summary>
    public const int Port = 135;

    /// <summary><c>ept_map</c> found no endpoint for the interface.</summary>
    public const uint NotRegistered = 0x16C9_A0D6;

    /// <summary>The endpoint mapper interface.</summary>
    public static SyntaxId Interface { get; } = new("e1af8308-5d1f-11c9-91a4-08002b14a0fa", 3, 0);
}

/// <summary>Protocol identifiers of the tower floors.</summary>
public enum TowerProtocol : byte
{
    Tcp = 0x07,
    Udp = 0x08,
    Ip = 0x09,

    /// <summary>Connection-oriented RPC (<c>ncacn</c>).</summary>
    Ncacn = 0x0B,

    /// <summary>Local RPC (<c>ncalrpc</c>).</summary>
    Ncalrpc = 0x0C,

    /// <summary>A UUID and major version (interface or transfer syntax).</summary>
    Uuid = 0x0D,

    /// <summary>SMB named pipe.</summary>
    NamedPipe = 0x0F,

    /// <summary>NetBIOS host name.</summary>
    NetBios = 0x11,
    Http = 0x1F,
}

/// <summary>One floor of a tower.</summary>
/// <param name="LeftHandSide">
/// The protocol identifier, followed by the UUID and major version for <see cref="TowerProtocol.Uuid"/>.
/// </param>
/// <param name="RightHandSide">The address data of the protocol.</param>
public sealed record Floor(byte[] LeftHandSide, byte[] RightHandSide)
{
    private const int SyntaxLength = 19;

    public Floor(TowerProtocol protocol, params byte[] rightHandSide)
        : this([(byte)protocol], rightHandSide)
    {
    }

    /// <summary>A floor naming an interface or transfer syntax.</summary>
    public Floor(SyntaxId syntax)
        : this(LeftOf(syntax), [(byte)syntax.Minor, (byte)(syntax.Minor >> 8)])
    {
    }

    public TowerProtocol? Protocol => LeftHandSide.Length == 0 ? null : (TowerProtocol)LeftHandSide[0];

    /// <summary>The interface or transfer syntax of a <see cref="TowerProtocol.Uuid"/> floor; null for another one.</summary>
    public SyntaxId? Syntax =>
        Protocol != TowerProtocol.Uuid || LeftHandSide.Length != SyntaxLength
            ? null
            : new SyntaxId(
                new Guid(LeftHandSide.AsSpan(1, 16)),
                BinaryPrimitives.ReadUInt16LittleEndian(LeftHandSide.AsSpan(17))
                | (RightHandSide.Length == 2 ? (uint)BinaryPrimitives.ReadUInt16LittleEndian(RightHandSide) << 16 : 0));

    private static byte[] LeftOf(SyntaxId syntax)
    {
        var bytes = new byte[SyntaxLength];
        bytes[0] = (byte)TowerProtocol.Uuid;
        syntax.Uuid.TryWriteBytes(bytes.AsSpan(1));
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(17), syntax.Major);
        return bytes;
    }
}

/// <summary>
/// A protocol tower (C706 appendix L): a protocol stack as floors, each a protocol identifier (left-hand side) and its address
/// data (right-hand side).
/// </summary>
public sealed class Tower(params Floor[] floors)
{
    /// <summary><c>twr_t</c>: the octets of a tower, as a conformant structure.</summary>
    internal static readonly NdrType<byte[]> Ndr = Map(
        Struct<Octets>()
            .Field(U32, t => (uint)t.Value.Length, (_, _) => { })
            .Field(ConformantBytes, t => t.Value, (t, v) => t.Value = v),
        bytes => new Octets { Value = bytes },
        octets => octets.Value);

    public IReadOnlyList<Floor> Floors { get; } = floors;

    /// <summary>The interface of the first floor.</summary>
    public SyntaxId? Interface => Floors.Count == 0 ? null : Floors[0].Syntax;

    /// <summary>The TCP port, from its big-endian floor.</summary>
    public ushort? TcpPort => Address(TowerProtocol.Tcp) is { Length: 2 } port ? BinaryPrimitives.ReadUInt16BigEndian(port) : null;

    public IPAddress? IPv4 => Address(TowerProtocol.Ip) is { Length: 4 } address ? new IPAddress(address) : null;

    /// <summary>The named pipe, such as <c>\PIPE\lsass</c>.</summary>
    public string? PipeName => Text(TowerProtocol.NamedPipe);

    /// <summary>The NetBIOS name of the host.</summary>
    public string? NetBiosName => Text(TowerProtocol.NetBios);

    /// <summary>
    /// The tower <c>ept_map</c> takes to look up <paramref name="syntax"/> over TCP (<c>ncacn_ip_tcp</c>), port and address
    /// unset.
    /// </summary>
    public static Tower OverTcp(SyntaxId syntax) => new(
        new Floor(syntax),
        new Floor(SyntaxId.Ndr20),
        new Floor(TowerProtocol.Ncacn, 0, 0),
        new Floor(TowerProtocol.Tcp, 0, 0),
        new Floor(TowerProtocol.Ip, 0, 0, 0, 0));

    /// <summary>
    /// The tower to look up <paramref name="syntax"/> over SMB named pipes (<c>ncacn_np</c>).
    /// </summary>
    public static Tower OverNamedPipe(SyntaxId syntax) => new(
        new Floor(syntax),
        new Floor(SyntaxId.Ndr20),
        new Floor(TowerProtocol.Ncacn, 0, 0),
        new Floor(TowerProtocol.NamedPipe, 0),
        new Floor(TowerProtocol.NetBios, 0));

    /// <summary>The tower octets: floor count, then each floor (all little-endian lengths).</summary>
    public byte[] Encode()
    {
        var writer = new WireWriter();
        writer.WriteUInt16LittleEndian(checked((ushort)Floors.Count));
        foreach (var floor in Floors)
        {
            writer.WriteUInt16LittleEndian(checked((ushort)floor.LeftHandSide.Length));
            writer.WriteBytes(floor.LeftHandSide);
            writer.WriteUInt16LittleEndian(checked((ushort)floor.RightHandSide.Length));
            writer.WriteBytes(floor.RightHandSide);
        }

        return writer.ToArray();
    }

    public static Tower Decode(ReadOnlySpan<byte> bytes)
    {
        var reader = new WireReader(bytes);
        var count = reader.ReadUInt16LittleEndian();
        var floors = new List<Floor>();
        for (var i = 0; i < count; i++)
        {
            floors.Add(new Floor(
                reader.ReadBytes(reader.ReadUInt16LittleEndian()).ToArray(),
                reader.ReadBytes(reader.ReadUInt16LittleEndian()).ToArray()));
        }

        return new Tower([.. floors]);
    }

    private byte[]? Address(TowerProtocol protocol) =>
        Floors.FirstOrDefault(floor => floor.Protocol == protocol)?.RightHandSide;

    private string? Text(TowerProtocol protocol)
    {
        if (Address(protocol) is not { } bytes)
        {
            return null;
        }

        var end = Array.IndexOf(bytes, (byte)0);
        return Encoding.UTF8.GetString(bytes, 0, end < 0 ? bytes.Length : end);
    }

    private sealed class Octets
    {
        public byte[] Value { get; set; } = [];
    }
}

/// <summary>The <c>[in]</c> parameters of <c>ept_map</c>.</summary>
public sealed class EptMapRequest
{
    public EptMapRequest(Tower tower)
    {
        Tower = tower;
    }

    public Guid Object { get; init; }

    public Tower Tower { get; }

    /// <summary>The null handle for the first call; the returned handle to continue a lookup.</summary>
    public ContextHandle EntryHandle { get; init; }

    public uint MaxTowers { get; init; } = 4;

    /// <summary>What a server receives.</summary>
    public static EptMapRequest Decode(NdrSyntax syntax, ReadOnlyMemory<byte> stub)
    {
        var decoder = new NdrDecoder(syntax, stub);
        var objectId = decoder.ReadValue(FullValue(Uuid));
        var tower = decoder.ReadValue(Full(Tower.Ndr)) ?? throw new WireFormatException("ept_map without a tower");
        return new EptMapRequest(Tower.Decode(tower))
        {
            Object = objectId ?? Guid.Empty,
            EntryHandle = decoder.ReadValue(ContextHandle.Ndr),
            MaxTowers = decoder.ReadValue(U32),
        };
    }

    /// <summary>The stub data, each parameter marshaled in turn.</summary>
    public byte[] Encode(NdrSyntax syntax)
    {
        var encoder = new NdrEncoder(syntax);

        // Windows rejects a null object pointer: the nil UUID stands for no object.
        encoder.WriteValue(FullValue(Uuid), Object);
        encoder.WriteValue(Full(Tower.Ndr), Tower.Encode());
        encoder.WriteValue(ContextHandle.Ndr, EntryHandle);
        encoder.WriteValue(U32, MaxTowers);
        return encoder.ToArray();
    }
}

/// <summary>The <c>[out]</c> parameters of <c>ept_map</c>.</summary>
public sealed class EptMapResponse
{
    public ContextHandle EntryHandle { get; init; }

    public IReadOnlyList<Tower> Towers { get; init; } = [];

    /// <summary>0, or an error such as <see cref="Epm.NotRegistered"/>.</summary>
    public uint Status { get; init; }

    public static EptMapResponse Decode(NdrSyntax syntax, ReadOnlyMemory<byte> stub)
    {
        var decoder = new NdrDecoder(syntax, stub);
        var handle = decoder.ReadValue(ContextHandle.Ndr);
        var count = decoder.ReadValue(U32);
        var towers = decoder.ReadValue(ConformantVarying(Full(Tower.Ndr)));
        var status = decoder.ReadValue(U32);
        return count != towers.Items.Length
            ? throw new WireFormatException($"ept_map returned {towers.Items.Length} towers and says {count}")
            : new EptMapResponse
            {
                EntryHandle = handle,
                Towers = [.. towers.Items.OfType<byte[]>().Select(octets => Tower.Decode(octets))],
                Status = status,
            };
    }

    /// <summary>What a server answers a request for <paramref name="maxTowers"/> with.</summary>
    public byte[] Encode(NdrSyntax syntax, uint maxTowers)
    {
        var encoder = new NdrEncoder(syntax);
        byte[]?[] towers = [.. Towers.Select(tower => tower.Encode())];
        encoder.WriteValue(ContextHandle.Ndr, EntryHandle);
        encoder.WriteValue(U32, (uint)towers.Length);
        encoder.WriteValue(
            ConformantVarying(Full(Tower.Ndr)),
            new ConformantVaryingArray<byte[]?>(towers, Math.Max(maxTowers, (uint)towers.Length)));
        encoder.WriteValue(U32, Status);
        return encoder.ToArray();
    }
}
