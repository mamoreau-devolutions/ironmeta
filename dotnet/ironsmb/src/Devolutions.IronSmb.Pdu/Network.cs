using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary><c>NETWORK_INTERFACE_INFO.Capability</c>.</summary>
[Flags]
public enum InterfaceCapability : uint
{
    None = 0,
    RssCapable = 0x0000_0001,
    RdmaCapable = 0x0000_0002,
}

/// <summary>
/// One network interface of the server, for multichannel ([MS-SMB2] 2.2.32.5): the output of
/// <c>FSCTL_QUERY_NETWORK_INTERFACE_INFO</c> is a list of them.
/// </summary>
public sealed record NetworkInterfaceInfo
{
    /// <summary>Size of one <c>NETWORK_INTERFACE_INFO</c> entry.</summary>
    internal const int EntrySize = 152;

    private const int SockaddrStorageSize = 128;
    private const ushort AddressFamilyInet = 0x0002;
    private const ushort AddressFamilyInet6 = 0x0017;

    public uint InterfaceIndex { get; init; }

    public InterfaceCapability Capability { get; init; }

    /// <summary>Bits per second.</summary>
    public ulong LinkSpeed { get; init; }

    /// <summary>
    /// The address, with the port the server reports (often 0: use the port of the current connection).
    /// </summary>
    public required IPEndPoint Address { get; init; }

    /// <summary>Encodes a list of interfaces, each linked to the next.</summary>
    public static byte[] EncodeList(IReadOnlyList<NetworkInterfaceInfo> interfaces)
    {
        ArgumentNullException.ThrowIfNull(interfaces);
        var writer = new WireWriter(interfaces.Count * EntrySize);
        Span<byte> storage = stackalloc byte[SockaddrStorageSize];
        for (var i = 0; i < interfaces.Count; i++)
        {
            var item = interfaces[i];
            writer.WriteUInt32LittleEndian(i + 1 < interfaces.Count ? (uint)EntrySize : 0);
            writer.WriteUInt32LittleEndian(item.InterfaceIndex);
            writer.WriteUInt32LittleEndian((uint)item.Capability);
            writer.WriteUInt32LittleEndian(0);
            writer.WriteUInt64LittleEndian(item.LinkSpeed);

            // SOCKADDR_IN: port and address in network byte order. SOCKADDR_IN6: port, flow info, address and scope id.
            storage.Clear();
            var isV6 = item.Address.AddressFamily == AddressFamily.InterNetworkV6;
            BinaryPrimitives.WriteUInt16LittleEndian(storage, isV6 ? AddressFamilyInet6 : AddressFamilyInet);
            BinaryPrimitives.WriteUInt16BigEndian(storage[2..], (ushort)item.Address.Port);
            item.Address.Address.TryWriteBytes(storage[(isV6 ? 8 : 4)..], out _);
            writer.WriteBytes(storage);
        }

        return writer.ToArray();
    }

    /// <summary>Decodes a list of interfaces; entries of unknown address families are skipped.</summary>
    public static List<NetworkInterfaceInfo> DecodeList(ReadOnlySpan<byte> data)
    {
        var interfaces = new List<NetworkInterfaceInfo>();
        while (true)
        {
            if (data.Length < EntrySize)
            {
                throw Body.Invalid(nameof(NetworkInterfaceInfo), "Next", "past the end of the buffer");
            }

            var reader = new WireReader(data);
            var next = reader.ReadUInt32LittleEndian();
            var index = reader.ReadUInt32LittleEndian();
            var capability = (InterfaceCapability)reader.ReadUInt32LittleEndian();
            reader.Skip(4);
            var speed = reader.ReadUInt64LittleEndian();
            var storage = reader.ReadBytes(SockaddrStorageSize);
            var address = BinaryPrimitives.ReadUInt16LittleEndian(storage) switch
            {
                AddressFamilyInet => new IPAddress(storage.Slice(4, 4)),
                AddressFamilyInet6 => new IPAddress(storage.Slice(8, 16)),
                _ => null,
            };
            if (address is not null)
            {
                interfaces.Add(new NetworkInterfaceInfo
                {
                    InterfaceIndex = index,
                    Capability = capability,
                    LinkSpeed = speed,
                    Address = new IPEndPoint(address, BinaryPrimitives.ReadUInt16BigEndian(storage[2..])),
                });
            }

            if (next == 0)
            {
                return interfaces;
            }

            if (next < EntrySize)
            {
                throw Body.Invalid(nameof(NetworkInterfaceInfo), "Next", "overlaps the entry");
            }

            data = next < data.Length ? data[(int)next..] : [];
        }
    }
}
