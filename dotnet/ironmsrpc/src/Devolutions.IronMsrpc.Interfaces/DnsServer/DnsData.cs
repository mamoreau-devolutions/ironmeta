using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DnsServer;

/// <summary>
/// The arms of <c>DNSSRV_RPC_UNION</c> (MS-DNSP 2.2.1.2.6) that the calls of <see cref="DnsClient"/> use. Data of
/// another type fails to decode.
/// </summary>
public abstract record DnsData
{
    private static readonly NdrUnion<DnsData> Arms = Union<DnsData>(NdrDiscriminant.UInt32)
        .Arm<Null, byte?>(0, UniqueValue(U8), a => a.Value, v => new(v))
        .Arm<Number, uint>(1, U32, a => a.Value, v => new(v))
        .Arm<Text, DnsText?>(2, Unique(DnsText.Ndr), a => a.Value, v => new(v))
        .Arm<WideText, string?>(3, Unique(WideString), a => a.Value, v => new(v))
        .Arm<IPv4Addresses, DnsIPv4Array?>(4, Unique(DnsIPv4Array.Ndr), a => a.Value, v => new(v))
        .Arm<NameAndParameter, DnsNameAndParameter?>(15, Unique(DnsNameAndParameter.Ndr), a => a.Value, v => new(v))
        .Arm<Zone, DnsZone?>(21, Unique(DnsZone.Ndr), a => a.Value, v => new(v))
        .Arm<Zones, DnsZoneList?>(27, Unique(DnsZoneList.Ndr), a => a.Value, v => new(v))
        .Arm<ZoneFilter, DnsZoneFilter?>(33, Unique(DnsZoneFilter.Ndr), a => a.Value, v => new(v))
        .Arm<Addresses, DnsAddressArray?>(34, Unique(DnsAddressArray.Ndr), a => a.Value, v => new(v))
        .Arm<ServerInfo, DnsServerInfo?>(35, Unique(DnsServerInfo.Ndr), a => a.Value, v => new(v))
        .Arm<ZoneInfo, DnsZoneInfo?>(36, Unique(DnsZoneInfo.Ndr), a => a.Value, v => new(v))
        .Arm<ZoneCreate, DnsZoneCreateInfo?>(40, Unique(DnsZoneCreateInfo.Ndr), a => a.Value, v => new(v))
        .Arm<Texts, DnsTextList?>(43, Unique(DnsTextList.Ndr), a => a.Value, v => new(v))
        .Arm<TrustPoints, DnsTrustPointList?>(49, Unique(DnsTrustPointList.Ndr), a => a.Value, v => new(v))
        .Arm<TrustAnchors, DnsTrustAnchorList?>(50, Unique(DnsTrustAnchorList.Ndr), a => a.Value, v => new(v));

    /// <summary>The two parameters of a call: the type ID, then the union that it selects.</summary>
    internal static readonly NdrType<DnsData> Parameters = new ParametersType();

    private DnsData()
    {
    }

    /// <summary>The number of the type (<c>DNS_RPC_TYPEID</c>).</summary>
    public uint TypeId => Arms.DiscriminantOf(this);

    /// <summary>No data. The value of the pointer that goes with it has no meaning.</summary>
    public sealed record Null(byte? Value = null) : DnsData;

    /// <summary>A <c>DWORD</c>.</summary>
    public sealed record Number(uint Value) : DnsData;

    public sealed record Text(DnsText? Value) : DnsData;

    public sealed record WideText(string? Value) : DnsData;

    public sealed record IPv4Addresses(DnsIPv4Array? Value) : DnsData;

    public sealed record NameAndParameter(DnsNameAndParameter? Value) : DnsData;

    public sealed record Zone(DnsZone? Value) : DnsData;

    public sealed record Zones(DnsZoneList? Value) : DnsData;

    public sealed record ZoneFilter(DnsZoneFilter? Value) : DnsData;

    public sealed record Addresses(DnsAddressArray? Value) : DnsData;

    public sealed record ServerInfo(DnsServerInfo? Value) : DnsData;

    public sealed record ZoneInfo(DnsZoneInfo? Value) : DnsData;

    public sealed record ZoneCreate(DnsZoneCreateInfo? Value) : DnsData;

    public sealed record Texts(DnsTextList? Value) : DnsData;

    public sealed record TrustPoints(DnsTrustPointList? Value) : DnsData;

    public sealed record TrustAnchors(DnsTrustAnchorList? Value) : DnsData;

    /// <summary>Only for parameters: the union is complete, with its referents, as a value of its own.</summary>
    private sealed class ParametersType : NdrType<DnsData>
    {
        public override int Alignment(NdrSyntax syntax) => sizeof(uint);

        public override void EncodeInline(NdrEncoder encoder, DnsData value)
        {
            encoder.WriteUInt32(value.TypeId);
            encoder.WriteValue(Arms, value);
        }

        public override DnsData DecodeInline(NdrDecoder decoder)
        {
            var id = decoder.ReadUInt32();
            var data = decoder.ReadValue(Arms);
            return data.TypeId == id
                ? data
                : throw new WireFormatException($"DNSSRV_RPC_UNION: data of type {data.TypeId} with a type ID of {id}");
        }
    }
}
