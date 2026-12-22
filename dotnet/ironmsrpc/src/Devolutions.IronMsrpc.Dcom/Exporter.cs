using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary>
/// The operations of <c>IObjectExporter</c> (MS-DCOM 3.1.2.5.1), the object resolver's interface: OXID resolution and pinging.
/// It is a plain RPC interface, without <c>ORPCTHIS</c>. <c>SimplePing</c> takes a ping set ID (U64) and, like
/// <c>ServerAlive</c>, which takes nothing, returns only a status (U32).
/// </summary>
public static class ObjectExporterOpnum
{
    public const ushort ResolveOxid = 0;
    public const ushort SimplePing = 1;
    public const ushort ComplexPing = 2;
    public const ushort ServerAlive = 3;
    public const ushort ResolveOxid2 = 4;
    public const ushort ServerAlive2 = 5;
}

/// <summary>
/// The response of <c>ServerAlive2</c>: the object resolver's version and bindings. Its request has no parameters.
/// </summary>
public sealed record ServerAlive2Response(ComVersion Version, DualStringArray Bindings, uint Status)
{
    public byte[] Encode(NdrSyntax syntax)
    {
        var e = new NdrEncoder(syntax);
        e.WriteValue(ComVersion.Ndr, Version);
        e.WriteValue(Unique(DualStringArray.Ndr), Bindings);
        e.WriteValue(U32, 0u);
        e.WriteValue(U32, Status);
        return e.ToArray();
    }

    public static ServerAlive2Response Decode(NdrSyntax syntax, ReadOnlyMemory<byte> stub)
    {
        var d = new NdrDecoder(syntax, stub);
        var version = d.ReadValue(ComVersion.Ndr);
        var bindings = d.ReadValue(Unique(DualStringArray.Ndr)) ?? new DualStringArray();
        _ = d.ReadValue(U32);
        return new(version, bindings, d.ReadValue(U32));
    }
}

/// <summary><c>ResolveOxid2</c>: asks for the bindings of an object exporter.</summary>
/// <param name="Oxid">The object exporter.</param>
/// <param name="ProtocolSequences">Those the client supports, as <see cref="TowerId"/> values.</param>
public sealed record ResolveOxid2Request(ulong Oxid, IReadOnlyList<ushort> ProtocolSequences)
{
    /// <summary>Asks for TCP bindings.</summary>
    public ResolveOxid2Request(ulong oxid)
        : this(oxid, [TowerId.Tcp])
    {
    }

    public byte[] Encode(NdrSyntax syntax)
    {
        var e = new NdrEncoder(syntax);
        e.WriteValue(U64, Oxid);
        e.WriteValue(U16, checked((ushort)ProtocolSequences.Count));
        e.WriteValue(Conformant(U16), [.. ProtocolSequences]);
        return e.ToArray();
    }

    public static ResolveOxid2Request Decode(NdrSyntax syntax, ReadOnlyMemory<byte> stub)
    {
        var d = new NdrDecoder(syntax, stub);
        var oxid = d.ReadValue(U64);
        _ = d.ReadValue(U16);
        return new(oxid, d.ReadValue(Conformant(U16)));
    }
}

/// <summary>The response of <c>ResolveOxid2</c>.</summary>
/// <param name="Bindings">The object exporter's bindings.</param>
/// <param name="RemUnknownIpid">The IPID of its <c>IRemUnknown</c>.</param>
/// <param name="AuthenticationHint">Its minimum authentication level.</param>
/// <param name="Version">Its version.</param>
/// <param name="Status">The status of the call.</param>
public sealed record ResolveOxid2Response(
    DualStringArray Bindings, Guid RemUnknownIpid, uint AuthenticationHint, ComVersion Version, uint Status)
{
    public byte[] Encode(NdrSyntax syntax)
    {
        var e = new NdrEncoder(syntax);
        e.WriteValue(Unique(DualStringArray.Ndr), Bindings);
        e.WriteValue(Uuid, RemUnknownIpid);
        e.WriteValue(U32, AuthenticationHint);
        e.WriteValue(ComVersion.Ndr, Version);
        e.WriteValue(U32, Status);
        return e.ToArray();
    }

    public static ResolveOxid2Response Decode(NdrSyntax syntax, ReadOnlyMemory<byte> stub)
    {
        var d = new NdrDecoder(syntax, stub);
        return new(
            d.ReadValue(Unique(DualStringArray.Ndr)) ?? new DualStringArray(),
            d.ReadValue(Uuid),
            d.ReadValue(U32),
            d.ReadValue(ComVersion.Ndr),
            d.ReadValue(U32));
    }
}

/// <summary><c>ComplexPing</c>: creates or changes a ping set.</summary>
/// <param name="SetId">The set; zero creates one, whose ID the response carries.</param>
/// <param name="SequenceNumber">Incremented for each <c>ComplexPing</c> on the set.</param>
/// <param name="Added">The OIDs to add to the set.</param>
/// <param name="Removed">The OIDs to remove from it.</param>
public sealed record ComplexPingRequest(
    ulong SetId, ushort SequenceNumber, IReadOnlyList<ulong> Added, IReadOnlyList<ulong> Removed)
{
    private static readonly NdrType<ulong[]?> Oids = Unique(Conformant(U64));

    public byte[] Encode(NdrSyntax syntax)
    {
        var e = new NdrEncoder(syntax);
        e.WriteValue(U64, SetId);
        e.WriteValue(U16, SequenceNumber);
        e.WriteValue(U16, checked((ushort)Added.Count));
        e.WriteValue(U16, checked((ushort)Removed.Count));
        e.WriteValue(Oids, Added.Count == 0 ? null : [.. Added]);
        e.WriteValue(Oids, Removed.Count == 0 ? null : [.. Removed]);
        return e.ToArray();
    }

    public static ComplexPingRequest Decode(NdrSyntax syntax, ReadOnlyMemory<byte> stub)
    {
        var d = new NdrDecoder(syntax, stub);
        var (set, sequence) = (d.ReadValue(U64), d.ReadValue(U16));
        _ = d.ReadValue(U16);
        _ = d.ReadValue(U16);
        return new(set, sequence, d.ReadValue(Oids) ?? [], d.ReadValue(Oids) ?? []);
    }
}

/// <summary>The response of <c>ComplexPing</c>.</summary>
/// <param name="SetId">The ping set.</param>
/// <param name="BackoffFactor">The client may ping 2 to this power times less often.</param>
/// <param name="Status">The status of the call.</param>
public sealed record ComplexPingResponse(ulong SetId, ushort BackoffFactor, uint Status)
{
    public byte[] Encode(NdrSyntax syntax)
    {
        var e = new NdrEncoder(syntax);
        e.WriteValue(U64, SetId);
        e.WriteValue(U16, BackoffFactor);
        e.WriteValue(U32, Status);
        return e.ToArray();
    }

    public static ComplexPingResponse Decode(NdrSyntax syntax, ReadOnlyMemory<byte> stub)
    {
        var d = new NdrDecoder(syntax, stub);
        return new(d.ReadValue(U64), d.ReadValue(U16), d.ReadValue(U32));
    }
}
