using System.Globalization;
using System.Runtime.InteropServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary>Protocol sequence identifiers of string bindings (C706 appendix I).</summary>
public static class TowerId
{
    public const ushort Tcp = 0x07;
    public const ushort Udp = 0x08;
    public const ushort NamedPipe = 0x0F;
    public const ushort LocalRpc = 0x10;
    public const ushort Http = 0x1F;
}

/// <summary>
/// An RPC protocol sequence and a network address, optionally with an endpoint: <c>host</c> or <c>host[port]</c>.
/// </summary>
public sealed record StringBinding(ushort TowerId, string NetworkAddress)
{
    /// <summary>The host, without the endpoint.</summary>
    public string Host => NetworkAddress.Split('[', 2)[0];

    /// <summary>The endpoint between brackets: a port for TCP, a pipe for <c>ncacn_np</c>; null if there is none.</summary>
    public string? Endpoint => NetworkAddress.Split('[', 2) is [_, var rest] && rest.EndsWith(']') ? rest[..^1] : null;

    /// <summary>The TCP port of a TCP binding; null for any other.</summary>
    public ushort? TcpPort =>
        TowerId == Dcom.TowerId.Tcp
        && ushort.TryParse(Endpoint, NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : null;
}

/// <summary>A security provider and the service principal name to use with it.</summary>
/// <param name="AuthenticationService">An <c>RPC_C_AUTHN_*</c> value: 0x0A NTLM, 0x09 SPNEGO, 0x10 Kerberos.</param>
/// <param name="PrincipalName">The service principal name.</param>
/// <param name="AuthorizationService">Reserved, 0xFFFF.</param>
public sealed record SecurityBinding(
    ushort AuthenticationService, string PrincipalName, ushort AuthorizationService = 0xFFFF);

/// <summary><c>DUALSTRINGARRAY</c>: the string and security bindings of an object resolver or an object exporter.</summary>
public sealed class DualStringArray
{
    /// <summary>The NDR form (MS-DCOM 2.2.19.1).</summary>
    public static readonly NdrType<DualStringArray> Ndr = Map(
        Struct<Wire>()
            .Field(U16, a => a.EntryCount, (a, v) => a.EntryCount = v)
            .Field(U16, a => a.SecurityOffset, (a, v) => a.SecurityOffset = v)
            .Field(Conformant(U16), a => a.Entries, (a, v) => a.Entries = v.Length == a.EntryCount
                ? v
                : throw new WireFormatException($"DUALSTRINGARRAY: {a.EntryCount} entries in an array of {v.Length}")),
        array =>
        {
            var units = array.ToUnits(out var offset);
            return new Wire { EntryCount = (ushort)units.Length, SecurityOffset = offset, Entries = units };
        },
        wire => FromUnits(wire.Entries, wire.SecurityOffset));

    public IReadOnlyList<StringBinding> StringBindings { get; init; } = [];

    public IReadOnlyList<SecurityBinding> SecurityBindings { get; init; } = [];

    /// <summary>The first TCP binding with a port.</summary>
    public StringBinding? TcpBinding => StringBindings.FirstOrDefault(binding => binding.TcpPort is not null);

    /// <summary>The bindings as 16-bit units, and the offset of the security bindings in them.</summary>
    public ushort[] ToUnits(out ushort securityOffset)
    {
        var units = new List<ushort>();
        foreach (var binding in StringBindings)
        {
            units.Add(binding.TowerId);
            AddString(units, binding.NetworkAddress);
        }

        if (StringBindings.Count == 0)
        {
            units.Add(0);
        }

        units.Add(0);
        securityOffset = checked((ushort)units.Count);
        foreach (var binding in SecurityBindings)
        {
            units.Add(binding.AuthenticationService);
            units.Add(binding.AuthorizationService);
            AddString(units, binding.PrincipalName);
        }

        if (SecurityBindings.Count == 0)
        {
            units.Add(0);
        }

        units.Add(0);
        _ = checked((ushort)units.Count);
        return [.. units];
    }

    /// <summary>Reads bindings from 16-bit units.</summary>
    public static DualStringArray FromUnits(ReadOnlySpan<ushort> units, ushort securityOffset)
    {
        if (securityOffset > units.Length)
        {
            throw new WireFormatException("DUALSTRINGARRAY: the security bindings are beyond the array");
        }

        var strings = new List<StringBinding>();
        var rest = units[..securityOffset];
        while (rest is [not 0 and var tower, ..])
        {
            rest = rest[1..];
            strings.Add(new StringBinding(tower, TakeString(ref rest)));
        }

        var security = new List<SecurityBinding>();
        rest = units[securityOffset..];
        while (rest is [not 0 and var authentication, ..])
        {
            if (rest.Length < 2)
            {
                throw Unterminated();
            }

            var authorization = rest[1];
            rest = rest[2..];
            security.Add(new SecurityBinding(authentication, TakeString(ref rest), authorization));
        }

        return new DualStringArray { StringBindings = strings, SecurityBindings = security };
    }

    /// <summary>Writes the packet form (MS-DCOM 2.2.19).</summary>
    internal void Encode(WireWriter writer)
    {
        var units = ToUnits(out var offset);
        writer.WriteUInt16LittleEndian((ushort)units.Length);
        writer.WriteUInt16LittleEndian(offset);
        foreach (var unit in units)
        {
            writer.WriteUInt16LittleEndian(unit);
        }
    }

    internal static DualStringArray Decode(ref WireReader reader)
    {
        var count = reader.ReadUInt16LittleEndian();
        var offset = reader.ReadUInt16LittleEndian();
        var units = new ushort[count];
        for (var i = 0; i < units.Length; i++)
        {
            units[i] = reader.ReadUInt16LittleEndian();
        }

        return FromUnits(units, offset);
    }

    private static void AddString(List<ushort> units, string value)
    {
        foreach (var c in value)
        {
            units.Add(c);
        }

        units.Add(0);
    }

    private static string TakeString(ref ReadOnlySpan<ushort> units)
    {
        var end = units.IndexOf((ushort)0);
        if (end < 0)
        {
            throw Unterminated();
        }

        var value = new string(MemoryMarshal.Cast<ushort, char>(units[..end]));
        units = units[(end + 1)..];
        return value;
    }

    private static WireFormatException Unterminated() => new("DUALSTRINGARRAY: unterminated binding");

    private sealed class Wire
    {
        public ushort EntryCount { get; set; }

        public ushort SecurityOffset { get; set; }

        public ushort[] Entries { get; set; } = [];
    }
}

/// <summary>An envoy context element of an extended object reference.</summary>
/// <param name="Id">What the data is.</param>
/// <param name="Data">The data without its padding to 8 bytes.</param>
public sealed record DataElement(Guid Id, byte[] Data);

/// <summary>
/// <c>OBJREF</c> (MS-DCOM 2.2.18): a marshaled object reference, one of <see cref="Standard"/>, <see cref="Handler"/>,
/// <see cref="Custom"/> and <see cref="Extended"/>.
/// </summary>
/// <param name="Iid">The interface the reference was marshaled for.</param>
public abstract record ObjRef(Guid Iid)
{
    private const uint Signature = 0x574F_454D;
    private const uint ExtendedSignature = 0x4E53_5956;
    private const int MaxElements = 16;

    /// <summary>The standard part, for every format but custom.</summary>
    public virtual StdObjRef? Reference => null;

    /// <summary>The object resolver's bindings, for every format but custom.</summary>
    public virtual DualStringArray? ResolverAddress => null;

    private protected abstract uint Format { get; }

    public byte[] Encode()
    {
        var writer = new WireWriter();
        writer.WriteUInt32LittleEndian(Signature);
        writer.WriteUInt32LittleEndian(Format);
        writer.WriteGuid(Iid);
        EncodeBody(writer);
        return writer.ToArray();
    }

    public static ObjRef Decode(ReadOnlySpan<byte> bytes)
    {
        var reader = new WireReader(bytes);
        if (reader.ReadUInt32LittleEndian() != Signature)
        {
            throw new WireFormatException("OBJREF: the signature is not MEOW");
        }

        var format = reader.ReadUInt32LittleEndian();
        var iid = reader.ReadGuid();
        switch (format)
        {
            case 1:
                return new Standard(iid, DecodeReference(ref reader), DualStringArray.Decode(ref reader));
            case 2:
                return new Handler(
                    iid, DecodeReference(ref reader), reader.ReadGuid(), DualStringArray.Decode(ref reader));
            case 4:
                var clsid = reader.ReadGuid();

                // cbExtension, reserved.
                reader.Skip(8);
                return new Custom(iid, clsid, reader.RemainingSpan.ToArray());
            case 8:
                return DecodeExtended(iid, ref reader);
            default:
                throw new WireFormatException($"OBJREF: unknown format 0x{format:X}");
        }
    }

    private protected abstract void EncodeBody(WireWriter writer);

    private static void EncodeReference(WireWriter writer, StdObjRef reference)
    {
        writer.WriteUInt32LittleEndian(reference.Flags);
        writer.WriteUInt32LittleEndian(reference.PublicReferences);
        writer.WriteUInt64LittleEndian(reference.Oxid);
        writer.WriteUInt64LittleEndian(reference.Oid);
        writer.WriteGuid(reference.Ipid);
    }

    private static StdObjRef DecodeReference(ref WireReader reader) => new()
    {
        Flags = reader.ReadUInt32LittleEndian(),
        PublicReferences = reader.ReadUInt32LittleEndian(),
        Oxid = reader.ReadUInt64LittleEndian(),
        Oid = reader.ReadUInt64LittleEndian(),
        Ipid = reader.ReadGuid(),
    };

    private static Extended DecodeExtended(Guid iid, ref WireReader reader)
    {
        var reference = DecodeReference(ref reader);
        CheckExtendedSignature(ref reader);
        var address = DualStringArray.Decode(ref reader);
        var count = reader.ReadUInt32LittleEndian();
        CheckExtendedSignature(ref reader);
        var elements = new List<DataElement>();
        for (var i = 0; i < Math.Min(count, MaxElements); i++)
        {
            var id = reader.ReadGuid();
            var size = reader.ReadUInt32LittleEndian();
            var rounded = reader.ReadUInt32LittleEndian();
            if (size > rounded || rounded > reader.Remaining)
            {
                throw new WireFormatException("OBJREF: invalid size of a data element");
            }

            elements.Add(new DataElement(id, reader.ReadBytes((int)rounded)[..(int)size].ToArray()));
        }

        return new Extended(iid, reference, address, elements);
    }

    private static void CheckExtendedSignature(ref WireReader reader)
    {
        if (reader.ReadUInt32LittleEndian() != ExtendedSignature)
        {
            throw new WireFormatException("OBJREF: invalid signature of an extended reference");
        }
    }

    /// <summary>A standard reference.</summary>
    public sealed record Standard(Guid Iid, StdObjRef Reference, DualStringArray ResolverAddress) : ObjRef(Iid)
    {
        public override StdObjRef Reference { get; } = Reference;

        public override DualStringArray ResolverAddress { get; } = ResolverAddress;

        private protected override uint Format => 1;

        private protected override void EncodeBody(WireWriter writer)
        {
            EncodeReference(writer, Reference);
            ResolverAddress.Encode(writer);
        }
    }

    /// <summary>A reference unmarshaled by the handler <paramref name="Clsid"/>.</summary>
    public sealed record Handler(Guid Iid, StdObjRef Reference, Guid Clsid, DualStringArray ResolverAddress) : ObjRef(Iid)
    {
        public override StdObjRef Reference { get; } = Reference;

        public override DualStringArray ResolverAddress { get; } = ResolverAddress;

        private protected override uint Format => 2;

        private protected override void EncodeBody(WireWriter writer)
        {
            EncodeReference(writer, Reference);
            writer.WriteGuid(Clsid);
            ResolverAddress.Encode(writer);
        }
    }

    /// <summary>Data for the custom marshaler <paramref name="Clsid"/>, such as activation properties.</summary>
    public sealed record Custom(Guid Iid, Guid Clsid, byte[] Data) : ObjRef(Iid)
    {
        private protected override uint Format => 4;

        private protected override void EncodeBody(WireWriter writer)
        {
            writer.WriteGuid(Clsid);
            writer.WriteUInt32LittleEndian(0);
            writer.WriteUInt32LittleEndian((uint)Data.Length);
            writer.WriteBytes(Data);
        }
    }

    /// <summary>A standard reference with envoy context elements.</summary>
    public sealed record Extended(
        Guid Iid, StdObjRef Reference, DualStringArray ResolverAddress, IReadOnlyList<DataElement> Elements) : ObjRef(Iid)
    {
        public override StdObjRef Reference { get; } = Reference;

        public override DualStringArray ResolverAddress { get; } = ResolverAddress;

        private protected override uint Format => 8;

        private protected override void EncodeBody(WireWriter writer)
        {
            EncodeReference(writer, Reference);
            writer.WriteUInt32LittleEndian(ExtendedSignature);
            ResolverAddress.Encode(writer);
            writer.WriteUInt32LittleEndian((uint)Elements.Count);
            writer.WriteUInt32LittleEndian(ExtendedSignature);
            foreach (var (id, data) in Elements)
            {
                var rounded = (data.Length + 7) & ~7;
                writer.WriteGuid(id);
                writer.WriteUInt32LittleEndian((uint)data.Length);
                writer.WriteUInt32LittleEndian((uint)rounded);
                writer.WriteBytes(data);
                writer.WriteZeros(rounded - data.Length);
            }
        }
    }
}
