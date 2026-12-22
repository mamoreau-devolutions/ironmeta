using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Pdu;

/// <summary>
/// Bind time features: <c>BindTimeFeatureNegotiationBitmask</c> in a bind, its response in the <c>reason</c> of the matching
/// bind_ack result (MS-RPCE 2.2.2.14, 2.2.2.15).
/// </summary>
[Flags]
public enum BindTimeFeatures : byte
{
    None = 0,

    /// <summary>Several security contexts may share the connection (MS-RPCE 3.3.1.5.4).</summary>
    SecurityContextMultiplexing = 0x01,

    /// <summary>The connection stays open after an orphaned PDU (MS-RPCE 3.3.1.5.10).</summary>
    KeepConnectionOnOrphan = 0x02,
}

/// <summary>
/// An interface or transfer syntax: a UUID and a version (<c>p_syntax_id_t</c>, <c>RPC_SYNTAX_IDENTIFIER</c>).
/// </summary>
/// <param name="Uuid">The UUID.</param>
/// <param name="Version">The major version in the low 16 bits, the minor version in the high 16 bits.</param>
public readonly record struct SyntaxId(Guid Uuid, uint Version)
{
    public const int Size = 20;

    /// <summary>The first 8 bytes of the UUID of a bind time feature negotiation transfer syntax.</summary>
    private static ReadOnlySpan<byte> BindTimeFeaturePrefix => [0x2C, 0x1C, 0xB7, 0x6C, 0x12, 0x98, 0x40, 0x45];

    public SyntaxId(string uuid, ushort major, ushort minor)
        : this(new Guid(uuid), major | (uint)minor << 16)
    {
    }

    /// <summary>The NDR 2.0 transfer syntax.</summary>
    public static SyntaxId Ndr20 { get; } = new(NdrSyntaxExtensions.Ndr20Uuid, NdrSyntaxExtensions.Ndr20Version);

    /// <summary>The NDR64 transfer syntax.</summary>
    public static SyntaxId Ndr64 { get; } = new(NdrSyntaxExtensions.Ndr64Uuid, NdrSyntaxExtensions.Ndr64Version);

    public ushort Major => (ushort)Version;

    public ushort Minor => (ushort)(Version >> 16);

    /// <summary>The NDR transfer syntax this identifier names, or null for another one.</summary>
    public NdrSyntax? NdrSyntax => NdrSyntaxExtensions.FromId(Uuid, Version);

    /// <summary>The features a bind time feature negotiation transfer syntax offers, or null for another syntax.</summary>
    public BindTimeFeatures? BindTimeFeatures
    {
        get
        {
            Span<byte> bytes = stackalloc byte[16];
            Uuid.TryWriteBytes(bytes);
            return Version == 1 && bytes.StartsWith(BindTimeFeaturePrefix) ? (BindTimeFeatures)bytes[8] : null;
        }
    }

    public static SyntaxId From(NdrSyntax syntax) => syntax == Ndr.NdrSyntax.Ndr64 ? Ndr64 : Ndr20;

    /// <summary>
    /// The transfer syntax that offers bind time feature negotiation, <c>6cb71c2c-9812-4540-xxxx-xxxxxxxxxxxx</c> version
    /// 1.0, where the last 8 bytes are the feature bitmask.
    /// </summary>
    public static SyntaxId ForBindTimeFeatures(BindTimeFeatures features)
    {
        Span<byte> bytes = stackalloc byte[16];
        bytes.Clear();
        BindTimeFeaturePrefix.CopyTo(bytes);
        bytes[8] = (byte)features;
        return new SyntaxId(new Guid(bytes), 1);
    }

    public override string ToString() => $"{Uuid} v{Major}.{Minor}";

    internal static SyntaxId Read(ref WireReader reader) => new(reader.ReadGuid(), reader.ReadUInt32LittleEndian());

    internal void Write(WireWriter writer)
    {
        writer.WriteGuid(Uuid);
        writer.WriteUInt32LittleEndian(Version);
    }
}
