using System.Globalization;
using System.Text;
using Devolutions.IronMeta.Core;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Ndr;

/// <summary>
/// A context handle (<c>policy_handle</c>, MS-RPCE 2.2.1.1.4 and C706 appendix N): 20 opaque bytes that name server state
/// across calls.
/// </summary>
public readonly record struct ContextHandle(uint Attributes, Guid Uuid)
{
    public static readonly NdrType<ContextHandle> Ndr = new HandleType();

    /// <summary>Whether this is the null handle that a closing call returns.</summary>
    public bool IsNull => Attributes == 0 && Uuid == Guid.Empty;

    private sealed class HandleType : NdrType<ContextHandle>
    {
        public override int Alignment(NdrSyntax syntax) => 4;

        public override void EncodeInline(NdrEncoder encoder, ContextHandle value)
        {
            encoder.WriteUInt32(value.Attributes);
            NdrType.Uuid.EncodeInline(encoder, value.Uuid);
        }

        public override ContextHandle DecodeInline(NdrDecoder decoder) =>
            new(decoder.ReadUInt32(), NdrType.Uuid.DecodeInline(decoder));
    }
}

/// <summary><c>RPC_SID</c> (MS-DTYP 2.4.2.3): a security identifier.</summary>
public sealed class RpcSid : IEquatable<RpcSid>
{
    public static readonly NdrType<RpcSid> Ndr = Struct<RpcSid>()
        .Field(U8, s => s.Revision, (s, v) => s.Revision = v)
        .Field(U8, s => s.SubAuthorityCount, (s, v) => s.SubAuthorityCount = v)
        .Field(FixedBytes(6), s => s.IdentifierAuthority, (s, v) => s.IdentifierAuthority = v)
        .Field(Conformant(U32), s => s.SubAuthority, (s, v) => s.SubAuthority = CheckCount(s.SubAuthorityCount, v));

    /// <summary>MS-DTYP 2.4.2.3.</summary>
    private const int MaxSubAuthorities = 15;

    public RpcSid()
    {
    }

    /// <summary>A SID of revision 1.</summary>
    public RpcSid(ulong identifierAuthority, params uint[] subAuthority)
    {
        Revision = 1;
        SubAuthorityCount = checked((byte)subAuthority.Length);
        SubAuthority = subAuthority;
        for (var i = 0; i < 6; i++)
        {
            IdentifierAuthority[i] = (byte)(identifierAuthority >> (8 * (5 - i)));
        }
    }

    public byte Revision { get; set; }

    public byte SubAuthorityCount { get; set; }

    public byte[] IdentifierAuthority { get; set; } = new byte[6];

    public uint[] SubAuthority { get; set; } = [];

    /// <summary>This SID with <paramref name="rid"/> appended: the SID of an account of a domain.</summary>
    public RpcSid WithRid(uint rid) => new()
    {
        Revision = Revision,
        SubAuthorityCount = checked((byte)(SubAuthorityCount + 1)),
        IdentifierAuthority = [.. IdentifierAuthority],
        SubAuthority = [.. SubAuthority, rid],
    };

    /// <summary><c>S-1-5-21-...</c>.</summary>
    public override string ToString()
    {
        var authority = 0ul;
        foreach (var part in IdentifierAuthority)
        {
            authority = authority << 8 | part;
        }

        var text = new StringBuilder(string.Create(CultureInfo.InvariantCulture, $"S-{Revision}-{authority}"));
        foreach (var part in SubAuthority)
        {
            text.Append(CultureInfo.InvariantCulture, $"-{part}");
        }

        return text.ToString();
    }

    public bool Equals(RpcSid? other) =>
        other is not null && Revision == other.Revision
        && IdentifierAuthority.AsSpan().SequenceEqual(other.IdentifierAuthority)
        && SubAuthority.AsSpan().SequenceEqual(other.SubAuthority);

    public override bool Equals(object? obj) => Equals(obj as RpcSid);

    public override int GetHashCode()
    {
        var hash = default(HashCode);
        hash.Add(Revision);
        hash.AddBytes(IdentifierAuthority);
        foreach (var part in SubAuthority)
        {
            hash.Add(part);
        }

        return hash.ToHashCode();
    }

    private static uint[] CheckCount(byte count, uint[] parts) => parts.Length == count && count <= MaxSubAuthorities
        ? parts
        : throw new WireFormatException($"RPC_SID: a count of {count} for {parts.Length} sub-authorities");
}
