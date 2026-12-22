using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.SecurityPolicy;

/// <summary>What a lookup found for a name or a SID.</summary>
/// <param name="Use">What it is: <see cref="SidNameUse.Unknown"/> if it was not found.</param>
/// <param name="Name">
/// The name of the account, without its domain. For what was not found: the name asked for, or what the server gives in
/// place of the name of a SID (its text, its RID in hexadecimal, or nothing).
/// </param>
/// <param name="Domain">
/// The NetBIOS name of its domain; empty or null without one. It may be known even if the account was not found.
/// </param>
/// <param name="Sid">The SID; null if a name was not found.</param>
public sealed record AccountTranslation(SidNameUse Use, string Name, string? Domain, RpcSid? Sid)
{
    /// <summary>Whether it was found.</summary>
    public bool IsMapped => Use is not (SidNameUse.Unknown or SidNameUse.Invalid);

    /// <summary>
    /// The text to show: <c>DOMAIN\name</c>, the name alone without a domain or for a domain itself, or for what was
    /// not found the SID or the name asked for.
    /// </summary>
    public string DisplayName =>
        !IsMapped ? Sid?.ToString() ?? Name
        : string.IsNullOrEmpty(Domain) || Use == SidNameUse.Domain ? Name
        : $@"{Domain}\{Name}";
}

/// <summary>
/// <c>LSAPR_OBJECT_ATTRIBUTES</c>, which servers ignore. The name and the security descriptor must be null.
/// </summary>
public sealed record ObjectAttributes
{
    internal static readonly NdrType<ObjectAttributes> Ndr = Struct<ObjectAttributes>()
        .Field(U32, a => a.Length, (a, v) => a.Length = v)
        .Field(UniqueValue(U8), a => a.RootDirectory, (a, v) => a.RootDirectory = v)
        .Field(LsaNdr.NullPointer, _ => null, (_, _) => { })
        .Field(U32, a => a.Attributes, (a, v) => a.Attributes = v)
        .Field(LsaNdr.NullPointer, _ => null, (_, _) => { })
        .Field(Unique(QualityOfService.Ndr), a => a.QualityOfService, (a, v) => a.QualityOfService = v);

    public uint Length { get; set; }

    public byte? RootDirectory { get; set; }

    public uint Attributes { get; set; }

    /// <summary>Windows clients send one.</summary>
    public QualityOfService? QualityOfService { get; set; }
}

/// <summary><c>SECURITY_QUALITY_OF_SERVICE</c>, without effect.</summary>
public sealed record QualityOfService
{
    internal static readonly NdrType<QualityOfService> Ndr = Struct<QualityOfService>()
        .Field(U32, q => q.Length, (q, v) => q.Length = v)
        .Field(Enum16, q => q.ImpersonationLevel, (q, v) => q.ImpersonationLevel = v)
        .Field(U8, q => q.ContextTrackingMode, (q, v) => q.ContextTrackingMode = v)
        .Field(U8, q => q.EffectiveOnly, (q, v) => q.EffectiveOnly = v);

    public uint Length { get; set; }

    public ushort ImpersonationLevel { get; set; }

    public byte ContextTrackingMode { get; set; }

    public byte EffectiveOnly { get; set; }
}

/// <summary>
/// A domain: <c>LSAPR_POLICY_ACCOUNT_DOM_INFO</c>, <c>LSAPR_POLICY_PRIMARY_DOM_INFO</c> and
/// <c>LSAPR_TRUST_INFORMATION</c>, which are the same.
/// </summary>
public sealed record PolicyDomain
{
    internal static readonly NdrType<PolicyDomain> Ndr = Struct<PolicyDomain>()
        .Field(UnicodeString, d => d.Name, (d, v) => d.Name = v)
        .Field(Unique(RpcSid.Ndr), d => d.Sid, (d, v) => d.Sid = v);

    /// <summary>The NetBIOS name, or that of the workgroup.</summary>
    public string? Name { get; set; }

    /// <summary>Null for a workgroup.</summary>
    public RpcSid? Sid { get; set; }
}

/// <summary><c>LSAPR_POLICY_DNS_DOMAIN_INFO</c>: the Active Directory domain of a server.</summary>
public sealed record PolicyDnsDomain
{
    internal static readonly NdrType<PolicyDnsDomain> Ndr = Struct<PolicyDnsDomain>()
        .Field(UnicodeString, d => d.Name, (d, v) => d.Name = v)
        .Field(UnicodeString, d => d.DnsDomainName, (d, v) => d.DnsDomainName = v)
        .Field(UnicodeString, d => d.DnsForestName, (d, v) => d.DnsForestName = v)
        .Field(Uuid, d => d.DomainGuid, (d, v) => d.DomainGuid = v)
        .Field(Unique(RpcSid.Ndr), d => d.Sid, (d, v) => d.Sid = v);

    /// <summary>The NetBIOS name.</summary>
    public string? Name { get; set; }

    public string? DnsDomainName { get; set; }

    public string? DnsForestName { get; set; }

    public Guid DomainGuid { get; set; }

    public RpcSid? Sid { get; set; }
}

/// <summary><c>LSAPR_POLICY_INFORMATION</c>: the arms that are read here.</summary>
public abstract record PolicyInformation
{
    internal const ushort PrimaryDomainClass = 3;
    internal const ushort AccountDomainClass = 5;
    internal const ushort DnsDomainClass = 12;

    internal static readonly NdrUnion<PolicyInformation> Ndr = Union<PolicyInformation>(NdrDiscriminant.Enum)
        .Arm<PrimaryDomain, PolicyDomain>(PrimaryDomainClass, PolicyDomain.Ndr, i => i.Value, v => new PrimaryDomain(v))
        .Arm<AccountDomain, PolicyDomain>(AccountDomainClass, PolicyDomain.Ndr, i => i.Value, v => new AccountDomain(v))
        .Arm<DnsDomain, PolicyDnsDomain>(DnsDomainClass, PolicyDnsDomain.Ndr, i => i.Value, v => new DnsDomain(v));

    private PolicyInformation()
    {
    }

    public sealed record PrimaryDomain(PolicyDomain Value) : PolicyInformation;

    public sealed record AccountDomain(PolicyDomain Value) : PolicyInformation;

    public sealed record DnsDomain(PolicyDnsDomain Value) : PolicyInformation;
}

/// <summary><c>LSAPR_REFERENCED_DOMAIN_LIST</c>: the domains that translations point to by index.</summary>
public sealed record ReferencedDomains
{
    internal static readonly NdrType<ReferencedDomains> Ndr = Struct<ReferencedDomains>()
        .Field(U32, d => (uint)(d.Domains?.Length ?? 0), (_, _) => { })
        .Field(Unique(Conformant(PolicyDomain.Ndr)), d => d.Domains, (d, v) => d.Domains = v)
        .Field(U32, d => d.MaxEntries, (d, v) => d.MaxEntries = v);

    public PolicyDomain[]? Domains { get; set; }

    /// <summary>Without meaning.</summary>
    public uint MaxEntries { get; set; }
}

/// <summary><c>LSA_TRANSLATED_SID</c>.</summary>
public sealed record TranslatedRid
{
    internal static readonly NdrType<TranslatedRid> Ndr = Struct<TranslatedRid>()
        .Field(Enum16, t => (ushort)t.Use, (t, v) => t.Use = (SidNameUse)v)
        .Field(U32, t => t.Rid, (t, v) => t.Rid = v)
        .Field(I32, t => t.DomainIndex, (t, v) => t.DomainIndex = v);

    public SidNameUse Use { get; set; }

    public uint Rid { get; set; }

    /// <summary>In <see cref="ReferencedDomains"/>; -1 for none.</summary>
    public int DomainIndex { get; set; }
}

/// <summary><c>LSAPR_TRANSLATED_SID_EX2</c>.</summary>
public sealed record TranslatedSid
{
    internal static readonly NdrType<TranslatedSid> Ndr = Struct<TranslatedSid>()
        .Field(Enum16, t => (ushort)t.Use, (t, v) => t.Use = (SidNameUse)v)
        .Field(Unique(RpcSid.Ndr), t => t.Sid, (t, v) => t.Sid = v)
        .Field(I32, t => t.DomainIndex, (t, v) => t.DomainIndex = v)
        .Field(U32, t => t.Flags, (t, v) => t.Flags = v);

    public SidNameUse Use { get; set; }

    public RpcSid? Sid { get; set; }

    public int DomainIndex { get; set; }

    /// <summary>How it was found (MS-LSAT 2.2.25).</summary>
    public uint Flags { get; set; }
}

/// <summary><c>LSAPR_TRANSLATED_NAME</c> and <c>LSAPR_TRANSLATED_NAME_EX</c>.</summary>
public sealed record TranslatedName
{
    internal static readonly NdrType<TranslatedName> Ndr = Struct<TranslatedName>()
        .Field(Enum16, t => (ushort)t.Use, (t, v) => t.Use = (SidNameUse)v)
        .Field(UnicodeString, t => t.Name, (t, v) => t.Name = v)
        .Field(I32, t => t.DomainIndex, (t, v) => t.DomainIndex = v);

    internal static readonly NdrType<TranslatedName> NdrEx = Struct<TranslatedName>()
        .Field(Enum16, t => (ushort)t.Use, (t, v) => t.Use = (SidNameUse)v)
        .Field(UnicodeString, t => t.Name, (t, v) => t.Name = v)
        .Field(I32, t => t.DomainIndex, (t, v) => t.DomainIndex = v)
        .Field(U32, t => t.Flags, (t, v) => t.Flags = v);

    public SidNameUse Use { get; set; }

    public string? Name { get; set; }

    public int DomainIndex { get; set; }

    /// <summary>How it was found (MS-LSAT 2.2.21). Only <c>LsarLookupSids2</c> has it.</summary>
    public uint Flags { get; set; }
}

/// <summary>A pointer to a name: null not to ask for it, as opposed to a name that is null.</summary>
public sealed record NamePointer
{
    internal static readonly NdrType<NamePointer> Ndr = Struct<NamePointer>()
        .Field(LsaNdr.UnicodeStringPointer, p => p.Name, (p, v) => p.Name = v);

    public string? Name { get; set; }
}

/// <summary><c>LSAPR_TRUSTED_DOMAIN_INFORMATION_EX</c>: a domain that this one trusts, or that trusts it.</summary>
public sealed record TrustedDomain
{
    internal static readonly NdrType<TrustedDomain> Ndr = Struct<TrustedDomain>()
        .Field(UnicodeString, t => t.Name, (t, v) => t.Name = v)
        .Field(UnicodeString, t => t.FlatName, (t, v) => t.FlatName = v)
        .Field(Unique(RpcSid.Ndr), t => t.Sid, (t, v) => t.Sid = v)
        .Field(U32, t => (uint)t.Direction, (t, v) => t.Direction = (TrustDirection)v)
        .Field(U32, t => t.Type, (t, v) => t.Type = v)
        .Field(U32, t => t.Attributes, (t, v) => t.Attributes = v);

    /// <summary>The DNS name.</summary>
    public string? Name { get; set; }

    /// <summary>The NetBIOS name.</summary>
    public string? FlatName { get; set; }

    public RpcSid? Sid { get; set; }

    public TrustDirection Direction { get; set; }

    /// <summary><c>TrustType</c>: 2 for an Active Directory domain (MS-LSAD 2.2.7.9).</summary>
    public uint Type { get; set; }

    /// <summary><c>TRUST_ATTRIBUTE_*</c> bits (MS-LSAD 2.2.7.9).</summary>
    public uint Attributes { get; set; }
}

/// <summary>A <c>LUID</c>: the number of a privilege on a server.</summary>
public readonly record struct Luid(uint LowPart, int HighPart = 0)
{
    internal static readonly NdrType<Luid> Ndr = Map(
        Fixed(U32, 2), (Luid l) => [l.LowPart, (uint)l.HighPart], v => new Luid(v[0], (int)v[1]));
}

/// <summary><c>LSAPR_LUID_AND_ATTRIBUTES</c>: a privilege of an account object.</summary>
public sealed record AccountPrivilege
{
    internal static readonly NdrType<AccountPrivilege> Ndr = Struct<AccountPrivilege>()
        .Field(SecurityPolicy.Luid.Ndr, p => p.Luid, (p, v) => p.Luid = v)
        .Field(U32, p => p.Attributes, (p, v) => p.Attributes = v);

    public Luid Luid { get; set; }

    /// <summary>1 if it is enabled by default, 2 if it is enabled.</summary>
    public uint Attributes { get; set; }
}

/// <summary><c>LSAPR_PRIVILEGE_SET</c>.</summary>
public sealed record PrivilegeSet
{
    internal static readonly NdrType<PrivilegeSet> Ndr = Struct<PrivilegeSet>()
        .Field(U32, s => (uint)s.Privileges.Length, (_, _) => { })
        .Field(U32, s => s.Control, (s, v) => s.Control = v)
        .Field(Conformant(AccountPrivilege.Ndr), s => s.Privileges, (s, v) => s.Privileges = v);

    public uint Control { get; set; }

    public AccountPrivilege[] Privileges { get; set; } = [];
}

/// <summary>The building blocks of these types.</summary>
internal static class LsaNdr
{
    /// <summary>A pointer that is always null, to a type that is not described.</summary>
    public static readonly NdrType<uint?> NullPointer = Map(
        UniqueValue(U32),
        (uint? _) => null,
        v => v is null ? v : throw new WireFormatException("object attributes with a name or a security descriptor"));

    /// <summary><c>PRPC_UNICODE_STRING</c>: a null string is a null pointer.</summary>
    public static readonly NdrType<string?> UnicodeStringPointer = Map(
        Unique(Struct<Holder>().Field(UnicodeString, h => h.Text, (h, v) => h.Text = v)),
        (string? v) => v is null ? null : new Holder { Text = v },
        h => h?.Text);

    private sealed class Holder
    {
        public string? Text { get; set; }
    }
}
