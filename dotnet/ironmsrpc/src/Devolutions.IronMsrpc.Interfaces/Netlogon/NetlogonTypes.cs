using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Netlogon;

/// <summary>Which domain controller to locate, and how to name it (MS-NRPC 3.5.4.3.1).</summary>
[Flags]
public enum LocatorFlags : uint
{
    None = 0,

    /// <summary>Not one that the server remembers.</summary>
    ForceRediscovery = 0x0000_0001,
    DirectoryServiceRequired = 0x0000_0010,
    GlobalCatalogRequired = 0x0000_0040,
    PrimaryRequired = 0x0000_0080,
    KdcRequired = 0x0000_0400,
    TimeServerRequired = 0x0000_0800,
    WritableRequired = 0x0000_1000,

    /// <summary>The name of the domain is its NetBIOS name.</summary>
    IsNetBiosName = 0x0001_0000,

    /// <summary>The name of the domain is its DNS name.</summary>
    IsDnsName = 0x0002_0000,
    ReturnDnsName = 0x4000_0000,

    /// <summary>Return NetBIOS names.</summary>
    ReturnNetBiosName = 0x8000_0000,
}

/// <summary>What a domain controller is (<c>DOMAIN_CONTROLLER_INFOW.Flags</c>).</summary>
[Flags]
public enum DomainControllerFlags : uint
{
    None = 0,
    Primary = 0x0000_0001,
    GlobalCatalog = 0x0000_0004,
    Ldap = 0x0000_0008,
    DirectoryService = 0x0000_0010,
    Kdc = 0x0000_0020,
    TimeServer = 0x0000_0040,
    Writable = 0x0000_0100,

    /// <summary>The name of the domain controller is a DNS name.</summary>
    DnsController = 0x2000_0000,

    /// <summary>The name of the domain is a DNS name.</summary>
    DnsDomain = 0x4000_0000,

    /// <summary>The name of the forest is a DNS name.</summary>
    DnsForest = 0x8000_0000,
}

/// <summary>What a domain is to that of the server: a filter, and the flags of a <see cref="DomainTrust"/>.</summary>
[Flags]
public enum DomainTrustFlags : uint
{
    None = 0,
    InForest = 0x0001,

    /// <summary>The domain of the server trusts it.</summary>
    DirectOutbound = 0x0002,
    TreeRoot = 0x0004,

    /// <summary>It is the domain of the server.</summary>
    Primary = 0x0008,
    NativeMode = 0x0010,

    /// <summary>It trusts the domain of the server.</summary>
    DirectInbound = 0x0020,

    /// <summary>Every domain that the server knows.</summary>
    All = InForest | DirectOutbound | TreeRoot | Primary | NativeMode | DirectInbound,
}

/// <summary>Win32 errors that the operations return.</summary>
public static class NetlogonStatus
{
    public const uint AccessDenied = 5;

    /// <summary>There is no such domain, or no domain controller of it that meets the requirements.</summary>
    public const uint NoSuchDomain = 1355;

    /// <summary>The machine is in no site.</summary>
    public const uint NoSiteName = 1919;
}

/// <summary>A domain controller that was located (<c>DOMAIN_CONTROLLER_INFOW</c>).</summary>
public sealed record DomainControllerInformation
{
    internal static readonly NdrType<DomainControllerInformation> Ndr = Struct<DomainControllerInformation>()
        .Field(Unique(WideString), d => d.Name, (d, v) => d.Name = v)
        .Field(Unique(WideString), d => d.Address, (d, v) => d.Address = v)
        .Field(U32, d => d.AddressType, (d, v) => d.AddressType = v)
        .Field(Uuid, d => d.DomainGuid, (d, v) => d.DomainGuid = v)
        .Field(Unique(WideString), d => d.DomainName, (d, v) => d.DomainName = v)
        .Field(Unique(WideString), d => d.ForestName, (d, v) => d.ForestName = v)
        .Field(U32, d => (uint)d.Flags, (d, v) => d.Flags = (DomainControllerFlags)v)
        .Field(Unique(WideString), d => d.SiteName, (d, v) => d.SiteName = v)
        .Field(Unique(WideString), d => d.ClientSiteName, (d, v) => d.ClientSiteName = v);

    /// <summary>Its DNS or NetBIOS name, as asked, after <c>\\</c>.</summary>
    public string? Name { get; set; }

    /// <summary>Its IP address or NetBIOS name, after <c>\\</c>: see <see cref="AddressType"/>.</summary>
    public string? Address { get; set; }

    /// <summary>1 for an IP address, 2 for a NetBIOS name.</summary>
    public uint AddressType { get; set; }

    public Guid DomainGuid { get; set; }

    public string? DomainName { get; set; }

    public string? ForestName { get; set; }

    public DomainControllerFlags Flags { get; set; }

    /// <summary>The site of the domain controller.</summary>
    public string? SiteName { get; set; }

    /// <summary>The site of the machine that was asked.</summary>
    public string? ClientSiteName { get; set; }
}

/// <summary>
/// A domain that has a trust with that of the server, or the domain of the server itself
/// (<see cref="DomainTrustFlags.Primary"/>): <c>DS_DOMAIN_TRUSTSW</c>.
/// </summary>
public sealed record DomainTrust
{
    internal static readonly NdrType<DomainTrust> Ndr = Struct<DomainTrust>()
        .Field(Unique(WideString), t => t.NetBiosName, (t, v) => t.NetBiosName = v)
        .Field(Unique(WideString), t => t.DnsName, (t, v) => t.DnsName = v)
        .Field(U32, t => (uint)t.Flags, (t, v) => t.Flags = (DomainTrustFlags)v)
        .Field(U32, t => t.ParentIndex, (t, v) => t.ParentIndex = v)
        .Field(U32, t => t.TrustType, (t, v) => t.TrustType = v)
        .Field(U32, t => t.TrustAttributes, (t, v) => t.TrustAttributes = v)
        .Field(Unique(RpcSid.Ndr), t => t.Sid, (t, v) => t.Sid = v)
        .Field(Uuid, t => t.DomainGuid, (t, v) => t.DomainGuid = v);

    public string? NetBiosName { get; set; }

    public string? DnsName { get; set; }

    public DomainTrustFlags Flags { get; set; }

    /// <summary>
    /// The position of the parent domain among all the domains, for one that is in the forest and is no tree root.
    /// </summary>
    public uint ParentIndex { get; set; }

    /// <summary><c>TRUST_TYPE_UPLEVEL</c> (2) for an Active Directory domain.</summary>
    public uint TrustType { get; set; }

    /// <summary>The <c>TRUST_ATTRIBUTE_*</c> bits (MS-ADTS 6.1.6.7.9).</summary>
    public uint TrustAttributes { get; set; }

    public RpcSid? Sid { get; set; }

    public Guid DomainGuid { get; set; }
}

/// <summary><c>NETLOGON_TRUSTED_DOMAIN_ARRAY</c>.</summary>
public sealed class DomainTrustArray
{
    internal static readonly NdrType<DomainTrustArray> Ndr = Struct<DomainTrustArray>()
        .Field(U32, a => (uint)(a.Domains?.Length ?? 0), (_, _) => { })
        .Field(Unique(Conformant(DomainTrust.Ndr)), a => a.Domains, (a, v) => a.Domains = v);

    public DomainTrust[]? Domains { get; set; }
}
