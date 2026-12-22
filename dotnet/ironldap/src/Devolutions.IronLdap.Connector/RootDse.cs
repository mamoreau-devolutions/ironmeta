using System.Globalization;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Connector;

/// <summary>
/// The rootDSE (RFC 4512 section 5.1, MS-ADTS 3.1.1.3.2): what a client reads, anonymously, to pick a bind method and
/// find the domain.
/// </summary>
public sealed record RootDse
{
    /// <summary>The attributes <see cref="Request"/> asks for.</summary>
    public static IReadOnlyList<string> AttributeNames { get; } =
    [
        "namingContexts",
        "defaultNamingContext",
        "rootDomainNamingContext",
        "configurationNamingContext",
        "schemaNamingContext",
        "dnsHostName",
        "ldapServiceName",
        "supportedLDAPVersion",
        "supportedSASLMechanisms",
        "supportedControl",
        "supportedExtension",
        "supportedCapabilities",
        "vendorName",
        "serverName",
        "dsServiceName",
        "domainFunctionality",
        "forestFunctionality",
        "domainControllerFunctionality",
        "highestCommittedUSN",
        "isSynchronized",
        "isGlobalCatalogReady",
        "currentTime",
    ];

    public IReadOnlyList<string> NamingContexts { get; init; } = [];

    public string? DefaultNamingContext { get; init; }

    public string? RootDomainNamingContext { get; init; }

    public string? ConfigurationNamingContext { get; init; }

    public string? SchemaNamingContext { get; init; }

    /// <summary>The server's DNS name (Active Directory).</summary>
    public string? DnsHostName { get; init; }

    /// <summary><c>&lt;dns domain&gt;:&lt;computer&gt;$@&lt;REALM&gt;</c> (Active Directory).</summary>
    public string? LdapServiceName { get; init; }

    public IReadOnlyList<string> SupportedLdapVersions { get; init; } = [];

    public IReadOnlyList<string> SupportedSaslMechanisms { get; init; } = [];

    public IReadOnlyList<string> SupportedControls { get; init; } = [];

    public IReadOnlyList<string> SupportedExtensions { get; init; } = [];

    /// <summary>Active Directory capabilities: <see cref="AdCapabilities"/>.</summary>
    public IReadOnlyList<string> SupportedCapabilities { get; init; } = [];

    public string? VendorName { get; init; }

    /// <summary>The DN of the server object in the configuration naming context (Active Directory).</summary>
    public string? ServerName { get; init; }

    /// <summary>The DN of the NTDS settings object of the domain controller (Active Directory).</summary>
    public string? DsServiceName { get; init; }

    /// <summary>
    /// The functional level (MS-ADTS 6.1.4.4): 0 for Windows 2000, 2 for 2003, 3 for 2008, 4 for 2008 R2, 5 for 2012, 6
    /// for 2012 R2, 7 for 2016, 10 for 2025.
    /// </summary>
    public uint? DomainFunctionality { get; init; }

    public uint? ForestFunctionality { get; init; }

    public uint? DomainControllerFunctionality { get; init; }

    /// <summary>The highest update sequence number the domain controller has committed.</summary>
    public ulong? HighestCommittedUsn { get; init; }

    /// <summary>Whether the domain controller has completed its initial replication.</summary>
    public bool? IsSynchronized { get; init; }

    /// <summary>Whether the domain controller is a ready global catalog.</summary>
    public bool? IsGlobalCatalogReady { get; init; }

    /// <summary>The server's time, as a generalized time (<c>20261220173000.0Z</c>).</summary>
    public string? CurrentTime { get; init; }

    /// <summary>
    /// The DNS name of the default naming context: <c>DC=corp,DC=example,DC=com</c> gives <c>corp.example.com</c>.
    /// </summary>
    public string? DnsDomain
    {
        get
        {
            var labels = (DefaultNamingContext ?? "")
                .Split(',')
                .Select(rdn => rdn.Split('=', 2))
                .Where(rdn => rdn.Length == 2 && rdn[0].Trim().Equals("dc", StringComparison.OrdinalIgnoreCase))
                .Select(rdn => rdn[1].Trim())
                .ToArray();
            return labels.Length == 0 ? null : string.Join('.', labels);
        }
    }

    /// <summary>The Kerberos realm: from <see cref="LdapServiceName"/>, or the DNS domain in upper case.</summary>
    public string? KerberosRealm
    {
        get
        {
            var at = LdapServiceName?.LastIndexOf('@') ?? -1;
            return at >= 0 && at + 1 < LdapServiceName!.Length
                ? LdapServiceName[(at + 1)..]
                : DnsDomain?.ToUpperInvariant();
        }
    }

    /// <summary>The search for the rootDSE.</summary>
    public static SearchRequest Request() => SearchRequest.RootDse([.. AttributeNames]);

    /// <summary>Reads the entry returned for <see cref="Request"/>.</summary>
    public static RootDse FromEntry(SearchResultEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        string[] All(string name) => entry.Attribute(name)?.StringValues.ToArray() ?? [];
        string? One(string name) => All(name).FirstOrDefault();
        uint? Number(string name) =>
            uint.TryParse(One(name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ? value : null;
        bool? Boolean(string name) => bool.TryParse(One(name), out var value) ? value : null;

        return new RootDse
        {
            NamingContexts = All("namingContexts"),
            DefaultNamingContext = One("defaultNamingContext"),
            RootDomainNamingContext = One("rootDomainNamingContext"),
            ConfigurationNamingContext = One("configurationNamingContext"),
            SchemaNamingContext = One("schemaNamingContext"),
            DnsHostName = One("dnsHostName"),
            LdapServiceName = One("ldapServiceName"),
            SupportedLdapVersions = All("supportedLDAPVersion"),
            SupportedSaslMechanisms = All("supportedSASLMechanisms"),
            SupportedControls = All("supportedControl"),
            SupportedExtensions = All("supportedExtension"),
            SupportedCapabilities = All("supportedCapabilities"),
            VendorName = One("vendorName"),
            ServerName = One("serverName"),
            DsServiceName = One("dsServiceName"),
            DomainFunctionality = Number("domainFunctionality"),
            ForestFunctionality = Number("forestFunctionality"),
            DomainControllerFunctionality = Number("domainControllerFunctionality"),
            HighestCommittedUsn = ulong.TryParse(
                One("highestCommittedUSN"),
                NumberStyles.Integer,
                CultureInfo.InvariantCulture,
                out var usn)
                ? usn
                : null,
            IsSynchronized = Boolean("isSynchronized"),
            IsGlobalCatalogReady = Boolean("isGlobalCatalogReady"),
            CurrentTime = One("currentTime"),
        };
    }

    public bool SupportsSaslMechanism(string mechanism) =>
        SupportedSaslMechanisms.Contains(mechanism, StringComparer.OrdinalIgnoreCase);

    public bool SupportsControl(string oid) => SupportedControls.Contains(oid);

    public bool SupportsExtension(string oid) => SupportedExtensions.Contains(oid);

    public bool HasCapability(string oid) => SupportedCapabilities.Contains(oid);
}
