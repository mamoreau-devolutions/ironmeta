using System.Buffers.Binary;

namespace Devolutions.IronLdap.Pdu;

/// <summary>What a domain controller says it is and does (<c>DS_FLAG</c>, MS-ADTS 6.3.1.2).</summary>
[Flags]
public enum DomainControllerFlags : uint
{
    None = 0,

    /// <summary>It holds the role of primary domain controller, and knows every password first.</summary>
    PrimaryDomainController = 0x1,
    GlobalCatalog = 0x4,
    Ldap = 0x8,
    DirectoryService = 0x10,

    /// <summary>It runs the Kerberos KDC.</summary>
    KeyDistributionCenter = 0x20,
    TimeService = 0x40,

    /// <summary>It is in the site of the client.</summary>
    ClosestSite = 0x80,

    /// <summary>It takes changes: it is not a read-only domain controller.</summary>
    Writable = 0x100,
    ReliableTimeService = 0x200,

    /// <summary>The naming context asked for is an application one, not a domain.</summary>
    ApplicationNamingContext = 0x400,
    ReadOnlyController = 0x800,

    /// <summary>It takes changes, and runs Windows Server 2008 or later.</summary>
    WritableServer2008 = 0x1000,
    WebServices = 0x2000,
    Server2012 = 0x4000,
    Server2012R2 = 0x8000,
}

/// <summary>
/// The answer of a domain controller to an LDAP ping (MS-ADTS 6.3.3): which domain and forest it serves, under both
/// kinds of names, and in which site. Anyone can ask without a bind, so on a connection without TLS anyone on the
/// network can also forge the answer.
/// </summary>
public sealed record NetlogonResponse
{
    /// <summary>The rootDSE attribute that holds it.</summary>
    public const string AttributeName = "netlogon";

    private const ushort Success = 23;
    private const ushort Paused = 24;
    private const ushort UserUnknown = 25;
    private const int NamesOffset = 24;
    private const int TrailerLength = 8;

    // NETLOGON_NT_VERSION_1, _5EX, _WITH_CLOSEST_SITE and _AVOID_NT4EMUL.
    private const uint Version1 = 0x1;
    private const uint Version5Ex = 0x4;
    private const uint VersionClosestSite = 0x10;
    private const uint VersionAvoidNt4 = 0x0100_0000;

    /// <summary>
    /// Whether the controller is not ready to serve: its Netlogon service is paused, or it has not replicated yet.
    /// </summary>
    public bool IsPaused { get; init; }

    public DomainControllerFlags Flags { get; init; }

    public Guid DomainGuid { get; init; }

    /// <summary>The DNS name of the forest, which is that of its first domain.</summary>
    public string DnsForestName { get; init; } = "";

    /// <summary>The DNS name of the domain, such as <c>corp.example.com</c>.</summary>
    public string DnsDomainName { get; init; } = "";

    /// <summary>The full name of the domain controller.</summary>
    public string DnsHostName { get; init; } = "";

    /// <summary>The short name of the domain, such as <c>CORP</c>.</summary>
    public string NetBiosDomainName { get; init; } = "";

    public string NetBiosComputerName { get; init; } = "";

    /// <summary>The site of the domain controller.</summary>
    public string SiteName { get; init; } = "";

    /// <summary>The site of the client by its address; empty when no subnet of the directory has it.</summary>
    public string ClientSiteName { get; init; } = "";

    /// <summary>The site closest to the client's own; null when the controller did not say.</summary>
    public string? NextClosestSiteName { get; init; }

    /// <summary>The search that asks for it.</summary>
    /// <param name="dnsDomain">
    /// The DNS name of a domain: a controller that does not serve it answers without the attribute. Null for the
    /// controller's own domain, whatever it is.
    /// </param>
    public static SearchRequest Request(string? dnsDomain = null)
    {
        var version = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(version, Version5Ex | VersionClosestSite | VersionAvoidNt4);
        var ofVersion = Filter.Equal("NtVer", version);
        return new SearchRequest(
            "",
            SearchScope.BaseObject,
            dnsDomain is null ? Filter.AllOf(ofVersion) : Filter.AllOf(Filter.Equal("DnsDomain", dnsDomain), ofVersion),
            AttributeName);
    }

    /// <summary>
    /// Reads the value of <see cref="AttributeName"/>: a <c>NETLOGON_SAM_LOGON_RESPONSE_EX</c> (MS-ADTS 6.3.1.9), which
    /// is what <see cref="Request"/> asks for.
    /// </summary>
    /// <exception cref="LdapFormatException">It is something else.</exception>
    public static NetlogonResponse Decode(ReadOnlySpan<byte> value)
    {
        if (value.Length < NamesOffset + TrailerLength)
        {
            throw new LdapFormatException("netlogon response too short");
        }

        var code = BinaryPrimitives.ReadUInt16LittleEndian(value);
        var version = BinaryPrimitives.ReadUInt32LittleEndian(value[^TrailerLength..]);
        if (code is not (Success or Paused or UserUnknown) || (version & Version5Ex) == 0)
        {
            throw new LdapFormatException($"netlogon response of another kind: code {code}, version {version:x}");
        }

        // Pointers count from the start of the structure.
        var body = value[..^TrailerLength];
        var position = NamesOffset;
        var names = new string[(version & VersionClosestSite) != 0 ? 9 : 8];
        for (var i = 0; i < names.Length; i++)
        {
            if (!CompressedName.TryRead(body, ref position, out names[i], allowDots: true))
            {
                throw new LdapFormatException("malformed name in a netlogon response");
            }
        }

        return position != body.Length
            ? throw new LdapFormatException("trailing bytes in a netlogon response")
            : new NetlogonResponse
            {
                IsPaused = code == Paused,
                Flags = (DomainControllerFlags)BinaryPrimitives.ReadUInt32LittleEndian(value[4..]),
                DomainGuid = new Guid(value.Slice(8, 16)),
                DnsForestName = names[0],
                DnsDomainName = names[1],
                DnsHostName = names[2],
                NetBiosDomainName = names[3],
                NetBiosComputerName = names[4],
                SiteName = names[6],
                ClientSiteName = names[7],
                NextClosestSiteName = names.Length > 8 ? names[8] : null,
            };
    }

    /// <summary>Writes the value, for a server.</summary>
    public byte[] Encode()
    {
        var output = new List<byte>(new byte[NamesOffset]);
        string[] names =
        [
            DnsForestName, DnsDomainName, DnsHostName, NetBiosDomainName, NetBiosComputerName, "",
            SiteName, ClientSiteName,
            .. NextClosestSiteName is { } next ? [next] : Array.Empty<string>(),
        ];
        foreach (var name in names)
        {
            CompressedName.Write(output, name);
        }

        output.AddRange(new byte[TrailerLength]);
        var value = output.ToArray();
        BinaryPrimitives.WriteUInt16LittleEndian(value, IsPaused ? Paused : Success);
        BinaryPrimitives.WriteUInt32LittleEndian(value.AsSpan(4), (uint)Flags);
        DomainGuid.TryWriteBytes(value.AsSpan(8));
        var version = Version1 | Version5Ex | (NextClosestSiteName is null ? 0 : VersionClosestSite);
        BinaryPrimitives.WriteUInt32LittleEndian(value.AsSpan(value.Length - TrailerLength), version);
        value.AsSpan(value.Length - 4).Fill(0xFF);
        return value;
    }

    /// <summary>
    /// The DNS name of a domain given by either name, which Kerberos needs: <c>CORP</c> gives <c>corp.example.com</c>.
    /// Null when it is not this controller's domain.
    /// </summary>
    public string? FindDnsDomain(string domain) =>
        DnsDomainName.Length > 0
        && (string.Equals(domain, NetBiosDomainName, StringComparison.OrdinalIgnoreCase)
            || string.Equals(domain, DnsDomainName, StringComparison.OrdinalIgnoreCase))
            ? DnsDomainName
            : null;
}
