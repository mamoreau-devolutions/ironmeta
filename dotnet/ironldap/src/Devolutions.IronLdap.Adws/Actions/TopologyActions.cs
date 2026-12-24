namespace Devolutions.IronLdap.Adws;

/// <summary>What one domain controller only does, of a domain or of the forest.</summary>
public enum OperationMasterRole
{
    PdcEmulator,
    RidMaster,
    InfrastructureMaster,

    /// <summary>Of the forest.</summary>
    SchemaMaster,

    /// <summary>Of the forest.</summary>
    DomainNamingMaster,
}

/// <summary>A domain. The domain controllers are given by their names in DNS.</summary>
public sealed class AdwsDomain : AdwsDirectoryObject
{
    public string? DnsRoot { get; set; }

    public string? DeletedObjectsContainer { get; set; }

    public string? LostAndFoundContainer { get; set; }

    public string? QuotasContainer { get; set; }

    public IReadOnlyList<string> ReadOnlyControllers { get; set; } = [];

    public IReadOnlyList<string> Controllers { get; set; } = [];

    /// <summary>The DNs of the naming contexts below it.</summary>
    public IReadOnlyList<string> SubordinateReferences { get; set; } = [];

    public IReadOnlyList<string> AllowedDnsSuffixes { get; set; } = [];

    /// <summary>The DNs of the group policies that are linked to it.</summary>
    public IReadOnlyList<string> LinkedGroupPolicies { get; set; } = [];

    public IReadOnlyList<string> ChildDomains { get; set; } = [];

    public string? ComputersContainer { get; set; }

    public string? DomainControllersContainer { get; set; }

    /// <summary>Its functional level, <c>msDS-Behavior-Version</c>.</summary>
    public int Level { get; set; }

    /// <summary>The SID, which <see cref="Pdu.ActiveDirectory.SidString"/> gives as text.</summary>
    public byte[]? Sid { get; set; }

    public string? ForeignSecurityPrincipalsContainer { get; set; }

    public string? Forest { get; set; }

    public string? InfrastructureMaster { get; set; }

    /// <summary>How old <c>lastLogonTimestamp</c> may be before it is written again.</summary>
    public TimeSpan? LastLogonReplicationInterval { get; set; }

    public string? ManagedBy { get; set; }

    public string? NetbiosName { get; set; }

    public string? PdcEmulator { get; set; }

    public string? ParentDomain { get; set; }

    public string? RidMaster { get; set; }

    public string? SystemContainer { get; set; }

    public string? UsersContainer { get; set; }

    internal override string ElementName => "ActiveDirectoryDomain";

    internal override void Exchange(AdwsFields fields)
    {
        base.Exchange(fields);
        DnsRoot = fields.Text("DNSRoot", DnsRoot);
        DeletedObjectsContainer = fields.Text("DeletedObjectsContainer", DeletedObjectsContainer);
        LostAndFoundContainer = fields.Text("LostAndFoundContainer", LostAndFoundContainer);
        QuotasContainer = fields.Text("QuotasContainer", QuotasContainer);
        ReadOnlyControllers = fields.Texts("ReadOnlyReplicaDirectoryServer", ReadOnlyControllers);
        Controllers = fields.Texts("ReplicaDirectoryServer", Controllers);
        SubordinateReferences = fields.Texts("SubordinateReferences", SubordinateReferences);
        AllowedDnsSuffixes = fields.Texts("AllowedDNSSuffixes", AllowedDnsSuffixes);
        LinkedGroupPolicies = fields.Texts("AppliedGroupPolicies", LinkedGroupPolicies);
        ChildDomains = fields.Texts("ChildDomains", ChildDomains);
        ComputersContainer = fields.Text("ComputersContainer", ComputersContainer);
        DomainControllersContainer = fields.Text("DomainControllersContainer", DomainControllersContainer);
        Level = fields.Number("DomainMode", Level);
        Sid = fields.Bytes("DomainSID", Sid);
        ForeignSecurityPrincipalsContainer = fields.Text("ForeignSecurityPrincipalsContainer", ForeignSecurityPrincipalsContainer);
        Forest = fields.Text("Forest", Forest);
        InfrastructureMaster = fields.Text("InfrastructureMaster", InfrastructureMaster);
        LastLogonReplicationInterval = fields.Duration("LastLogonReplicationInterval", LastLogonReplicationInterval);
        ManagedBy = fields.Text("ManagedBy", ManagedBy);
        NetbiosName = fields.Text("NetBIOSName", NetbiosName);
        PdcEmulator = fields.Text("PDCEmulator", PdcEmulator);
        ParentDomain = fields.Text("ParentDomain", ParentDomain);
        RidMaster = fields.Text("RIDMaster", RidMaster);
        SystemContainer = fields.Text("SystemsContainer", SystemContainer);
        UsersContainer = fields.Text("UsersContainer", UsersContainer);
    }
}

/// <summary>A forest. Domains and domain controllers are given by their names in DNS.</summary>
public sealed class AdwsForest : AdwsContract
{
    /// <summary>The DNs of the naming contexts that are no domain.</summary>
    public IReadOnlyList<string> ApplicationPartitions { get; set; } = [];

    public IReadOnlyList<string> CrossForestReferences { get; set; } = [];

    public string? DomainNamingMaster { get; set; }

    public IReadOnlyList<string> Domains { get; set; } = [];

    /// <summary>Its functional level.</summary>
    public int Level { get; set; }

    public IReadOnlyList<string> GlobalCatalogs { get; set; } = [];

    public string? Name { get; set; }

    public string? RootDomain { get; set; }

    public IReadOnlyList<string> SpnSuffixes { get; set; } = [];

    public string? SchemaMaster { get; set; }

    public IReadOnlyList<string> Sites { get; set; } = [];

    public IReadOnlyList<string> UpnSuffixes { get; set; } = [];

    internal override string ElementName => "ActiveDirectoryForest";

    internal override void Exchange(AdwsFields fields)
    {
        ApplicationPartitions = fields.Texts("ApplicationPartitions", ApplicationPartitions);
        CrossForestReferences = fields.Texts("CrossForestReferences", CrossForestReferences);
        DomainNamingMaster = fields.Text("DomainNamingMaster", DomainNamingMaster);
        Domains = fields.Texts("Domains", Domains);
        Level = fields.Number("ForestMode", Level);
        GlobalCatalogs = fields.Texts("GlobalCatalogs", GlobalCatalogs);
        Name = fields.Text("Name", Name);
        RootDomain = fields.Text("RootDomain", RootDomain);
        SpnSuffixes = fields.Texts("SPNSuffixes", SpnSuffixes);
        SchemaMaster = fields.Text("SchemaMaster", SchemaMaster);
        Sites = fields.Texts("Sites", Sites);
        UpnSuffixes = fields.Texts("UPNSuffixes", UpnSuffixes);
    }
}

/// <summary>A domain controller.</summary>
public sealed class AdwsDomainController : AdwsContract
{
    /// <summary>In the order of <see cref="OperationMasterRole"/>.</summary>
    internal static readonly string[] RoleNames =
        ["PDCEmulator", "RIDMaster", "InfrastructureMaster", "SchemaMaster", "DomainNamingMaster"];

    /// <summary>The DN of its domain.</summary>
    public string? DefaultPartition { get; set; }

    /// <summary>Its name in DNS.</summary>
    public string? HostName { get; set; }

    /// <summary>The identity of its copy of the directory.</summary>
    public string InvocationId { get; set; } = "";

    public int LdapPort { get; set; }

    /// <summary>The DN of its <c>nTDSDSA</c> object.</summary>
    public string? Settings { get; set; }

    public string? Name { get; set; }

    public IReadOnlyList<OperationMasterRole> Roles { get; set; } = [];

    /// <summary>The DNs of the naming contexts that it has.</summary>
    public IReadOnlyList<string> Partitions { get; set; } = [];

    public string? ServerObject { get; set; }

    public string ServerObjectGuid { get; set; } = "";

    public string? Site { get; set; }

    public int SslPort { get; set; }

    /// <summary>The DN of its account.</summary>
    public string? Computer { get; set; }

    public string? Domain { get; set; }

    /// <summary>Whether its account is.</summary>
    public bool IsEnabled { get; set; }

    public string? Forest { get; set; }

    public bool IsGlobalCatalog { get; set; }

    public bool IsReadOnly { get; set; }

    public string? OSHotFix { get; set; }

    public string? OSName { get; set; }

    public string? OSServicePack { get; set; }

    public string? OSVersion { get; set; }

    internal override string ElementName => "ActiveDirectoryDomainController";

    internal override void Exchange(AdwsFields fields)
    {
        DefaultPartition = fields.Text("DefaultPartition", DefaultPartition);
        HostName = fields.Text("HostName", HostName);
        InvocationId = fields.Text("InvocationId", InvocationId);
        LdapPort = fields.Number("LdapPort", LdapPort);
        Settings = fields.Text("NTDSSettingsObjectDN", Settings);
        Name = fields.Text("Name", Name);
        Roles = fields.Choices(
            "OperationMasterRole",
            "ActiveDirectoryOperationMasterRole",
            Roles,
            RoleNames,
            index => (OperationMasterRole)index,
            role => (int)role);
        Partitions = fields.Texts("Partitions", Partitions);
        ServerObject = fields.Text("ServerObjectDN", ServerObject);
        ServerObjectGuid = fields.Text("ServerObjectGuid", ServerObjectGuid);
        Site = fields.Text("Site", Site);
        SslPort = fields.Number("SslPort", SslPort);
        Computer = fields.Text("ComputerDN", Computer);
        Domain = fields.Text("Domain", Domain);
        IsEnabled = fields.Flag("Enabled", IsEnabled);
        Forest = fields.Text("Forest", Forest);
        IsGlobalCatalog = fields.Flag("IsGlobalCatalog", IsGlobalCatalog);
        IsReadOnly = fields.Flag("IsReadOnly", IsReadOnly);
        OSHotFix = fields.Text("OSHotFix", OSHotFix);
        OSName = fields.Text("OSName", OSName);
        OSServicePack = fields.Text("OSServicepack", OSServicePack);
        OSVersion = fields.Text("OSVersion", OSVersion);
    }
}

/// <summary>Asks for the domain of the domain controller.</summary>
public sealed class DomainAction : AdwsAction<DomainResponse>
{
    public override AdwsService Service => AdwsService.TopologyManagement;

    internal override string Name => "GetADDomain";

    internal override string ElementName => "GetADDomainRequest";

    internal override void Exchange(AdwsFields fields)
    {
    }
}

/// <summary>The answer to a <see cref="DomainAction"/>.</summary>
public sealed class DomainResponse : AdwsContract
{
    public AdwsDomain Domain { get; set; } = new();

    internal override string ElementName => "GetADDomainResponse";

    internal override void Exchange(AdwsFields fields) => Domain = fields.One("Domain", Domain);
}

/// <summary>Asks for the forest of the domain controller.</summary>
public sealed class ForestAction : AdwsAction<ForestResponse>
{
    public override AdwsService Service => AdwsService.TopologyManagement;

    internal override string Name => "GetADForest";

    internal override string ElementName => "GetADForestRequest";

    internal override void Exchange(AdwsFields fields)
    {
    }
}

/// <summary>The answer to a <see cref="ForestAction"/>.</summary>
public sealed class ForestResponse : AdwsContract
{
    public AdwsForest Forest { get; set; } = new();

    internal override string ElementName => "GetADForestResponse";

    internal override void Exchange(AdwsFields fields) => Forest = fields.One("Forest", Forest);
}

/// <summary>Asks for domain controllers of the domain.</summary>
public sealed class DomainControllersAction : AdwsAction<DomainControllersResponse>
{
    /// <summary>The DNs of their <c>nTDSDSA</c> objects.</summary>
    public IReadOnlyList<string> Settings { get; set; } = [];

    public override AdwsService Service => AdwsService.TopologyManagement;

    internal override string Name => "GetADDomainController";

    internal override string ElementName => "GetADDomainControllerRequest";

    internal override void Exchange(AdwsFields fields) => Settings = fields.Texts("NtdsSettingsDN", Settings);
}

/// <summary>The answer to a <see cref="DomainControllersAction"/>.</summary>
public sealed class DomainControllersResponse : AdwsContract
{
    /// <summary>One for each object asked for, in the same order.</summary>
    public IReadOnlyList<AdwsDomainController> Controllers { get; set; } = [];

    internal override string ElementName => "GetADDomainControllerResponse";

    internal override void Exchange(AdwsFields fields) => Controllers = fields.List("DomainControllers", Controllers);
}

/// <summary>Asks which version of the custom actions the server has.</summary>
public sealed class VersionAction : AdwsAction<VersionResponse>
{
    public override AdwsService Service => AdwsService.TopologyManagement;

    internal override string Name => "GetVersion";

    internal override string ElementName => "GetVersionRequest";

    internal override void Exchange(AdwsFields fields)
    {
    }
}

/// <summary>The answer to a <see cref="VersionAction"/>.</summary>
public sealed class VersionResponse : AdwsContract
{
    public int Major { get; set; }

    public int Minor { get; set; }

    public string? Text { get; set; }

    internal override string ElementName => "GetVersionResponse";

    internal override void Exchange(AdwsFields fields)
    {
        Major = fields.Number("VersionMajor", Major);
        Minor = fields.Number("VersionMinor", Minor);
        Text = fields.Text("VersionString", Text);
    }
}
