using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Server;

/// <summary>
/// The custom actions of Active Directory Web Services: the answers of those that read, from what the entries of the directory say,
/// and what the others need.
/// </summary>
internal sealed class AdwsTopology(LdapDirectory directory)
{
    /// <summary><c>DS_NAME_ERROR_NOT_FOUND</c>.</summary>
    private const int NameNotFound = 2;

    private const string NoGuid = "00000000-0000-0000-0000-000000000000";

    public static VersionResponse Version { get; } =
        new() { Major = 1, Minor = 0, Text = "Active Directory Web Services v1.0" };

    private string? Configuration => directory.NamingContexts.FirstOrDefault(
        context => DistinguishedName.Split(context) is [var first, ..]
            && first.Equals("CN=Configuration", StringComparison.OrdinalIgnoreCase));

    private IEnumerable<LdapEntry> CrossReferences => OfClass(Configuration, "crossRef");

    /// <summary>
    /// The domains of the forest: DN, name in DNS, <c>crossRef</c> (whose flags have FLAG_CR_NTDS_DOMAIN).
    /// </summary>
    private IEnumerable<(string Dn, string DnsName, LdapEntry Reference)> Domains =>
        from reference in CrossReferences
        where (Number(reference, "systemFlags") & 2) == 2
        let dn = Text(reference, "nCName")
        let name = Text(reference, "dnsRoot")
        where dn is not null && name is not null
        select (dn, name, reference);

    private string? ForestName => Configuration is { } configuration && DistinguishedName.Parent(configuration) is { } root
        ? DnsRoot(root)
        : null;

    public GroupMembersResponse GetGroupMembers(GroupMembersAction request)
    {
        var top = Principal(request.Partition, request.Group);
        if (!top.HasClass("group"))
        {
            throw NoPrincipal();
        }

        var byPrimaryGroup = directory.Subtree("").Select(e => e.Value).ToLookup(PrimaryGroup);
        var seen = new HashSet<string?> { Key(top.Dn) };
        var groups = new Stack<LdapEntry>([top]);
        var members = new List<AdwsPrincipal>();
        while (groups.TryPop(out var group))
        {
            var direct = Texts(group, "member").Select(dn => directory[dn]).OfType<LdapEntry>();
            var sid = Sid(group);
            foreach (var member in direct.Concat(sid is null ? [] : byPrimaryGroup[Convert.ToHexString(sid)]))
            {
                if (Sid(member) is null || !seen.Add(Key(member.Dn)))
                {
                    continue;
                }

                if (request.IsRecursive && member.HasClass("group"))
                {
                    groups.Push(member);
                }
                else
                {
                    members.Add(Describe(new AdwsPrincipal(), member));
                }
            }
        }

        return new() { Members = members };
    }

    public DirectGroupsResponse GetDirectGroups(DirectGroupsAction request)
    {
        var principal = Principal(request.Partition, request.Principal);
        if (request.ResourcePartition is null != request.ResourceServer is null)
        {
            throw new AdwsActionException(new("ResourceContextServer and ResourceContextPartition go together.")
            {
                ParameterName = "ResourceContextServer",
            });
        }

        // The server knows no other one: the partition has to be one of its own.
        var resource = request.ResourcePartition is { } partition ? Partition(partition) : "";
        var groups = GroupsOf(principal, isNested: false)
            .Where(group => Key(group.Dn) is { } key && DistinguishedName.IsUnder(key, resource));
        return new() { Groups = [.. groups.Select(DescribeGroup)] };
    }

    public AuthorizationGroupsResponse GetAuthorizationGroups(AuthorizationGroupsAction request)
    {
        var groups = GroupsOf(Principal(request.Partition, request.Principal), isNested: true).Select(DescribeGroup);
        return new() { Groups = [.. groups.Where(group => group.Kind == AdwsGroupKind.Security)] };
    }

    public TranslateNamesResponse TranslateNames(TranslateNamesAction request)
    {
        var known = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (request.Offered == AdwsNameFormat.CanonicalName)
        {
            foreach (var (_, entry) in directory.Subtree(""))
            {
                if (CanonicalName(entry.Dn) is { } name)
                {
                    known[name] = entry.Dn;
                }
            }
        }

        string? Translate(string name)
        {
            var dn = request.Offered == AdwsNameFormat.CanonicalName ? known.GetValueOrDefault(name)
                : Key(name) is { Length: > 0 } ? name
                : null;
            return dn is null || request.Desired == AdwsNameFormat.DistinguishedName ? dn : CanonicalName(dn);
        }

        return new()
        {
            Results =
            [
                .. request.Names.Select(Translate)
                    .Select(name => new AdwsTranslatedName { Name = name, Result = name is null ? NameNotFound : 0 }),
            ],
        };
    }

    public DomainResponse GetDomain()
    {
        if (directory.NamingContexts.FirstOrDefault() is not { } dn || directory[dn] is not { } entry)
        {
            throw Refusal("The server has no domain.");
        }

        // B:32:<GUID>:<DN>.
        var wellKnown = Texts(entry, "wellKnownObjects").Select(value => value.Split(':', 4))
            .Where(parts => parts.Length == 4)
            .ToLookup(parts => parts[2], parts => parts[3], StringComparer.OrdinalIgnoreCase);
        string? Container(string guid) => wellKnown[guid].FirstOrDefault();
        var key = Key(dn);
        bool IsChild(string other) => DistinguishedName.Parent(Key(other) ?? "") == key;
        var domains = Domains.ToList();
        var own = domains.Find(d => Key(d.Dn) == key).Reference;
        var parent = own is not null && Text(own, "trustParent") is { } trust ? Key(trust) : null;
        var controllers = OfClass(Configuration, "nTDSDSA")
            .Where(settings => Texts(settings, "msDS-HasDomainNCs").Any(domain => Key(domain) == key))
            .ToLookup(settings => settings.HasClass("nTDSDSARO"), settings => HostOf(settings.Dn));

        // [LDAP://<DN>;<options>], one after the other.
        var links = (Text(entry, "gPLink") ?? "").Split(']')
            .Where(link => link.StartsWith("[LDAP://", StringComparison.Ordinal) && link.Contains(';', StringComparison.Ordinal))
            .Select(link => link[8..link.LastIndexOf(';')]);
        var domain = Describe(
            new AdwsDomain
            {
                DnsRoot = DnsRoot(dn),
                DeletedObjectsContainer = Container("18E2EA80684F11D2B9AA00C04F79F805"),
                LostAndFoundContainer = Container("AB8153B7768811D1ADED00C04FD8D5CD"),
                QuotasContainer = Container("6227F0AF1FC2410D8E3BB10615BB5B0F"),
                ReadOnlyControllers = [.. controllers[true].OfType<string>()],
                Controllers = [.. controllers[false].OfType<string>()],
                SubordinateReferences = [.. directory.NamingContexts.Where(IsChild)],
                AllowedDnsSuffixes = Texts(entry, "msDS-AllowedDNSSuffixes"),
                LinkedGroupPolicies = [.. links],
                ChildDomains = [.. domains.Where(d => IsChild(d.Dn)).Select(d => d.DnsName)],
                ComputersContainer = Container("AA312825768811D1ADED00C04FD8D5CD"),
                DomainControllersContainer = Container("A361B2FFFFD211D1AA4B00C04FD7D83A"),
                Level = Number(entry, "msDS-Behavior-Version") ?? 0,
                Sid = Sid(entry),
                ForeignSecurityPrincipalsContainer = Container("22B70C67D56E4EFB91E9300FCA3DC1AA"),
                Forest = ForestName,
                InfrastructureMaster = Master(OperationMasterRole.InfrastructureMaster),
                LastLogonReplicationInterval = Number(entry, "msDS-LogonTimeSyncInterval") is >= 0 and <= 100_000 and var days
                    ? TimeSpan.FromDays(days)
                    : null,
                ManagedBy = Text(entry, "managedBy"),
                NetbiosName = own is null ? null : Text(own, "nETBIOSName"),
                PdcEmulator = Master(OperationMasterRole.PdcEmulator),
                ParentDomain = parent is null ? null : domains.Find(d => Key(d.Reference.Dn) == parent).DnsName,
                RidMaster = Master(OperationMasterRole.RidMaster),
                SystemContainer = Container("AB1D30F3768811D1ADED00C04FD8D5CD"),
                UsersContainer = Container("A9D1CA15768811D1ADED00C04FD8D5CD"),
            },
            entry);
        return new() { Domain = domain };
    }

    public ForestResponse GetForest()
    {
        if (ForestName is not { } name)
        {
            throw Refusal("The server has no forest.");
        }

        var partitions = directory[$"CN=Partitions,{Configuration}"];
        IReadOnlyList<string> Suffixes(string attribute) => partitions is null ? [] : Texts(partitions, attribute);
        return new()
        {
            Forest = new()
            {
                // FLAG_CR_NTDS_NOT_GC_REPLICATED.
                ApplicationPartitions =
                [
                    .. CrossReferences.Where(reference => (Number(reference, "systemFlags") & 4) == 4)
                        .Select(reference => Text(reference, "nCName"))
                        .OfType<string>(),
                ],
                DomainNamingMaster = Master(OperationMasterRole.DomainNamingMaster),
                Domains = [.. Domains.Select(domain => domain.DnsName)],
                Level = partitions is null ? 0 : Number(partitions, "msDS-Behavior-Version") ?? 0,
                GlobalCatalogs =
                [
                    .. OfClass(Configuration, "nTDSDSA").Where(IsGlobalCatalog)
                        .Select(settings => HostOf(settings.Dn))
                        .OfType<string>(),
                ],
                Name = name,
                RootDomain = name,
                SpnSuffixes = Suffixes("msDS-SPNSuffixes"),
                SchemaMaster = Master(OperationMasterRole.SchemaMaster),
                Sites = [.. OfClass(Configuration, "site").Select(site => FirstValue(site.Dn)).OfType<string>()],
                UpnSuffixes = Suffixes("uPNSuffixes"),
            },
        };
    }

    public DomainControllersResponse GetDomainControllers(DomainControllersAction request) =>
        new() { Controllers = [.. request.Settings.Select(GetDomainController)] };

    /// <summary>
    /// Where each role is written: an object that names the <c>nTDSDSA</c> object of its holder. Null without a forest.
    /// </summary>
    public string? RoleObject(OperationMasterRole role)
    {
        var domain = directory.NamingContexts.FirstOrDefault();
        return role switch
        {
            OperationMasterRole.PdcEmulator => domain,
            OperationMasterRole.RidMaster => $"CN=RID Manager$,CN=System,{domain}",
            OperationMasterRole.InfrastructureMaster => $"CN=Infrastructure,{domain}",
            OperationMasterRole.SchemaMaster => Configuration is null ? null : $"CN=Schema,{Configuration}",
            _ => Configuration is null ? null : $"CN=Partitions,{Configuration}",
        };
    }

    private static AdwsActionException NoPrincipal() =>
        Refusal("Cannot find an object with this identity in this partition.");

    private static AdwsActionException Refusal(string message) => new(new(message));

    private static string? Key(string dn) => DistinguishedName.Normalize(dn);

    private static IReadOnlyList<string> Texts(LdapEntry entry, string attribute) =>
        [.. entry.Values(attribute).Where(value => System.Text.Unicode.Utf8.IsValid(value)).Select(Encoding.UTF8.GetString)];

    private static string? Text(LdapEntry entry, string attribute) =>
        entry.Values(attribute) is [var value, ..] && System.Text.Unicode.Utf8.IsValid(value)
            ? Encoding.UTF8.GetString(value)
            : null;

    private static int? Number(LdapEntry entry, string attribute) =>
        int.TryParse(Text(entry, attribute), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number)
            ? number
            : null;

    private static byte[]? Sid(LdapEntry entry) => entry.Values("objectSid").FirstOrDefault();

    private static string? GuidOf(LdapEntry entry, string attribute) =>
        entry.Values(attribute).FirstOrDefault() is { } guid ? ActiveDirectory.GuidString(guid) : null;

    /// <summary>The value of the first RDN of a DN.</summary>
    private static string? FirstValue(string dn) =>
        DistinguishedName.Split(dn) is [var first, ..] ? DistinguishedName.ParseRdn(first)?.Value : null;

    /// <summary>NTDSDSA_OPT_IS_GC.</summary>
    private static bool IsGlobalCatalog(LdapEntry settings) => (Number(settings, "options") & 1) == 1;

    /// <summary>The SID of the primary group of an account, as hexadecimal; empty for none.</summary>
    private static string PrimaryGroup(LdapEntry entry)
    {
        if (Number(entry, "primaryGroupID") is not { } rid || Sid(entry) is not { Length: >= 4 } sid)
        {
            return "";
        }

        var group = sid.ToArray();
        BinaryPrimitives.WriteInt32LittleEndian(group.AsSpan(group.Length - 4), rid);
        return Convert.ToHexString(group);
    }

    /// <summary>The name in DNS of a domain, from its DN.</summary>
    private static string DnsOf(IEnumerable<string> rdns) => string.Join(
        '.',
        rdns.Select(DistinguishedName.ParseRdn)
            .Where(rdn => rdn is { Attribute: var attribute } && attribute.Equals("DC", StringComparison.OrdinalIgnoreCase))
            .Select(rdn => rdn!.Value.Value));

    /// <summary>
    /// <c>example.com/Paris/Alice</c> for <c>CN=Alice,OU=Paris,DC=example,DC=com</c>. It says nothing of whether the object
    /// exists.
    /// </summary>
    private static string? CanonicalName(string dn)
    {
        var rdns = DistinguishedName.Split(dn).Select(DistinguishedName.ParseRdn).ToList();
        if (rdns.Count == 0 || rdns.Contains(null))
        {
            return null;
        }

        var above = rdns.FindLastIndex(
            rdn => !rdn!.Value.Attribute.Equals("DC", StringComparison.OrdinalIgnoreCase)) + 1;
        var name = new StringBuilder(string.Join('.', rdns.Skip(above).Select(rdn => rdn!.Value.Value)));
        if (above == 0)
        {
            name.Append('/');
        }

        for (var i = above - 1; i >= 0; i--)
        {
            name.Append('/').Append(rdns[i]!.Value.Value.Replace("/", @"\/", StringComparison.Ordinal));
        }

        return name.ToString();
    }

    /// <summary>The entry of an account or a group, which is in the naming context <paramref name="partition"/>.</summary>
    public LdapEntry Principal(string partition, string dn)
    {
        var context = Partition(partition);
        return Key(dn) is { } key
            && DistinguishedName.IsUnder(key, context)
            && directory.ByKey(key) is { } entry
            && Sid(entry) is not null
                ? entry
                : throw NoPrincipal();
    }

    /// <summary>The key of a naming context.</summary>
    private string Partition(string dn) =>
        Key(dn) is { Length: > 0 } key && directory.NamingContexts.Any(context => Key(context) == key)
            ? key
            : throw Refusal("The partition was not found.");

    /// <summary>The entries of a class at or below a DN.</summary>
    private IEnumerable<LdapEntry> OfClass(string? baseDn, string name) => baseDn is null || Key(baseDn) is not { } key
        ? []
        : directory.Subtree(key).Select(e => e.Value).Where(entry => entry.HasClass(name));

    /// <summary>The name in DNS of a naming context.</summary>
    private string DnsRoot(string context)
    {
        var key = Key(context);
        var reference = CrossReferences.FirstOrDefault(r => Text(r, "nCName") is { } name && Key(name) == key);
        return (reference is null ? null : Text(reference, "dnsRoot")) ?? DnsOf(DistinguishedName.Split(context));
    }

    private T Describe<T>(T value, LdapEntry entry)
        where T : AdwsDirectoryObject
    {
        AdwsActionException Incomplete(string name) => Refusal($"The object {entry.Dn} has no {name}.");
        value.DistinguishedName = entry.Dn;
        value.Name = Text(entry, "name") ?? FirstValue(entry.Dn) ?? "";
        value.Classes = Texts(entry, "objectClass");
        value.Class = value.Classes.LastOrDefault() ?? throw Incomplete("objectClass");
        value.Guid = GuidOf(entry, "objectGUID") ?? throw Incomplete("objectGUID");
        var key = Key(entry.Dn) ?? "";
        var context = directory.NamingContexts
            .Where(context => Key(context) is { } contextKey && DistinguishedName.IsUnder(key, contextKey))
            .MaxBy(context => context.Length);
        value.ReferenceServer = context is null ? null : DnsRoot(context);
        if (value is AdwsPrincipal principal)
        {
            principal.Sid = Sid(entry);
            principal.AccountName = Text(entry, "sAMAccountName");
        }

        return value;
    }

    private AdwsGroup DescribeGroup(LdapEntry entry)
    {
        var flags = Number(entry, "groupType");
        var group = new AdwsGroup
        {
            // Global, domain local (of the domain, and builtin), universal.
            Scope = flags switch
            {
                { } type when (type & 0x2) != 0 => AdwsGroupScope.Global,
                { } type when (type & 0x5) != 0 => AdwsGroupScope.DomainLocal,
                { } type when (type & 0x8) != 0 => AdwsGroupScope.Universal,
                _ => AdwsGroupScope.Unknown,
            },

            // The sign bit is that of a security group.
            Kind = flags switch
            {
                null => AdwsGroupKind.Unknown,
                < 0 => AdwsGroupKind.Security,
                _ => AdwsGroupKind.Distribution,
            },
        };
        return Describe(group, entry);
    }

    /// <summary>The groups that an entry is a member of; when nested, through others too.</summary>
    private List<LdapEntry> GroupsOf(LdapEntry principal, bool isNested)
    {
        var all = directory.Subtree("").Select(e => e.Value).Where(entry => entry.HasClass("group")).ToList();
        var byMember = all.SelectMany(group => Texts(group, "member").Select(member => (Key: Key(member), Group: group)))
            .ToLookup(pair => pair.Key, pair => pair.Group);
        var bySid = all.Where(group => Sid(group) is not null).ToLookup(group => Convert.ToHexString(Sid(group)!));
        var seen = new HashSet<string?> { Key(principal.Dn) };
        var entries = new Stack<LdapEntry>([principal]);
        var found = new List<LdapEntry>();
        while (entries.TryPop(out var entry))
        {
            foreach (var group in bySid[PrimaryGroup(entry)].Concat(byMember[Key(entry.Dn)]))
            {
                if (seen.Add(Key(group.Dn)))
                {
                    found.Add(group);
                    if (isNested)
                    {
                        entries.Push(group);
                    }
                }
            }
        }

        return found;
    }

    /// <summary>The name in DNS of the domain controller of an <c>nTDSDSA</c> object.</summary>
    private string? HostOf(string settings) =>
        DistinguishedName.Parent(settings) is { } server && directory[server] is { } entry
            ? Text(entry, "dNSHostName")
            : null;

    /// <summary>The key of the <c>nTDSDSA</c> object of the holder of a role.</summary>
    private string? Holder(OperationMasterRole role) =>
        RoleObject(role) is { } dn && directory[dn] is { } entry && Text(entry, "fSMORoleOwner") is { } owner
            ? Key(owner)
            : null;

    /// <summary>
    /// The change that gives a role to a domain controller, by its name in DNS (the first one when null), and whether its
    /// holder is there to give it.
    /// </summary>
    public (ModifyRequest Change, bool HasHolder) MoveRole(OperationMasterRole role, string? host)
    {
        var target = RoleObject(role) ?? throw Refusal("The server has no forest.");
        var settings = OfClass(Configuration, "nTDSDSA")
            .FirstOrDefault(s => host is null || string.Equals(HostOf(s.Dn), host, StringComparison.OrdinalIgnoreCase))
            ?? throw Refusal("The server is no domain controller of the directory.");
        return (new(target, [Change.Replace("fSMORoleOwner", settings.Dn)]), Master(role) is not null);
    }

    /// <summary>The DN of the optional feature that a request is for, when it may be changed there.</summary>
    public string Feature(ChangeOptionalFeatureAction request)
    {
        var feature = OfClass(Configuration, "msDS-OptionalFeature").FirstOrDefault(entry => string.Equals(
            GuidOf(entry, "msDS-OptionalFeatureGUID"), request.Feature, StringComparison.OrdinalIgnoreCase))
            ?? throw Refusal("There is no such optional feature.");
        var flags = (OptionalFeatureScopes)(Number(feature, "msDS-OptionalFeatureFlags") ?? 0);
        var scope = Key(request.Scope);
        var isFor = (flags.HasFlag(OptionalFeatureScopes.Forest) && scope == Key($"CN=Partitions,{Configuration}"))
            || (flags.HasFlag(OptionalFeatureScopes.Domain) && directory.NamingContexts.Any(c => Key(c) == scope))
            || (flags.HasFlag(OptionalFeatureScopes.Server) && directory[request.Scope]?.HasClass("nTDSDSA") == true);
        return !isFor ? throw Refusal("The optional feature is not for this scope.")
            : !request.Enable && !flags.HasFlag(OptionalFeatureScopes.Disablable)
                ? throw Refusal("The optional feature cannot be disabled.")
                : feature.Dn;
    }

    private string? Master(OperationMasterRole role) => Holder(role) is { } settings ? HostOf(settings) : null;

    private AdwsDomainController GetDomainController(string dn)
    {
        // CN=NTDS Settings,CN=<server>,CN=Servers,CN=<site>,CN=Sites,...
        if (directory[dn] is not { } settings
            || !settings.HasClass("nTDSDSA")
            || DistinguishedName.Parent(settings.Dn) is not { } serverDn
            || directory[serverDn] is not { } server)
        {
            throw Refusal($"{dn} is no settings object of a domain controller.");
        }

        var rdns = DistinguishedName.Split(settings.Dn);
        var computer = Text(server, "serverReference") is { } reference ? directory[reference] : null;
        string? OfComputer(string attribute) => computer is null ? null : Text(computer, attribute);
        var domain = Texts(settings, "msDS-HasDomainNCs").FirstOrDefault();
        var key = Key(settings.Dn);
        return new()
        {
            DefaultPartition = domain,
            HostName = Text(server, "dNSHostName"),
            InvocationId = GuidOf(settings, "invocationId") ?? NoGuid,
            LdapPort = Number(settings, "msDS-PortLDAP") ?? 389,
            Settings = settings.Dn,
            Name = FirstValue(server.Dn),
            Roles = [.. Enum.GetValues<OperationMasterRole>().Where(role => Holder(role) == key)],
            Partitions =
            [
                .. Texts(settings, "msDS-hasMasterNCs"),
                .. Texts(settings, "msDS-hasFullReplicaNCs"),
                .. Texts(settings, "hasPartialReplicaNCs"),
            ],
            ServerObject = server.Dn,
            ServerObjectGuid = GuidOf(server, "objectGUID") ?? NoGuid,
            Site = rdns.Count > 3 ? FirstValue(rdns[3]) : null,
            SslPort = Number(settings, "msDS-PortSSL") ?? 636,
            Computer = computer?.Dn,
            Domain = domain is null ? null : DnsRoot(domain),

            // ADS_UF_ACCOUNTDISABLE.
            IsEnabled = computer is not null && ((Number(computer, "userAccountControl") ?? 0) & 2) == 0,
            Forest = ForestName,
            IsGlobalCatalog = IsGlobalCatalog(settings),
            IsReadOnly = settings.HasClass("nTDSDSARO"),
            OSHotFix = OfComputer("operatingSystemHotfix"),
            OSName = OfComputer("operatingSystem"),
            OSServicePack = OfComputer("operatingSystemServicePack"),
            OSVersion = OfComputer("operatingSystemVersion"),
        };
    }
}

/// <summary>A custom action that the server refuses.</summary>
internal sealed class AdwsActionException(AdwsActionError error) : Exception(error.Message)
{
    public AdwsActionError Error { get; } = error;
}
