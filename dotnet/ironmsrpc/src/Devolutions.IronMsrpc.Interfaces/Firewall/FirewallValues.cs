namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>The conditions on ports that are not numbers (<c>FW_PORT_KEYWORD</c>).</summary>
[Flags]
public enum FirewallPortKeywords : ushort
{
    None = 0,

    /// <summary>The ports that RPC servers get when they start.</summary>
    DynamicRpc = 0x1,

    /// <summary>The RPC endpoint mapper.</summary>
    RpcEndpointMapper = 0x2,
    Teredo = 0x4,

    /// <summary>IP over HTTPS, inbound.</summary>
    IPTlsIn = 0x8,

    /// <summary>IP over HTTPS, outbound.</summary>
    IPTlsOut = 0x10,
    Dhcp = 0x20,
    PlayToDiscovery = 0x40,
    Mdns = 0x80,
    CortanaOut = 0x100,
    ProximalTcpCdp = 0x200,
}

/// <summary>The conditions on addresses that the computer resolves by itself (<c>FW_ADDRESS_KEYWORD</c>).</summary>
[Flags]
public enum FirewallAddressKeywords : uint
{
    None = 0,
    LocalSubnet = 0x1,
    Dns = 0x2,
    Dhcp = 0x4,
    Wins = 0x8,
    DefaultGateway = 0x10,
    Intranet = 0x20,
    Internet = 0x40,
    PlayToRenderers = 0x80,
    RemoteIntranet = 0x100,
    CaptivePortal = 0x200,
    InternalLocal = 0x400,
}

/// <summary>The kinds of network interfaces of a rule (<c>FW_INTERFACE_TYPE</c>). None is all of them.</summary>
[Flags]
public enum FirewallInterfaceTypes : uint
{
    None = 0,
    Lan = 0x1,
    Wireless = 0x2,
    RemoteAccess = 0x4,
    MobileBroadband = 0x8,
}

/// <summary><c>FW_TRUST_TUPLE_KEYWORD</c>.</summary>
[Flags]
public enum FirewallTrustTuples : uint
{
    None = 0,
    Proximity = 0x1,
    ProximitySharing = 0x2,
    WfdPrint = 0x4,
    WfdDisplay = 0x8,
    WfdDevices = 0x10,
    WfdKmDriver = 0x20,
    UPnP = 0x40,
    WfdCdp = 0x80,
}

/// <summary>How a rule acts (<c>FW_RULE_FLAGS</c>).</summary>
[Flags]
public enum FirewallRuleFlags : ushort
{
    None = 0,

    /// <summary>The rule is enabled.</summary>
    Active = 0x1,

    /// <summary>Only traffic that IPsec authenticated.</summary>
    Authenticate = 0x2,

    /// <summary>Only traffic that IPsec authenticated and encrypted.</summary>
    AuthenticateWithEncryption = 0x4,

    /// <summary>Traffic that came through a NAT edge device.</summary>
    RouteableAddrsTraverse = 0x8,
    LooseSourceMapped = 0x10,
    AuthWithNoEncapsulation = 0x20,
    AuthWithEncNegotiate = 0x40,

    /// <summary>The application decides about edge traversal.</summary>
    RouteableAddrsTraverseDeferApp = 0x80,

    /// <summary>The user decides about edge traversal.</summary>
    RouteableAddrsTraverseDeferUser = 0x100,
    AuthenticateBypassOutbound = 0x200,
    AllowProfileCrossing = 0x400,

    /// <summary>
    /// The conditions on remote addresses and ports are not looked at for the answers to outbound traffic: the rule is
    /// wider than they say.
    /// </summary>
    LocalOnlyMapped = 0x800,

    /// <summary>The list of local users has conditions.</summary>
    LocalUserConditionalAce = 0x1000,
    BindToInterface = 0x2000,
}

/// <summary><c>FW_RULE_FLAGS2</c>.</summary>
[Flags]
public enum FirewallRuleFlags2 : ushort
{
    None = 0,
    SystemOsOnly = 0x1,
    GameOsOnly = 0x2,
    DevMode = 0x4,

    /// <summary>The remote server names have an empty one.</summary>
    EmptyRemoteName = 0x10,

    /// <summary>The rule is for all but the remote server names.</summary>
    NotRemoteName = 0x20,
    CalloutAndAudit = 0x80,
    AppContainerLoopback = 0x100,

    /// <summary>The server replaced the name by the text that it refers to.</summary>
    IndirectNameResolved = 0x1000,

    /// <summary>The server replaced the description by the text that it refers to.</summary>
    IndirectDescriptionResolved = 0x2000,
}

/// <summary>What the server does with the rules that it lists (<c>FW_ENUM_RULES_FLAGS</c>).</summary>
[Flags]
public enum FirewallListFlags : ushort
{
    None = 0,

    /// <summary>Gives the text that a name such as <c>@FirewallAPI.dll,-28502</c> refers to.</summary>
    ResolveName = 0x1,
    ResolveDescription = 0x2,

    /// <summary>Replaces the variables in the path of the program.</summary>
    ResolveApplication = 0x4,

    /// <summary>Replaces the keywords by the addresses and ports that they stand for.</summary>
    ResolveKeyword = 0x8,
    ResolveGpoName = 0x10,

    /// <summary>Only the rules that are enforced.</summary>
    Effective = 0x20,

    /// <summary>Adds <see cref="FirewallRuleMetadata"/> to the rules.</summary>
    IncludeMetadata = 0x40,
}

/// <summary>Where a policy is kept (<c>FW_STORE_TYPE</c>).</summary>
public enum FirewallStoreKind : ushort
{
    /// <summary>
    /// What group policies set, all together. It is read only, and while they set nothing there is no such store: opening it
    /// fails with <see cref="FirewallError.FileNotFound"/>.
    /// </summary>
    GroupPolicyResult = 1,

    /// <summary>What is set on the computer.</summary>
    Local = 2,

    /// <summary>What the computer enforces: the other stores merged, and rules that last until it restarts.</summary>
    Dynamic = 5,

    /// <summary>One group policy object.</summary>
    GroupPolicyObject = 6,

    /// <summary>What a restoration of the defaults would set. It is read only.</summary>
    Defaults = 7,
}

/// <summary><c>FW_POLICY_ACCESS_RIGHT</c>.</summary>
public enum FirewallAccess : ushort
{
    Read = 1,
    ReadWrite = 2,
}

/// <summary><c>FW_DIRECTION</c>.</summary>
public enum FirewallDirection : ushort
{
    Inbound = 1,
    Outbound = 2,
}

/// <summary><c>FW_RULE_ACTION</c>.</summary>
public enum FirewallAction : ushort
{
    /// <summary>Lets authenticated traffic through, whatever other rules block.</summary>
    AllowBypass = 1,
    Block = 2,
    Allow = 3,
}

/// <summary>Where a rule or a setting comes from (<c>FW_RULE_ORIGIN_TYPE</c>).</summary>
public enum FirewallOrigin : ushort
{
    /// <summary>Nothing said it.</summary>
    Invalid = 0,
    Local = 1,
    GroupPolicy = 2,
    Dynamic = 3,
    Autogenerated = 4,
    Hardcoded = 5,
    Mdm = 6,
    HostLocal = 8,
    HostGroupPolicy = 9,
    HostDynamic = 10,
    HostMdm = 11,
}

/// <summary>Why a rule is or is not enforced (<c>FW_ENFORCEMENT_STATE</c>).</summary>
public enum FirewallEnforcementState : ushort
{
    Full = 1,
    FirewallOffInProfile = 2,
    CategoryOff = 3,
    DisabledObject = 4,
    InactiveProfile = 5,
    LocalAddressResolutionEmpty = 6,
    RemoteAddressResolutionEmpty = 7,
    LocalPortResolutionEmpty = 8,
    RemotePortResolutionEmpty = 9,
    InterfaceResolutionEmpty = 10,
    ApplicationResolutionEmpty = 11,
    RemoteMachineEmpty = 12,
    RemoteUserEmpty = 13,
    LocalGlobalOpenPortsDisallowed = 14,
    LocalAuthorizedApplicationsDisallowed = 15,
    LocalFirewallRulesDisallowed = 16,
    LocalConsecRulesDisallowed = 17,
    MismatchedPlatform = 18,
    OptimizedOut = 19,
    LocalUserEmpty = 20,
    TransportMachineSdEmpty = 21,
    TransportUserSdEmpty = 22,
    TupleResolutionEmpty = 23,
    NetnameResolutionEmpty = 24,
    Duplicate = 25,
}

/// <summary>What part of the firewall another product does (<c>FW_RULE_CATEGORY</c>).</summary>
public enum FirewallRuleCategory : uint
{
    Boot = 0,
    Stealth = 1,
    Firewall = 2,
    ConnectionSecurity = 3,
}

/// <summary>Profiles, as bits (<c>FW_PROFILE_TYPE</c>).</summary>
[Flags]
public enum FirewallProfiles : uint
{
    None = 0,
    Domain = 0x1,
    Private = 0x2,
    Public = 0x4,

    /// <summary>All profiles, also those that later versions add.</summary>
    All = 0x7FFF_FFFF,

    /// <summary>Only to list rules: the profiles in use.</summary>
    Current = 0x8000_0000,
}
