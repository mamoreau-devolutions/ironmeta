using System.Globalization;
using static Devolutions.IronMsrpc.Interfaces.Firewall.FirewallNdr;

namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>How a server gave a rule.</summary>
/// <param name="Format">What the structure could hold.</param>
/// <param name="Flags">What the server was asked to replace.</param>
public readonly record struct FirewallRuleReading(FirewallRuleFormat Format, FirewallListFlags Flags);

/// <summary>A firewall rule (<c>FW_RULE</c>).</summary>
/// <remarks>
/// All its conditions must match. An empty condition matches everything, so nothing that a server gives is left out here:
/// what has no name stays a number, which <see cref="GetUnknown"/> lists, and <see cref="GetUnseen"/> says when the server
/// itself left something out.
/// </remarks>
public sealed class FirewallRule
{
    /// <summary>The most characters in a text of a rule.</summary>
    private const int MaxText = 10_000;

    /// <summary>The most characters in the identifier of a rule.</summary>
    private const int MaxId = 511;

    /// <summary>In <see cref="Reserved"/>: the structure has metadata.</summary>
    private const uint HasMetadata = 1;

    /// <summary>
    /// The version of the protocol that the rule was written for. 0 in a new rule: the client fills it in.
    /// </summary>
    public ushort SchemaVersion { get; set; }

    /// <summary>Names the rule in its store, often a GUID in braces.</summary>
    public string Id { get; set; } = "";

    /// <summary>A text, or a reference to one such as <c>@FirewallAPI.dll,-28502</c>.</summary>
    public string? Name { get; set; }

    public string? Description { get; set; }

    public FirewallProfiles Profiles { get; set; }

    public FirewallDirection Direction { get; set; }

    public FirewallProtocol Protocol { get; set; } = new FirewallProtocol.Any();

    public FirewallAddresses LocalAddresses { get; set; } = new();

    public FirewallAddresses RemoteAddresses { get; set; } = new();

    /// <summary>The GUIDs of interfaces.</summary>
    public Guid[] Interfaces { get; set; } = [];

    public FirewallInterfaceTypes InterfaceTypes { get; set; }

    /// <summary>The path of the program, or <c>System</c>.</summary>
    public string? Application { get; set; }

    /// <summary>The short name of a service, or <c>*</c> for any service.</summary>
    public string? Service { get; set; }

    public FirewallAction Action { get; set; }

    public FirewallRuleFlags Flags { get; set; }

    /// <summary>The computers that may connect, in SDDL.</summary>
    public string? RemoteMachines { get; set; }

    /// <summary>The users that may connect, in SDDL.</summary>
    public string? RemoteUsers { get; set; }

    /// <summary>The group that shows the rule with others (<c>wszEmbeddedContext</c>).</summary>
    public string? Group { get; set; }

    /// <summary>The versions of Windows that enforce the rule. None is all of them.</summary>
    public FirewallPlatform[] Platforms { get; set; } = [];

    public FirewallRuleStatus Status { get; set; }

    public FirewallOrigin Origin { get; set; }

    /// <summary>The group policy object that the rule comes from.</summary>
    public string? GpoName { get; set; }

    /// <summary>The flags of the structure itself. The first says that it has metadata.</summary>
    public uint Reserved { get; set; }

    /// <summary>Since 2.10.</summary>
    public FirewallRuleMetadata? Metadata { get; set; }

    /// <summary>The users that the rule is for, in SDDL. Since 2.20.</summary>
    public string? LocalUsers { get; set; }

    /// <summary>The SID of an app package. Since 2.20.</summary>
    public string? PackageId { get; set; }

    /// <summary>The SID of the user that the rule belongs to. Since 2.20.</summary>
    public string? LocalUserOwner { get; set; }

    /// <summary>Since 2.20.</summary>
    public FirewallTrustTuples TrustTuples { get; set; }

    /// <summary>The rule is only for these networks. Since 2.24.</summary>
    public string[] NetworkNames { get; set; } = [];

    /// <summary>Since 2.24.</summary>
    public string? SecurityRealm { get; set; }

    /// <summary>Since 2.25.</summary>
    public FirewallRuleFlags2 Flags2 { get; set; }

    /// <summary>Since 2.26.</summary>
    public string[] RemoteServerNames { get; set; } = [];

    /// <summary>The fully qualified name of a signed program. Since 2.27.</summary>
    public string? BinaryName { get; set; }

    /// <summary>The network compartment. 0 is any. Since 2.27.</summary>
    public uint Compartment { get; set; }

    /// <summary>Since 2.31.</summary>
    public Guid ProviderContext { get; set; }

    /// <summary>
    /// The identifiers of dynamic keyword addresses: remote addresses that are kept apart from the rule. Since 2.31.
    /// </summary>
    public Guid[] RemoteDynamicKeywords { get; set; } = [];

    /// <summary>Since 2.33.</summary>
    public string? PackageFamilyName { get; set; }

    /// <summary>Set in the rules that a server gives.</summary>
    public FirewallRuleReading? Reading { get; internal set; }

    /// <summary>
    /// Whether the rule is enabled. The computer may still not enforce it: its firewall is off, or a policy goes before.
    /// <see cref="FirewallRuleMetadata.States"/> tells.
    /// </summary>
    public bool IsEnabled
    {
        get => Flags.HasFlag(FirewallRuleFlags.Active);
        set => Flags = value ? Flags | FirewallRuleFlags.Active : Flags & ~FirewallRuleFlags.Active;
    }

    /// <summary>The first structure that holds all of the rule.</summary>
    public FirewallRuleFormat Format => Needs().Format;

    /// <summary>
    /// A rule for all profiles that matches all traffic in one direction, to add conditions to. It is disabled.
    /// </summary>
    public static FirewallRule Create(string id, string name, FirewallDirection direction, FirewallAction action) => new()
    {
        Id = id,
        Name = name,
        Profiles = FirewallProfiles.All,
        Direction = direction,
        Action = action,
        Status = FirewallRuleStatus.Ok,
    };

    /// <summary>
    /// Why this may not be the whole rule, or not the rule as it is stored: empty when it is. A rule with such a reason may
    /// match less traffic than its conditions say. The client does not write it back.
    /// </summary>
    public IReadOnlyList<string> GetUnseen()
    {
        var reasons = new List<string>();
        if (Status.Class == FirewallRuleStatus.PartiallyIgnored || Status.Class == FirewallRuleStatus.Ignored)
        {
            reasons.Add($"the server ignores a part of the rule ({Status})");
        }

        if (Reading is { } reading)
        {
            if (FirewallVersion.FormatOf(SchemaVersion) > reading.Format)
            {
                reasons.Add(
                    $"a rule of version {FirewallVersion.Text(SchemaVersion)}, "
                    + $"read as version {FirewallVersion.Text(reading.Format)}");
            }

            const FirewallListFlags Resolved = FirewallListFlags.ResolveName | FirewallListFlags.ResolveDescription
                | FirewallListFlags.ResolveApplication | FirewallListFlags.ResolveKeyword;
            if ((reading.Flags & Resolved) != 0)
            {
                reasons.Add("the server replaced references by what they stand for");
            }
        }

        if (Texts().Any(t => t.Text.Contains('\uFFFD')))
        {
            reasons.Add("a text is not valid UTF-16");
        }

        return reasons;
    }

    /// <summary>
    /// The values of the rule that have no name here. Its conditions are there, but what they mean is not known.
    /// </summary>
    public IReadOnlyList<string> GetUnknown()
    {
        var found = new List<string>();
        Check("profiles", Profiles == FirewallProfiles.All ? 0 : (uint)Profiles & ~7u);
        Check("flags", Unknown(Flags));
        Check("flags2", Unknown(Flags2));
        Check("interface types", Unknown(InterfaceTypes));
        Check("trust tuples", Unknown(TrustTuples));
        Check("local address keywords", Unknown(LocalAddresses.Keywords4 | LocalAddresses.Keywords6));
        Check("remote address keywords", Unknown(RemoteAddresses.Keywords4 | RemoteAddresses.Keywords6));
        var (local, remote) = Protocol switch
        {
            FirewallProtocol.Tcp tcp => (tcp.Local.Keywords, tcp.Remote.Keywords),
            FirewallProtocol.Udp udp => (udp.Local.Keywords, udp.Remote.Keywords),
            _ => default,
        };
        Check("local port keywords", Unknown(local));
        Check("remote port keywords", Unknown(remote));
        if (!Enum.IsDefined(Direction))
        {
            Check("direction", (uint)Direction, always: true);
        }

        if (!Enum.IsDefined(Action))
        {
            Check("action", (uint)Action, always: true);
        }

        return found;

        void Check(string what, uint bits, bool always = false)
        {
            if (bits != 0 || always)
            {
                found.Add(string.Create(CultureInfo.InvariantCulture, $"{what} 0x{bits:x}"));
            }
        }
    }

    public override string ToString() => $"{Name ?? Id}: {Action} {Direction}{(IsEnabled ? "" : " (disabled)")}";

    /// <summary>Fails when the structure cannot hold all of the rule, or when a text would arrive as another one.</summary>
    internal void CheckFits(FirewallRuleFormat format)
    {
        var (needed, what) = Needs();
        if (needed > format)
        {
            throw new ArgumentException(
                $"the rule has {what}, which needs version {FirewallVersion.Text(needed)}, "
                + $"and this is {FirewallVersion.Text(format)}");
        }

        if ((Reserved & HasMetadata) != 0 != Metadata is not null)
        {
            throw new ArgumentException($"{nameof(Reserved)} must say whether the rule has metadata");
        }

        foreach (var (name, text) in Texts())
        {
            if (text.Contains('\0') || HasReplacement(text))
            {
                throw new ArgumentException($"the {name} of the rule has a character that cannot be written");
            }

            var most = name == "identifier" ? MaxId : MaxText;
            if (text.Length > most)
            {
                throw new ArgumentException($"the {name} of the rule has more than {most} characters");
            }
        }
    }

    /// <summary>The metadata that a rule of this structure may have, by its flags.</summary>
    internal bool MayHaveMetadata => (Reserved & HasMetadata) != 0;

    /// <summary>
    /// The rule as a server takes it: checked, and without what only a server fills in. When the server would keep another
    /// rule, fails with <see cref="FirewallRuleFailure.NotWritable"/>.
    /// </summary>
    internal FirewallRule ToWrite(ushort version)
    {
        if (GetUnseen() is [var reason, ..])
        {
            throw NotWritable($"this may not be the whole rule: {reason}");
        }

        if (SchemaVersion > version)
        {
            throw NotWritable(
                $"the rule is of version {FirewallVersion.Text(SchemaVersion)}, "
                + $"and the server takes {FirewallVersion.Text(version)}");
        }

        if (Format > FirewallVersion.FormatOf(version))
        {
            throw NotWritable(
                $"the rule has {Needs().What}, which needs version {FirewallVersion.Text(Format)}, "
                + $"and the server has {FirewallVersion.Text(version)}");
        }

        if (string.IsNullOrEmpty(Id))
        {
            throw NotWritable("the rule has no identifier");
        }

        // The server keeps a rule as text with this separator.
        foreach (var (name, text) in Texts())
        {
            if (name is "identifier" or "name" or "description" or "group" && text.Contains('|'))
            {
                throw NotWritable($"the {name} has a |");
            }
        }

        var rule = (FirewallRule)MemberwiseClone();
        rule.SchemaVersion = SchemaVersion == 0 ? version : Math.Max(SchemaVersion, (ushort)Format);
        rule.Status = FirewallRuleStatus.Ok;
        rule.Origin = FirewallOrigin.Invalid;
        rule.GpoName = null;
        rule.Reserved = 0;
        rule.Metadata = null;
        rule.Reading = null;
        return rule;

        static FirewallRuleException NotWritable(string message) => new(FirewallRuleFailure.NotWritable, message);
    }

    /// <summary>A lone surrogate would arrive as the replacement character too.</summary>
    internal static bool HasReplacement(string text) => text.EnumerateRunes().Any(r => r.Value == 0xFFFD);

    /// <summary>The first structure that holds all of the rule, and the condition that needs it.</summary>
    private (FirewallRuleFormat Format, string What) Needs()
    {
        ReadOnlySpan<(bool IsSet, FirewallRuleFormat Format, string What)> conditions =
        [
            (PackageFamilyName is not null, FirewallRuleFormat.V233, "a package family name"),
            (RemoteDynamicKeywords.Length > 0, FirewallRuleFormat.V231, "dynamic keyword addresses"),
            (ProviderContext != Guid.Empty, FirewallRuleFormat.V231, "a provider context"),
            (Compartment != 0, FirewallRuleFormat.V227, "a compartment"),
            (BinaryName is not null, FirewallRuleFormat.V227, "a binary name"),
            (RemoteServerNames.Length > 0, FirewallRuleFormat.V226, "remote server names"),
            (Flags2 != 0, FirewallRuleFormat.V225, "the second flags"),
            (SecurityRealm is not null, FirewallRuleFormat.V224, "a security realm"),
            (NetworkNames.Length > 0, FirewallRuleFormat.V224, "network names"),
            (TrustTuples != 0, FirewallRuleFormat.V220, "trust tuples"),
            (LocalUserOwner is not null, FirewallRuleFormat.V220, "an owner"),
            (PackageId is not null, FirewallRuleFormat.V220, "a package"),
            (LocalUsers is not null, FirewallRuleFormat.V220, "local users"),
            (Metadata is not null, FirewallRuleFormat.V210, "metadata"),
        ];
        foreach (var (isSet, format, what) in conditions)
        {
            if (isSet)
            {
                return (format, what);
            }
        }

        return (FirewallRuleFormat.V20, "");
    }

    private IEnumerable<(string Name, string Text)> Texts()
    {
        (string Name, string? Text)[] texts =
        [
            ("identifier", Id),
            ("name", Name),
            ("description", Description),
            ("application", Application),
            ("service", Service),
            ("remote machines", RemoteMachines),
            ("remote users", RemoteUsers),
            ("group", Group),
            ("GPO name", GpoName),
            ("local users", LocalUsers),
            ("package", PackageId),
            ("owner", LocalUserOwner),
            ("security realm", SecurityRealm),
            ("binary name", BinaryName),
            ("package family name", PackageFamilyName),
            .. NetworkNames.Select(n => ("network name", (string?)n)),
            .. RemoteServerNames.Select(n => ("remote server name", (string?)n)),
        ];
        return texts.Where(t => t.Text is not null).Select(t => (t.Name, t.Text!));
    }
}
