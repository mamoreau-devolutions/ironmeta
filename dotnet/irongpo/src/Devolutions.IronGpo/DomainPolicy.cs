using Devolutions.IronGpo.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo;

/// <summary>The domain controller that both halves of the policies are read from.</summary>
/// <param name="Name">Its DNS name, as it says in the directory.</param>
/// <param name="Domain">The DNS name of its domain.</param>
/// <param name="Sysvol">The share with SYSVOL, such as <c>\\dc.example.com\SYSVOL</c>.</param>
public sealed record PolicyController(string Name, string Domain, string Sysvol);

/// <summary>What SYSVOL says about a policy.</summary>
public abstract record SysvolState
{
    private SysvolState()
    {
    }

    /// <summary>Its <c>gpt.ini</c>.</summary>
    public sealed record Found(GptIni GptIni) : SysvolState;

    /// <summary>
    /// There is no <c>gpt.ini</c>. The folder was deleted, or did not come from another domain controller yet.
    /// </summary>
    public sealed record Missing : SysvolState;

    /// <summary>
    /// <c>gPCFileSysPath</c> does not lead to where the policies of the domain are. It was not followed: with it, whoever may
    /// change the policy could have the account of a reader log in to a server of theirs.
    /// </summary>
    public sealed record Elsewhere : SysvolState;

    /// <summary>It cannot be read.</summary>
    public sealed record NotReadable(Exception Error) : SysvolState;
}

/// <summary>A policy of the domain, without its settings.</summary>
public sealed record DomainPolicy(GroupPolicyContainer Container, SysvolState Sysvol)
{
    /// <summary>
    /// The versions in both places, which should be the same. Null when that in SYSVOL is not known.
    /// </summary>
    public GpoVersions? Versions =>
        Sysvol is SysvolState.Found(var ini) ? new GpoVersions(Container.Version, ini.Version) : null;

    /// <summary>
    /// Who has the policy, and who may do what with it. Null when the directory does not show it to this account.
    /// </summary>
    /// <exception cref="WireFormatException">It cannot be understood.</exception>
    public PolicyPermissions? Permissions =>
        Container.SecurityDescriptor is { } descriptor ? PolicyPermissions.Parse(descriptor) : null;
}

/// <summary>The policies of a domain.</summary>
/// <param name="Policies">By name.</param>
/// <param name="Malformed">The names of those whose attributes cannot be understood, and why.</param>
public sealed record DomainPolicies(
    IReadOnlyList<DomainPolicy> Policies,
    IReadOnlyList<(string DistinguishedName, WireFormatException Error)> Malformed);

/// <summary>A user or a computer, with everything that entries of access lists may call it.</summary>
/// <param name="Sids">Its own, those of all its groups, and those that every account has.</param>
public sealed record PolicyAccount(string DistinguishedName, IReadOnlySet<Sid> Sids);

/// <summary>
/// How a computer combines the policies of its place with those of its users, and which policy says so.
/// </summary>
/// <param name="Policy">
/// The distinguished name of the policy that sets it, unless none does, or the caller did.
/// </param>
/// <param name="IsUncertain">
/// Whether a stronger policy than that sets it too, of which only the computer can tell whether it applies.
/// </param>
public sealed record LoopbackSetting(LoopbackMode Mode, string? Policy = null, bool IsUncertain = false);

/// <summary>The policies of the containers of one account.</summary>
/// <param name="Scopes">The containers, the nearest first.</param>
/// <param name="Policies">The policies with a link in them.</param>
/// <param name="Applied">Which of them apply, the strongest first.</param>
public sealed record PolicyList(
    IReadOnlyList<PolicyScope> Scopes, IReadOnlyList<DomainPolicy> Policies, AppliedPolicies Applied);

/// <summary>What applies to a computer or a user.</summary>
/// <param name="Lists">
/// For a computer, one list. For a user, that of the user, that of the place of the computer, or both: every policy of the first
/// list is then stronger than those of the second.
/// </param>
public sealed record ResultingPolicies(IReadOnlyList<PolicyList> Lists, LoopbackSetting Loopback);

/// <summary>What else decides over the policies of a user.</summary>
public sealed record UserPolicyOptions
{
    /// <summary>
    /// The computer that the user logs on to, by its distinguished name or <c>sAMAccountName</c> (<c>PC1$</c>). Without it, there
    /// is no loopback processing, and it is taken to be able to read the policies.
    /// </summary>
    public string? Computer { get; init; }

    /// <summary>
    /// The site of the computer. Without it, the links of sites are left out. See
    /// <see cref="GroupPolicyClient.FindSiteAsync"/>.
    /// </summary>
    public string? Site { get; init; }

    /// <summary>Instead of what the policies of the computer say about it.</summary>
    public LoopbackMode? Loopback { get; init; }
}
