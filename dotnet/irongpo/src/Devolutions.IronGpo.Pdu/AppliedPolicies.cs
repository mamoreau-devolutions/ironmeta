namespace Devolutions.IronGpo.Pdu;

public enum ScopeKind
{
    OrganizationalUnit,
    Domain,
    Site,
}

/// <summary>A site, a domain or an organizational unit.</summary>
/// <param name="Links"><c>gPLink</c></param>
/// <param name="Options"><c>gPOptions</c></param>
public sealed record PolicyScope(ScopeKind Kind, string DistinguishedName, GpoLinks Links, uint Options = 0);

/// <summary>A policy as it was found in both places.</summary>
/// <param name="SysvolVersion">The version in <c>gpt.ini</c>, when it was read.</param>
public sealed record GroupPolicy(GroupPolicyContainer Container, GpoVersion? SysvolVersion);

/// <summary>Whose policies are asked for.</summary>
/// <param name="Side">Whether these are the settings for a computer or for a user.</param>
/// <param name="Sids">
/// The SID of the account, those of all its groups, and the ones that every account has: <c>S-1-1-0</c> and <c>S-1-5-11</c>.
/// </param>
/// <param name="ComputerSids">
/// For a user, those of the computer, which reads the policies in its own name since MS16-072. Without them, it is taken to be
/// able to.
/// </param>
public sealed record PolicyTarget(PolicySides Side, IReadOnlySet<Sid> Sids, IReadOnlySet<Sid>? ComputerSids = null);

/// <summary>Why a policy that is linked does not apply.</summary>
public enum PolicyDenial
{
    /// <summary>The link leads to no policy that was handed in: it was deleted, or cannot be read.</summary>
    NotFound,

    /// <summary>This side of the policy is disabled.</summary>
    SideDisabled,

    /// <summary><c>gPCFunctionalityVersion</c> is not 2.</summary>
    FunctionalityVersion,

    /// <summary>The account, or the computer of a user, may not read the policy.</summary>
    NotReadable,

    /// <summary>No entry of the policy grants "Apply Group Policy" to the account.</summary>
    NotGranted,

    /// <summary>An entry of the policy denies "Apply Group Policy" to the account.</summary>
    Denied,

    /// <summary>This side of the policy was never changed: its version is 0 in both places.</summary>
    Empty,
}

/// <summary>What only the computer or a domain controller can tell.</summary>
[Flags]
public enum PolicyConditions
{
    None = 0,

    /// <summary>The security descriptor is missing, cannot be read, or has a condition that decides.</summary>
    Security = 1,

    /// <summary>The version in the directory is 0, and that in <c>gpt.ini</c> was not handed in.</summary>
    SysvolVersion = 2,

    /// <summary>
    /// The policy applies only if <see cref="GroupPolicyContainer.WmiFilter"/> gives a result on the computer.
    /// </summary>
    WmiFilter = 4,
}

/// <summary>Whether a policy applies.</summary>
/// <param name="Denial">Why it does not, or null.</param>
/// <param name="NotEvaluated">When it is not denied: it applies if all these turn out well.</param>
public readonly record struct PolicyOutcome(PolicyDenial? Denial, PolicyConditions NotEvaluated)
{
    /// <summary>Whether it is certain that the policy applies.</summary>
    public bool Applies => Denial is null && NotEvaluated == PolicyConditions.None;
}

/// <summary>A policy that is linked where it counts.</summary>
/// <param name="GpoName">The distinguished name in the link.</param>
/// <param name="Gpo">The policy that was handed in, unless it is not there.</param>
/// <param name="Order">The order of the link in its scope, from 1.</param>
public sealed record AppliedPolicy(
    string GpoName,
    GroupPolicy? Gpo,
    PolicyScope Scope,
    int Order,
    bool IsEnforced,
    PolicyOutcome Outcome);

/// <summary>A link that does not count.</summary>
/// <param name="BlockedBy">The scope that blocks what comes from above. Null when the link is disabled.</param>
public sealed record IgnoredLink(string GpoName, PolicyScope Scope, int Order, PolicyScope? BlockedBy);

/// <summary>Which policies apply, and in which order (MS-GPOL 3.2.5.1).</summary>
/// <param name="Policies">
/// The strongest first: where two set the same, the first one wins. A computer applies them the other way round. A policy that
/// is linked twice is here twice.
/// </param>
public sealed record AppliedPolicies(IReadOnlyList<AppliedPolicy> Policies, IReadOnlyList<IgnoredLink> Ignored)
{
    /// <summary>
    /// The names of the containers whose links count for a computer or a user: its organizational units, the nearest first, and
    /// its domain. Add the site of the computer at the end.
    /// </summary>
    public static IReadOnlyList<(ScopeKind Kind, string DistinguishedName)> ScopesOf(string targetName)
    {
        var parts = DistinguishedName.Parts(targetName);
        var scopes = new List<(ScopeKind, string)>();
        for (var index = 0; index < parts.Count; index++)
        {
            var name = string.Join(',', parts.Skip(index));
            if (DistinguishedName.HasType(parts[index], "DC"))
            {
                scopes.Add((ScopeKind.Domain, name));
                break;
            }

            // The target itself has no links.
            if (index > 0 && DistinguishedName.HasType(parts[index], "OU"))
            {
                scopes.Add((ScopeKind.OrganizationalUnit, name));
            }
        }

        return scopes;
    }

    /// <summary>
    /// Finds the policies that apply. The one that a computer has on its own is weaker than all these.
    /// <para>
    /// For a computer with loopback processing, which gives users the policies of the place where the computer is: use the
    /// scopes of the computer with the SIDs of the user, instead of those of the user or, to merge, as well; those of the
    /// computer are then the stronger ones.
    /// </para>
    /// </summary>
    /// <param name="scopes">
    /// The container that is nearest to the target first, as <see cref="ScopesOf"/> gives them, and the site last.
    /// </param>
    public static AppliedPolicies Find(
        IReadOnlyList<PolicyScope> scopes,
        IEnumerable<GroupPolicy> policies,
        PolicyTarget target)
    {
        var byName = new Dictionary<string, (GroupPolicy Gpo, PolicyOutcome Outcome)>();
        foreach (var gpo in policies)
        {
            byName.TryAdd(DistinguishedName.Normalize(gpo.Container.DistinguishedName), (gpo, Evaluate(gpo, target)));
        }

        var normal = new List<AppliedPolicy>();
        var enforced = new List<List<AppliedPolicy>>();
        var ignored = new List<IgnoredLink>();
        PolicyScope? blockedBy = null;
        foreach (var scope in scopes)
        {
            var enforcedHere = new List<AppliedPolicy>();
            foreach (var (order, link) in scope.Links.ByOrder())
            {
                if (link.IsDisabled || (blockedBy is not null && !link.IsEnforced))
                {
                    ignored.Add(new IgnoredLink(link.Gpo, scope, order, link.IsDisabled ? null : blockedBy));
                    continue;
                }

                var (gpo, outcome) = byName.TryGetValue(DistinguishedName.Normalize(link.Gpo), out var found)
                    ? found
                    : (null!, new PolicyOutcome(PolicyDenial.NotFound, PolicyConditions.None));
                (link.IsEnforced ? enforcedHere : normal).Add(
                    new AppliedPolicy(link.Gpo, gpo, scope, order, link.IsEnforced, outcome));
            }

            enforced.Add(enforcedHere);
            if (GpoLinks.BlocksInheritance(scope.Options))
            {
                blockedBy ??= scope;
            }
        }

        // The enforced links of the farthest container are the strongest.
        enforced.Reverse();
        return new AppliedPolicies([.. enforced.SelectMany(links => links), .. normal], ignored);
    }

    private static PolicyOutcome Evaluate(GroupPolicy gpo, PolicyTarget target)
    {
        var container = gpo.Container;
        var side = target.Side;
        if (container.FunctionalityVersion != 2)
        {
            return Denied(PolicyDenial.FunctionalityVersion);
        }

        if (container.IsDisabled(side))
        {
            return Denied(PolicyDenial.SideDisabled);
        }

        var open = PolicyConditions.None;
        foreach (var (sids, right) in ((IReadOnlySet<Sid>?, PolicyRight)[])
            [(target.Sids, PolicyRight.Read), (target.ComputerSids, PolicyRight.Read), (target.Sids, PolicyRight.Apply)])
        {
            if (sids is null)
            {
                continue;
            }

            var access = container.SecurityDescriptor is { } descriptor
                ? PolicyAccessCheck.Check(descriptor, sids, right)
                : PolicyAccess.NotEvaluated;
            if (access == PolicyAccess.NotEvaluated)
            {
                open |= PolicyConditions.Security;
            }
            else if (access != PolicyAccess.Granted)
            {
                return Denied(right == PolicyRight.Read ? PolicyDenial.NotReadable
                    : access == PolicyAccess.Denied ? PolicyDenial.Denied : PolicyDenial.NotGranted);
            }
        }

        if (container.Version.Side(side) == 0)
        {
            if (gpo.SysvolVersion is not { } version)
            {
                open |= PolicyConditions.SysvolVersion;
            }
            else if (version.Side(side) == 0)
            {
                return Denied(PolicyDenial.Empty);
            }
        }

        if (container.WmiFilter is not null)
        {
            open |= PolicyConditions.WmiFilter;
        }

        return new PolicyOutcome(null, open);

        static PolicyOutcome Denied(PolicyDenial denial) => new(denial, PolicyConditions.None);
    }
}
