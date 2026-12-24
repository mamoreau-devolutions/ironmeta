using Devolutions.IronGpo.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo;

/// <summary>What an interruption, or somebody else, left behind.</summary>
public abstract record PolicyProblem
{
    private PolicyProblem()
    {
    }

    /// <summary>
    /// The versions of these sides are apart: between the first and the last step of a change of settings.
    /// </summary>
    public sealed record Apart(Guid Id, PolicySides Sides) : PolicyProblem;

    /// <summary>
    /// The policy has no <c>gpt.ini</c>: between the first and the last step of its creation, or the files were deleted.
    /// </summary>
    public sealed record NoFiles(Guid Id) : PolicyProblem;

    /// <summary>
    /// Its <c>gpt.ini</c> cannot be read, for this reason. It is empty when the last step of a change was interrupted.
    /// </summary>
    public sealed record NotReadable(Guid Id, string Reason) : PolicyProblem;

    /// <summary>
    /// The files give other permissions than the policy: between the two steps of a change of permissions, or another tool wrote
    /// them.
    /// </summary>
    public sealed record OtherPermissions(Guid Id) : PolicyProblem;

    /// <summary>There are files without a policy: its deletion stopped before the last step.</summary>
    public sealed record NoPolicy(Guid Id) : PolicyProblem;

    /// <summary>A link leads to a policy that is not there.</summary>
    public sealed record DeadLink(string Container, string Gpo) : PolicyProblem;
}

/// <summary>
/// Makes plans for changes, from the present state of the domain. It changes nothing: <see cref="GroupPolicyClient.ApplyAsync"/>
/// does. What it does not do is a <see cref="GroupPolicyException"/> with <see cref="GroupPolicyError.Refused"/>.
/// </summary>
public sealed class GroupPolicyPlanner
{
    private readonly GroupPolicyClient _client;

    internal GroupPolicyPlanner(GroupPolicyClient client)
    {
        _client = client;
    }

    /// <summary>
    /// Allows changes of "Default Domain Policy" and "Default Domain Controllers Policy". They can never be deleted.
    /// </summary>
    public bool AllowDefaultPolicies { get; init; }

    /// <summary>
    /// A new policy, without settings, links, or limits on whom it is for. Gives its identifier too.
    /// </summary>
    public (Guid Id, PolicyPlan Plan) Create(string name)
    {
        var id = Guid.NewGuid();
        return (id, PolicyPlan.Create(_client.PolicyName(id), _client.Controller.Domain, id, name));
    }

    /// <summary>The settings of a policy, to change. <see cref="PolicyEdit.ToPlan"/> then has the plan.</summary>
    public async Task<PolicyEdit> EditAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var policy = await FindAsync(id, cancellationToken).ConfigureAwait(false);
        var files = await PolicyShare.ReadFolderAsync(_client.Tree, policy.Folder, cancellationToken).ConfigureAwait(false);
        return new PolicyEdit(policy.Name, policy.Folder, policy.Attributes, files);
    }

    /// <summary>
    /// A new policy from a backup, with another identifier. It gets no links: see <see cref="PolicyBackup.Links"/>. Gives its
    /// identifier too.
    /// </summary>
    /// <param name="name">Null for that of the backup.</param>
    /// <exception cref="ArgumentException">The map cannot be used.</exception>
    public async Task<(Guid Id, PolicyPlan Plan)> RestoreAsync(
        PolicyBackup backup,
        string? name = null,
        PolicyRestoreOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var id = Guid.NewGuid();
        options = await WithDomainAsync(options, cancellationToken).ConfigureAwait(false);
        return (id, PolicyRestore.Create(backup, _client.PolicyName(id), _client.Controller.Domain, id, name, options));
    }

    /// <summary>
    /// Puts a backup in place of all settings of a policy, which may be another one than that of the backup. Its name and its
    /// links stay.
    /// </summary>
    /// <exception cref="ArgumentException">The map cannot be used.</exception>
    public async Task<PolicyPlan> RestoreOverAsync(
        Guid id,
        PolicyBackup backup,
        PolicyRestoreOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options = await WithDomainAsync(options, cancellationToken).ConfigureAwait(false);
        var edit = await EditAsync(id, cancellationToken).ConfigureAwait(false);
        return edit.ToRestorePlan(backup, _client.Controller.Domain, options);
    }

    private async Task<PolicyRestoreOptions> WithDomainAsync(
        PolicyRestoreOptions? options, CancellationToken cancellationToken)
    {
        options ??= new PolicyRestoreOptions();
        if (options.DomainSid is not null)
        {
            return options;
        }

        var attributes = await _client.ReadAttributesAsync(_client.DomainName, cancellationToken).ConfigureAwait(false) ?? [];
        var sid = attributes
            .FirstOrDefault(item => item.Name.Equals("objectSid", StringComparison.OrdinalIgnoreCase)).Value;
        return sid is null ? options : options with { DomainSid = Sid.FromBytes(sid) };
    }

    public async Task<PolicyPlan> RenameAsync(Guid id, string name, CancellationToken cancellationToken = default)
    {
        var policy = await FindAsync(id, cancellationToken).ConfigureAwait(false);
        return PolicyPlan.Rename(policy.Name, policy.Attributes, name);
    }

    /// <summary>Disables or enables the settings of the computer or those of the user.</summary>
    public async Task<PolicyPlan> SetDisabledAsync(
        Guid id, PolicySides side, bool isDisabled, CancellationToken cancellationToken = default)
    {
        var policy = await FindAsync(id, cancellationToken).ConfigureAwait(false);
        return PolicyPlan.SetDisabled(policy.Name, policy.Attributes, side, isDisabled);
    }

    /// <summary>
    /// Security filtering and delegation: what one account may do with a policy, and whether it gets it.
    /// <see cref="PermissionLevel.None"/> takes everything from the account.
    /// </summary>
    public async Task<PolicyPlan> SetPermissionAsync(
        Guid id, Sid account, PermissionLevel level, bool applies, CancellationToken cancellationToken = default)
    {
        var policy = await FindAsync(id, cancellationToken).ConfigureAwait(false);
        return PolicyPlan.SetPermission(policy.Name, policy.Folder, policy.Attributes, account, level, applies);
    }

    /// <summary>
    /// Deletes a policy, with its links in this domain and in the sites. Links in other domains stay.
    /// </summary>
    public async Task<PolicyPlan> DeleteAsync(Guid id, CancellationToken cancellationToken = default)
    {
        if (DefaultPolicies.Contains(id))
        {
            throw Refused($"{id:B} is a default policy of the domain, and is never deleted.");
        }

        var policy = await FindAsync(id, cancellationToken).ConfigureAwait(false);
        var unlinked = new List<PolicyPlan>();
        foreach (var scope in await _client.ListLinksAsync(cancellationToken).ConfigureAwait(false))
        {
            if (scope.Links.Find(policy.Name) is not null)
            {
                unlinked.Add(await ChangeLinksAsync(
                    scope.DistinguishedName, links => links.Remove(policy.Name), cancellationToken).ConfigureAwait(false));
            }
        }

        return PolicyPlan.Delete(policy.Name, policy.Folder, unlinked);
    }

    /// <summary>
    /// Changes the links of a site, a domain or an organizational unit, in any way that <see cref="GpoLinks"/> can.
    /// </summary>
    public async Task<PolicyPlan> ChangeLinksAsync(
        string container, Action<GpoLinks> change, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(change);
        var scope = await _client.GetLinksAsync(container, cancellationToken).ConfigureAwait(false);
        var links = new GpoLinks();
        links.Links.AddRange(scope.Links.Links);
        change(links);

        // Without the link that works, a default policy does nothing.
        foreach (var id in (Guid[])[DefaultPolicies.Domain, DefaultPolicies.DomainControllers])
        {
            var name = _client.PolicyName(id);
            if (Works(scope.Links, name) && !Works(links, name))
            {
                Check(id);
            }
        }

        var attributes = await _client.ReadAttributesAsync(scope.DistinguishedName, cancellationToken).ConfigureAwait(false);
        return PolicyPlan.SetLinks(scope.DistinguishedName, attributes ?? [], links);

        static bool Works(GpoLinks links, string name) =>
            links.Links.Exists(link => !link.IsDisabled && DistinguishedName.AreSame(link.Gpo, name));
    }

    /// <summary>
    /// Links a policy with this order: 1 is the strongest, and one that is too large the weakest.
    /// </summary>
    public async Task<PolicyPlan> LinkAsync(
        string container, Guid id, int order, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(order, 1);
        var name = _client.PolicyName(id);
        if (await _client.FindContainerAsync(name, cancellationToken).ConfigureAwait(false) is null)
        {
            throw GroupPolicyClient.NoPolicy(id);
        }

        var scope = await _client.GetLinksAsync(container, cancellationToken).ConfigureAwait(false);
        return scope.Links.Find(name) is null
            ? await ChangeLinksAsync(container, links => links.Insert(order, new GpoLink(name)), cancellationToken)
                .ConfigureAwait(false)
            : throw Refused($"{container} has a link to {id:B} already.");
    }

    public Task<PolicyPlan> UnlinkAsync(string container, Guid id, CancellationToken cancellationToken = default) =>
        ChangeLinkAsync(container, id, (links, link) => links.Remove(link.Gpo), cancellationToken);

    /// <summary>Moves a link to another order.</summary>
    public Task<PolicyPlan> MoveLinkAsync(
        string container, Guid id, int order, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(order, 1);
        return ChangeLinkAsync(
            container,
            id,
            (links, link) =>
            {
                links.Remove(link.Gpo);
                links.Insert(order, link);
            },
            cancellationToken);
    }

    public Task<PolicyPlan> SetLinkEnforcedAsync(
        string container, Guid id, bool isEnforced, CancellationToken cancellationToken = default) =>
        ChangeLinkAsync(
            container,
            id,
            (links, link) => links.Links[links.Links.LastIndexOf(link)] = link with { IsEnforced = isEnforced },
            cancellationToken);

    public Task<PolicyPlan> SetLinkDisabledAsync(
        string container, Guid id, bool isDisabled, CancellationToken cancellationToken = default) =>
        ChangeLinkAsync(
            container,
            id,
            (links, link) => links.Links[links.Links.LastIndexOf(link)] = link with { IsDisabled = isDisabled },
            cancellationToken);

    /// <summary>
    /// Whether a domain or an organizational unit blocks the policies from above that are not enforced.
    /// </summary>
    public async Task<PolicyPlan> SetBlocksInheritanceAsync(
        string container, bool blocks, CancellationToken cancellationToken = default)
    {
        var scope = await _client.GetLinksAsync(container, cancellationToken).ConfigureAwait(false);
        if (scope.Kind == ScopeKind.Site)
        {
            throw Refused("Nothing is above a site.");
        }

        var attributes = await _client.ReadAttributesAsync(scope.DistinguishedName, cancellationToken).ConfigureAwait(false);
        return PolicyPlan.SetBlocksInheritance(scope.DistinguishedName, attributes ?? [], scope.Options, blocks);
    }

    /// <summary>
    /// Ends what was interrupted, or takes it back. See the warnings of the plan. It is empty when there is nothing to repair any
    /// more.
    /// </summary>
    public async Task<PolicyPlan> RepairAsync(PolicyProblem problem, CancellationToken cancellationToken = default)
    {
        switch (problem)
        {
            case PolicyProblem.Apart(var id, _):
                return (await EditAsync(id, cancellationToken).ConfigureAwait(false)).ToRepairPlan();

            case PolicyProblem.OtherPermissions(var id):
                {
                    var policy = await FindAsync(id, cancellationToken).ConfigureAwait(false);
                    var security = await _client.ReadSecurityAsync(policy.Name, cancellationToken).ConfigureAwait(false);
                    var folder = await PolicyShare.ReadSecurityAsync(_client.Tree, policy.Folder, cancellationToken)
                        .ConfigureAwait(false);
                    return SysvolPermissions.AreInStep(security, folder)
                        ? PolicyPlan.Empty
                        : new PolicyPlan([new PolicyStep.SecureFolder(policy.Folder, policy.Name)], []);
                }

            case PolicyProblem.NoFiles(var id):
                return await RestoreFolderAsync(id, cancellationToken).ConfigureAwait(false);

            case PolicyProblem.NotReadable(var id, _):
                return await RestoreFolderAsync(id, cancellationToken).ConfigureAwait(false);

            case PolicyProblem.NoPolicy(var id):
                if (DefaultPolicies.Contains(id))
                {
                    throw Refused($"{id:B} is a default policy of the domain.");
                }

                return await _client.ReadAttributesAsync(_client.PolicyName(id), cancellationToken).ConfigureAwait(false) is null
                    ? new PolicyPlan(
                        [new PolicyStep.DeleteFolder(GpoPath.Create(_client.Controller.Domain, id).Folder)],
                        [new PolicyWarning.MayBeOnItsWay()])
                    : PolicyPlan.Empty;

            case PolicyProblem.DeadLink(var container, var gpo):
                {
                    if (await _client.ReadAttributesAsync(gpo, cancellationToken).ConfigureAwait(false) is not null)
                    {
                        return PolicyPlan.Empty;
                    }

                    var plan = await ChangeLinksAsync(container, links => links.Remove(gpo), cancellationToken)
                        .ConfigureAwait(false);
                    return plan with { Warnings = [new PolicyWarning.MayBeOnItsWay()] };
                }

            default:
                throw new ArgumentNullException(nameof(problem));
        }
    }

    private static GroupPolicyException Refused(string reason) => new(GroupPolicyError.Refused, reason);

    private void Check(Guid id)
    {
        if (DefaultPolicies.Contains(id) && !AllowDefaultPolicies)
        {
            throw Refused($"{id:B} is a default policy of the domain.");
        }
    }

    /// <summary>The object of a policy that may be changed, with all its attributes, and its folder.</summary>
    private async Task<(string Name, string Folder, IReadOnlyList<(string Name, byte[] Value)> Attributes)> FindAsync(
        Guid id, CancellationToken cancellationToken)
    {
        Check(id);
        var name = _client.PolicyName(id);
        var attributes = await _client.ReadAttributesAsync(name, cancellationToken).ConfigureAwait(false)
            ?? throw GroupPolicyClient.NoPolicy(id);
        var folder = _client.Folder(GroupPolicyContainer.FromAttributes(name, attributes)) ?? throw GroupPolicyClient.Elsewhere();
        return (name, folder, attributes);
    }

    private async Task<PolicyPlan> ChangeLinkAsync(
        string container, Guid id, Action<GpoLinks, GpoLink> change, CancellationToken cancellationToken)
    {
        var name = _client.PolicyName(id);
        return await ChangeLinksAsync(
            container,
            links => change(links, links.Find(name)
                ?? throw new GroupPolicyException(GroupPolicyError.NotFound, $"{container} has no link to {id:B}.")),
            cancellationToken).ConfigureAwait(false);
    }

    private async Task<PolicyPlan> RestoreFolderAsync(Guid id, CancellationToken cancellationToken)
    {
        var policy = await FindAsync(id, cancellationToken).ConfigureAwait(false);
        var path = $@"{policy.Folder}\{GpoFiles.GptIni}";
        if (await _client.Tree.ExistsAsync(path, cancellationToken).ConfigureAwait(false))
        {
            try
            {
                GptIni.Parse(await PolicyShare.ReadFileAsync(_client.Tree, path, FileText.MaxFile, cancellationToken)
                    .ConfigureAwait(false));
                return PolicyPlan.Empty;
            }
            catch (WireFormatException)
            {
                // That is the problem.
            }
        }

        var items = await PolicyShare.ListAsync(_client.Tree, policy.Folder, cancellationToken).ConfigureAwait(false);
        var hasFiles = items.Any(item =>
            !item.IsFolder && !item.Path.Equals(path, StringComparison.OrdinalIgnoreCase));
        return PolicyPlan.RestoreFolder(policy.Name, policy.Folder, policy.Attributes, hasFiles);
    }
}
