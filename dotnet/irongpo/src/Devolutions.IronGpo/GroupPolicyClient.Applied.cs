using Devolutions.IronGpo.Pdu;
using Devolutions.IronSmb.Connector;

namespace Devolutions.IronGpo;

public sealed partial class GroupPolicyClient
{
    /// <summary>An account by its distinguished name or <c>sAMAccountName</c>.</summary>
    /// <exception cref="GroupPolicyException">There is no such account.</exception>
    public async Task<PolicyAccount> GetAccountAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        var account = await _directory.FindAccountAsync(name, cancellationToken).ConfigureAwait(false);
        var entry = await _directory.FindAsync(account, null, ["objectSid", "tokenGroups"], false, cancellationToken)
            .ConfigureAwait(false);
        var sids = new HashSet<Sid>(
            from attribute in (string[])["objectSid", "tokenGroups"]
            from value in entry?.Attribute(attribute)?.Values ?? []
            select Sid.FromBytes(value));
        if (entry is null || sids.Count == 0)
        {
            throw new GroupPolicyException(GroupPolicyError.NotFound, $"The directory has no account '{name}'.");
        }

        sids.Add(Sid.Parse("S-1-1-0"));
        sids.Add(Sid.Parse("S-1-5-11"));
        return new PolicyAccount(entry.ObjectName, sids);
    }

    /// <summary>
    /// The policies that apply to a computer, by its distinguished name or <c>sAMAccountName</c> (<c>PC1$</c>).
    /// </summary>
    /// <param name="computer">The computer.</param>
    /// <param name="site">
    /// Its site. Without it, the links of sites are left out: see <see cref="FindSiteAsync"/>.
    /// </param>
    /// <param name="cancellationToken">Gives up.</param>
    public async Task<ResultingPolicies> GetComputerPoliciesAsync(
        string computer, string? site = null, CancellationToken cancellationToken = default)
    {
        var account = await GetAccountAsync(computer, cancellationToken).ConfigureAwait(false);
        var list = await ListForComputerAsync(account, site, cancellationToken).ConfigureAwait(false);
        return new ResultingPolicies([list], await FindLoopbackAsync(list, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// The policies that apply to a user, by its distinguished name or <c>sAMAccountName</c>.
    /// </summary>
    /// <exception cref="ArgumentException">There is loopback processing, and no computer.</exception>
    public async Task<ResultingPolicies> GetUserPoliciesAsync(
        string user, UserPolicyOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new UserPolicyOptions();
        if (options.Computer is null && options.Loopback is LoopbackMode.Merge or LoopbackMode.Replace)
        {
            throw new ArgumentException("Loopback processing needs a computer.", nameof(options));
        }

        var account = await GetAccountAsync(user, cancellationToken).ConfigureAwait(false);
        var computer = options.Computer is null
            ? null
            : await GetAccountAsync(options.Computer, cancellationToken).ConfigureAwait(false);
        var loopback = new LoopbackSetting(options.Loopback ?? LoopbackMode.Off);
        if (computer is not null && options.Loopback is null)
        {
            var list = await ListForComputerAsync(computer, options.Site, cancellationToken).ConfigureAwait(false);
            loopback = await FindLoopbackAsync(list, cancellationToken).ConfigureAwait(false);
        }

        var target = new PolicyTarget(PolicySides.User, account.Sids, computer?.Sids);
        var lists = new List<PolicyList>();
        if (computer is not null && loopback.Mode != LoopbackMode.Off)
        {
            lists.Add(await ListAsync(computer.DistinguishedName, options.Site, target, cancellationToken)
                .ConfigureAwait(false));
        }

        if (loopback.Mode != LoopbackMode.Replace)
        {
            lists.Add(await ListAsync(account.DistinguishedName, options.Site, target, cancellationToken)
                .ConfigureAwait(false));
        }

        return new ResultingPolicies(lists, loopback);
    }

    private Task<PolicyList> ListForComputerAsync(
        PolicyAccount computer, string? site, CancellationToken cancellationToken) => ListAsync(
        computer.DistinguishedName, site, new PolicyTarget(PolicySides.Machine, computer.Sids), cancellationToken);

    private async Task<PolicyList> ListAsync(
        string name, string? site, PolicyTarget target, CancellationToken cancellationToken)
    {
        var names = AppliedPolicies.ScopesOf(name).ToList();
        if (site is not null)
        {
            names.Add((ScopeKind.Site, _directory.SiteName(site)));
        }

        var scopes = new List<PolicyScope>();
        foreach (var (kind, scope) in names)
        {
            scopes.Add(await GetLinksAsync(scope, cancellationToken).ConfigureAwait(false) with { Kind = kind });
        }

        var wanted = new List<string>();
        foreach (var link in scopes.SelectMany(scope => scope.Links.Links).Where(link => !link.IsDisabled))
        {
            if (!wanted.Exists(known => DistinguishedName.AreSame(known, link.Gpo)))
            {
                wanted.Add(link.Gpo);
            }
        }

        var containers = new List<GroupPolicyContainer>();
        foreach (var gpo in wanted)
        {
            if (await FindContainerAsync(gpo, cancellationToken).ConfigureAwait(false) is { } container)
            {
                containers.Add(container);
            }
        }

        var policies = await WithSysvolAsync(containers, cancellationToken).ConfigureAwait(false);
        var applied = AppliedPolicies.Find(
            scopes, policies.Select(policy => new GroupPolicy(policy.Container, policy.Versions?.Sysvol)), target);
        return new PolicyList(scopes, policies, applied);
    }

    /// <summary>
    /// What the policies of a computer say about loopback processing: the strongest that says anything counts.
    /// </summary>
    private async Task<LoopbackSetting> FindLoopbackAsync(PolicyList list, CancellationToken cancellationToken)
    {
        var isUncertain = false;
        foreach (var applied in list.Applied.Policies)
        {
            if (applied.Outcome.Denial is not null || applied.Gpo is null || Folder(applied.Gpo.Container) is not { } folder)
            {
                continue;
            }

            RegistryPolicy settings;
            try
            {
                var path = $@"{folder}\{PolicyFiles.Path(PolicySides.Machine, GpoFiles.RegistryPolicy)}";
                var data = await PolicyShare.ReadFileAsync(_tree, path, FileText.MaxFile, cancellationToken)
                    .ConfigureAwait(false);
                settings = RegistryPolicy.Parse(data);
            }
            catch (SmbStatusException e) when (e.IsNotFound)
            {
                continue;
            }

            if (settings.Loopback is not { } mode)
            {
                continue;
            }

            if (applied.Outcome.Applies)
            {
                return new LoopbackSetting(mode, applied.GpoName, isUncertain);
            }

            isUncertain = true;
        }

        return new LoopbackSetting(LoopbackMode.Off, IsUncertain: isUncertain);
    }
}
