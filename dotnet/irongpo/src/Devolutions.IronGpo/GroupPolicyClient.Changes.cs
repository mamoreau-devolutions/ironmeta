using Devolutions.IronGpo.Pdu;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb;

using DistinguishedName = Devolutions.IronGpo.Pdu.DistinguishedName;

namespace Devolutions.IronGpo;

/// <summary>
/// A plan that stopped before its end. What is left to do can go on with <see cref="GroupPolicyClient.ResumeAsync"/>, also later
/// and from another connection. Without the plan, <see cref="GroupPolicyClient.FindProblemsAsync"/> finds what an interruption
/// left. The inner exception says why, such as a <see cref="GroupPolicyException"/> with
/// <see cref="GroupPolicyError.Changed"/>, or that it was cancelled.
/// </summary>
/// <param name="done">How many steps are done.</param>
/// <param name="reason">Why it stopped.</param>
public sealed class PolicyPlanInterruptedException(int done, Exception reason)
    : IOException($"Stopped after {done} steps: {reason.Message}", reason)
{
    /// <summary>
    /// How many steps are done. The next one may be done too, when the connection was lost.
    /// </summary>
    public int Done { get; } = done;
}

/// <content>Changes.</content>
public sealed partial class GroupPolicyClient
{
    private const string DescriptorName = "nTSecurityDescriptor";

    /// <summary>Plans for changes. The default policies of the domain are refused.</summary>
    public GroupPolicyPlanner Plan => new(this);

    internal SmbTree Tree => _tree;

    /// <summary>Plans for changes, also of the default policies of the domain, except to delete them.</summary>
    public GroupPolicyPlanner PlanWithDefaultPolicies => new(this) { AllowDefaultPolicies = true };

    /// <summary>
    /// Does what a plan says. When somebody else changed the policy since the plan was made, the first step is refused with
    /// <see cref="GroupPolicyError.Changed"/>, and nothing has happened.
    /// </summary>
    /// <exception cref="PolicyPlanInterruptedException">It stopped before its end.</exception>
    public Task ApplyAsync(PolicyPlan plan, CancellationToken cancellationToken = default) =>
        RunAsync(plan, 0, false, cancellationToken);

    /// <summary>
    /// Goes on with a plan that was interrupted. The step that may have been done is looked at first. Use the same domain
    /// controller. When somebody else changed the settings of the policy since then, this is refused with
    /// <see cref="GroupPolicyError.Changed"/>: the rest of the plan would put older files over theirs.
    /// </summary>
    /// <param name="plan">The whole plan.</param>
    /// <param name="done">How many steps are done: <see cref="PolicyPlanInterruptedException.Done"/>.</param>
    /// <param name="cancellationToken">Interrupts it again.</param>
    /// <exception cref="PolicyPlanInterruptedException">It stopped before its end.</exception>
    public async Task ResumeAsync(PolicyPlan plan, int done, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentOutOfRangeException.ThrowIfNegative(done);
        try
        {
            await CheckVersionAsync(plan, done, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            throw new PolicyPlanInterruptedException(done, e);
        }

        await RunAsync(plan, done, true, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Finds changes that were interrupted. All of them can also be on their way between domain controllers, or somebody may be at
    /// work: look again some time later before a <see cref="GroupPolicyPlanner.RepairAsync">repair</see>.
    /// </summary>
    public async Task<IReadOnlyList<PolicyProblem>> FindProblemsAsync(CancellationToken cancellationToken = default)
    {
        // The folders first: a policy that is made meanwhile is then no folder without a policy.
        var folders = new List<Guid>();
        var listing = _tree.ListAsync($@"{Controller.Domain}\Policies", cancellationToken: cancellationToken);
        await foreach (var entry in listing.ConfigureAwait(false))
        {
            if (entry.IsDirectory && Guid.TryParseExact(entry.FileName, "B", out var id))
            {
                folders.Add(id);
            }
        }

        var found = await ListPoliciesAsync(cancellationToken).ConfigureAwait(false);
        var problems = new List<PolicyProblem>();
        var known = found.Malformed.Select(item => item.DistinguishedName).ToList();
        foreach (var policy in found.Policies)
        {
            if (policy.Container.Id is not { } id)
            {
                continue;
            }

            known.Add(policy.Container.DistinguishedName);
            switch (policy.Sysvol)
            {
                case SysvolState.Missing:
                    problems.Add(new PolicyProblem.NoFiles(id));
                    break;
                case SysvolState.NotReadable(var error):
                    problems.Add(new PolicyProblem.NotReadable(id, error.Message));
                    break;
                case SysvolState.Found when policy.Versions is { Apart: not PolicySides.None and var sides }:
                    problems.Add(new PolicyProblem.Apart(id, sides));
                    break;
            }

            if (policy.Sysvol is SysvolState.Found
                && policy.Container.SecurityDescriptor is { } descriptor
                && Folder(policy.Container) is { } folder)
            {
                var security = await PolicyShare.ReadSecurityAsync(_tree, folder, cancellationToken).ConfigureAwait(false);
                if (!AreInStep(descriptor, security))
                {
                    problems.Add(new PolicyProblem.OtherPermissions(id));
                }
            }
        }

        problems.AddRange(folders.Where(id => !IsKnown(PolicyName(id))).Select(id => new PolicyProblem.NoPolicy(id)));
        foreach (var scope in await ListLinksAsync(cancellationToken).ConfigureAwait(false))
        {
            problems.AddRange(
                from link in scope.Links.Links
                where string.Equals(
                        DistinguishedName.DomainOf(link.Gpo), Controller.Domain, StringComparison.OrdinalIgnoreCase)
                    && !IsKnown(link.Gpo)
                select new PolicyProblem.DeadLink(scope.DistinguishedName, link.Gpo));
        }

        return problems;

        bool IsKnown(string name) => known.Exists(other => DistinguishedName.AreSame(other, name));

        static bool AreInStep(byte[] policy, byte[] folder)
        {
            try
            {
                return SysvolPermissions.AreInStep(policy, folder);
            }
            catch (WireFormatException)
            {
                // A list that cannot be compared is not known to be another one.
                return true;
            }
        }
    }

    /// <summary>All attributes of an object, one item for each value. Null when there is no such object.</summary>
    internal async Task<IReadOnlyList<(string Name, byte[] Value)>?> ReadAttributesAsync(
        string name, CancellationToken cancellationToken)
    {
        var entry = await _directory.FindAsync(name, null, ["*", DescriptorName], true, cancellationToken)
            .ConfigureAwait(false);
        return entry is null ? null : [.. PolicyDirectory.Values(entry)];
    }

    internal async Task<byte[]> ReadSecurityAsync(string name, CancellationToken cancellationToken)
    {
        var entry = await _directory.FindAsync(name, null, [DescriptorName], true, cancellationToken).ConfigureAwait(false);
        return entry?.Attribute(DescriptorName)?.Values.FirstOrDefault()
            ?? throw new GroupPolicyException(
                GroupPolicyError.NotFound, $"The directory does not show the permissions of {name}.");
    }

    private static bool IsSameSecurity(byte[] first, byte[] second)
    {
        try
        {
            return first.AsSpan().SequenceEqual(second)
                || PolicyPermissions.Parse(first).IsSameAs(PolicyPermissions.Parse(second));
        }
        catch (WireFormatException)
        {
            return false;
        }
    }

    /// <summary>Whether the policy still has the version that the first steps of a plan gave it.</summary>
    private async Task CheckVersionAsync(PolicyPlan plan, int done, CancellationToken cancellationToken)
    {
        const string VersionName = "versionNumber";

        var (name, version) = plan.Steps.Take(done).Select(Given).LastOrDefault(item => item.Version is not null);
        if (version is null)
        {
            return;
        }

        var now = await ReadAttributesAsync(name, cancellationToken).ConfigureAwait(false) ?? [];
        if (!now.Any(item => item.Name.Equals(VersionName, StringComparison.OrdinalIgnoreCase)
            && item.Value.AsSpan().SequenceEqual(version)))
        {
            throw Changed(name, null);
        }

        static (string Name, byte[]? Version) Given(PolicyStep step) => step switch
        {
            PolicyStep.AddObject(var name, var attributes) =>
                (name, attributes.FirstOrDefault(item => item.Name == VersionName).Value),
            PolicyStep.ModifyObject(var name, var changes) =>
                (name, changes.FirstOrDefault(change => change.Name == VersionName)?.To),
            _ => ("", null),
        };
    }

    private async Task RunAsync(PolicyPlan plan, int from, bool mayBeDone, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentOutOfRangeException.ThrowIfNegative(from);
        for (var done = from; done < plan.Steps.Count; done++)
        {
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!mayBeDone || !await IsDoneAsync(plan.Steps[done], cancellationToken).ConfigureAwait(false))
                {
                    await DoAsync(plan.Steps[done], cancellationToken).ConfigureAwait(false);
                }

                mayBeDone = false;
            }
            catch (Exception e)
            {
                throw new PolicyPlanInterruptedException(done, e);
            }
        }
    }

    /// <summary>Whether a step in the directory is done. The others can be done twice.</summary>
    private async Task<bool> IsDoneAsync(PolicyStep step, CancellationToken cancellationToken)
    {
        switch (step)
        {
            case PolicyStep.AddObject(var name, var attributes):
                var found = await ReadAttributesAsync(name, cancellationToken).ConfigureAwait(false);

                // The directory adds an owner and what comes from above to the permissions.
                return found is not null && attributes.Where(item => item.Name != DescriptorName).All(wanted => found.Any(item =>
                    item.Name.Equals(wanted.Name, StringComparison.OrdinalIgnoreCase)
                    && item.Value.AsSpan().SequenceEqual(wanted.Value)));

            case PolicyStep.ModifyObject(var name, var changes):
                var now = await ReadAttributesAsync(name, cancellationToken).ConfigureAwait(false) ?? [];
                return changes.All(change => change.To.AsSpan().SequenceEqual(
                    now.FirstOrDefault(item => item.Name.Equals(change.Name, StringComparison.OrdinalIgnoreCase)).Value));

            case PolicyStep.SetSecurity(var name, _, var to, _):
                return IsSameSecurity(await ReadSecurityAsync(name, cancellationToken).ConfigureAwait(false), to);

            default:
                return false;
        }
    }

    private async Task DoAsync(PolicyStep step, CancellationToken cancellationToken)
    {
        switch (step)
        {
            case PolicyStep.AddObject(var name, var attributes):
                var request = new AddRequest(
                    name, [.. attributes.Select(item => new PartialAttribute(item.Name, [item.Value]))]);
                await WriteAsync(name, Ldap.AddAsync(request, null, cancellationToken)).ConfigureAwait(false);
                break;

            case PolicyStep.ModifyObject(var name, var changes):
                await WriteAsync(name, Ldap.ModifyAsync(
                    new ModifyRequest(name, [.. changes.SelectMany(ToLdap)]), null, cancellationToken)).ConfigureAwait(false);
                break;

            case PolicyStep.SetSecurity(var name, var from, var to, _):
                if (!IsSameSecurity(await ReadSecurityAsync(name, cancellationToken).ConfigureAwait(false), from))
                {
                    throw Changed(name, null);
                }

                await Ldap.ModifyAsync(
                    new ModifyRequest(
                        name, [new Change(ModifyOperation.Replace, new PartialAttribute(DescriptorName, [to]))]),
                    [Control.Create(new SdFlags(SecurityInformation.Dacl), criticality: true)],
                    cancellationToken).ConfigureAwait(false);
                break;

            case PolicyStep.DeleteObject(var name):
                try
                {
                    await Ldap.DeleteAsync(name, [Control.Create(new TreeDelete(), criticality: true)], cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (LdapResultException e) when (e.ResultCode == ResultCode.NoSuchObject)
                {
                    // Done already.
                }

                break;

            case PolicyStep.CreateFolder(var path):
                await _tree.CreateDirectoriesAsync(path, cancellationToken).ConfigureAwait(false);
                break;

            case PolicyStep.SecureFolder(var path, var name):
                await SecureAsync(path, name, cancellationToken).ConfigureAwait(false);
                break;

            case PolicyStep.WriteFile(var path, var data):
                await PolicyShare.WriteFileAsync(_tree, path, data, cancellationToken).ConfigureAwait(false);
                break;

            case PolicyStep.DeleteFile(var path):
                await PolicyShare.UnlessMissingAsync(_tree.DeleteFileAsync(path, cancellationToken)).ConfigureAwait(false);
                break;

            case PolicyStep.DeleteFolder(var path):
                // What is below a folder comes after it.
                var items = await PolicyShare.ListAsync(_tree, path, cancellationToken).ConfigureAwait(false);
                foreach (var (item, isFolder) in items.Reverse().Append((path, true)))
                {
                    await PolicyShare.UnlessMissingAsync(isFolder
                        ? _tree.DeleteDirectoryAsync(item, cancellationToken)
                        : _tree.DeleteFileAsync(item, cancellationToken)).ConfigureAwait(false);
                }

                break;
        }

        static IEnumerable<Change> ToLdap(AttributeChange change)
        {
            if (change.From is { } from)
            {
                yield return new Change(ModifyOperation.Delete, new PartialAttribute(change.Name, [from]));
            }

            if (change.To is { } to)
            {
                yield return new Change(ModifyOperation.Add, new PartialAttribute(change.Name, [to]));
            }
        }
    }

    private static async Task WriteAsync(string name, Task request)
    {
        try
        {
            await request.ConfigureAwait(false);
        }
        catch (LdapResultException e) when (
            e.ResultCode == ResultCode.NoSuchAttribute
            || e.ResultCode == ResultCode.AttributeOrValueExists
            || e.ResultCode == ResultCode.NoSuchObject
            || e.ResultCode == ResultCode.EntryAlreadyExists)
        {
            // What the directory answers when an attribute is not what it was.
            throw Changed(name, e);
        }
    }

    private static GroupPolicyException Changed(string name, Exception? reason) =>
        new(GroupPolicyError.Changed, $"{name} was changed by somebody else.", reason);

    private async Task SecureAsync(string path, string name, CancellationToken cancellationToken)
    {
        var policy = await ReadSecurityAsync(name, cancellationToken).ConfigureAwait(false);
        var folder = SysvolPermissions.Create(policy, SysvolItem.Folder);
        var file = SysvolPermissions.Create(policy, SysvolItem.File);
        var root = SysvolPermissions.Create(policy, SysvolItem.Root);

        // The server does not pass the list on to what is there already. The folder itself is last: an interruption shows in it.
        foreach (var (item, isFolder) in await PolicyShare.ListAsync(_tree, path, cancellationToken).ConfigureAwait(false))
        {
            await PolicyShare.SetSecurityAsync(_tree, item, isFolder, isFolder ? folder : file, cancellationToken)
                .ConfigureAwait(false);
        }

        await PolicyShare.SetSecurityAsync(_tree, path, true, root, cancellationToken).ConfigureAwait(false);
    }
}
