using Devolutions.IronGpo.Pdu;
using Devolutions.IronLdap.Pdu;

using Xunit;

using static Devolutions.IronGpo.Tests.TestDomain;

using DistinguishedName = Devolutions.IronGpo.Pdu.DistinguishedName;

namespace Devolutions.IronGpo.Tests;

/// <summary>
/// Changes of policies on the test servers of ironldap and ironsmb, and their interruption at every step.
/// </summary>
public class ChangeTests
{
    private const string Staff = $"OU=Staff,{Base}";

    [Fact]
    public async Task CreateChangeAndDelete()
    {
        using var domain = new TestDomain { IsWritable = true };
        await using var client = await domain.ConnectAsync();
        await SecureAsync(client);
        Assert.Throws<ArgumentException>(() => client.Plan.Create(" "));
        var (id, plan) = client.Plan.Create("Ünique policy");
        plan = WithDefaultPermissions(plan);
        await client.ApplyAsync(plan);
        var policy = await client.GetPolicyAsync(id);
        Assert.Equal(("Ünique policy", 2u), (policy.Container.DisplayName, policy.Container.FunctionalityVersion));
        Assert.Equal(PolicySides.None, policy.Versions?.Apart);
        Assert.Equal(["Machine", "User"], (await client.ReadFilesAsync(policy.Container)).Folders);

        // The same plan again meets the object that it made.
        await FailsAsync(GroupPolicyError.Changed, () => client.ApplyAsync(plan));

        var edit = await client.Plan.EditAsync(id);
        Assert.Empty(edit.ToPlan().Steps);
        edit.SetRegistry(PolicySides.Machine, Setting("One"));
        var scripts = new PolicyScripts();
        scripts.Set(ScriptEvent.Logon, [new PolicyScript("hello.cmd")]);
        edit.SetScripts(PolicySides.User, scripts);
        edit.SetFile(@"User\Scripts\Logon\hello.cmd", "echo"u8.ToArray());
        Assert.Throws<ArgumentException>(() => edit.SetFile("gpt.ini", null));
        Assert.Throws<ArgumentException>(() => edit.SetFile(@"User\..\x", null));
        plan = edit.ToPlan();
        var text = plan.ToString();
        Assert.StartsWith("directory: change CN={", text, StringComparison.Ordinal);
        Assert.Contains("versionNumber from \"0\" to \"65537\"", text, StringComparison.Ordinal);
        Assert.Contains(@"SYSVOL: create the folder example.com\Policies\", text, StringComparison.Ordinal);
        Assert.Contains(@"\gpt.ini, ", text.Split('\n')[^2], StringComparison.Ordinal);
        await client.ApplyAsync(plan);

        policy = await client.GetPolicyAsync(id);
        Assert.Equal(new GpoVersions(new(1, 1), new(1, 1)), policy.Versions);
        Assert.True(policy.Container.MachineExtensions.Contains(ExtensionIds.Registry));
        Assert.True(policy.Container.UserExtensions.Contains(ExtensionIds.Scripts));
        var files = await client.ReadFilesAsync(policy.Container);
        Assert.Equal(Setting("One").ToBytes(), files.Registry(PolicySides.Machine)?.ToBytes());
        Assert.Equal("echo"u8.ToArray(), files[@"User\Scripts\Logon\hello.cmd"]);

        // One side only, and then without settings.
        edit = await client.Plan.EditAsync(id);
        edit.SetRegistry(PolicySides.Machine, new RegistryPolicy());
        await client.ApplyAsync(edit.ToPlan());
        policy = await client.GetPolicyAsync(id);
        Assert.Equal(new GpoVersion(2, 1), policy.Container.Version);
        Assert.Empty(policy.Container.MachineExtensions.List);
        Assert.Null((await client.ReadFilesAsync(policy.Container)).Registry(PolicySides.Machine));

        await client.ApplyAsync(await client.Plan.RenameAsync(id, "Other"));
        await client.ApplyAsync(await client.Plan.SetDisabledAsync(id, PolicySides.User, true));
        policy = await client.GetPolicyAsync(id);
        Assert.Equal(("Other", new GpoVersion(2, 1)), (policy.Container.DisplayName, policy.Container.Version));
        Assert.Equal(GpoFlags.UserDisabled, policy.Container.Flags);

        foreach (var container in (string[])[Base, Staff])
        {
            await client.ApplyAsync(await client.Plan.LinkAsync(container, id, 1));
        }

        plan = await client.Plan.DeleteAsync(id);
        Assert.Equal(4, plan.Steps.Count);
        await client.ApplyAsync(plan);
        var gone = await Assert.ThrowsAsync<GroupPolicyException>(() => client.GetPolicyAsync(id));
        Assert.Equal(GroupPolicyError.NotFound, gone.Error);
        Assert.Empty(await FindProblemsAsync(client));
        Assert.Equal(2, (await client.GetLinksAsync(Staff)).Links.Links.Count);
    }

    [Fact]
    public async Task Links()
    {
        using var domain = new TestDomain { IsWritable = true };
        await using var client = await domain.ConnectAsync();
        var plan = client.Plan;
        await IsAsync((3, 1), (2, 0));
        await client.ApplyAsync(await plan.LinkAsync(Staff, Id(4), 2));
        await IsAsync((3, 1), (4, 0), (2, 0));
        await client.ApplyAsync(await plan.MoveLinkAsync(Staff, Id(2), 1));
        await client.ApplyAsync(await plan.SetLinkEnforcedAsync(Staff, Id(2), true));
        await client.ApplyAsync(await plan.SetLinkDisabledAsync(Staff, Id(3), false));
        await IsAsync((2, 2), (3, 0), (4, 0));
        await RefusesAsync(GroupPolicyError.Refused, () => plan.LinkAsync(Staff, Id(4), 1));
        await RefusesAsync(GroupPolicyError.NotFound, () => plan.LinkAsync(Staff, Id(50), 1));
        await RefusesAsync(GroupPolicyError.NotFound, () => plan.UnlinkAsync(Staff, Id(5)));

        // Two plans from the same state: the second one is refused.
        var (one, two) = (await plan.UnlinkAsync(Staff, Id(2)), await plan.UnlinkAsync(Staff, Id(3)));
        await client.ApplyAsync(one);
        await FailsAsync(GroupPolicyError.Changed, () => client.ApplyAsync(two));
        await client.ApplyAsync(await plan.UnlinkAsync(Staff, Id(3)));
        await client.ApplyAsync(await plan.UnlinkAsync(Staff, Id(4)));
        await IsAsync();

        // The attribute is gone, and the one with a space can get a link.
        await client.ApplyAsync(await plan.LinkAsync(Staff, Id(4), 1));
        await client.ApplyAsync(await plan.LinkAsync($"OU=Empty,{Base}", Id(4), 9));

        await client.ApplyAsync(await plan.SetBlocksInheritanceAsync(Staff, true));
        Assert.True(GpoLinks.BlocksInheritance((await client.GetLinksAsync(Staff)).Options));
        Assert.Empty((await plan.SetBlocksInheritanceAsync(Staff, true)).Steps);
        await client.ApplyAsync(await plan.SetBlocksInheritanceAsync(Staff, false));
        Assert.False(GpoLinks.BlocksInheritance((await client.GetLinksAsync(Staff)).Options));
        var site = (await client.GetSiteLinksAsync("HQ")).DistinguishedName;
        await RefusesAsync(GroupPolicyError.Refused, () => plan.SetBlocksInheritanceAsync(site, true));

        async Task IsAsync(params (int Number, uint Options)[] wanted) => Assert.Equal(
            wanted.Select(item => ((Guid?)Id(item.Number), item.Options)),
            (await client.GetLinksAsync(Staff)).Links.ByOrder().Select(item => (item.Link.GpoId, item.Link.Options)));
    }

    [Fact]
    public async Task Permissions()
    {
        using var domain = new TestDomain { IsWritable = true };
        await using var client = await domain.ConnectAsync();
        var (users, group) = (Sid.Parse("S-1-5-11"), Sid.Parse("S-1-5-21-1-2-3-1200"));
        Assert.Equal((PermissionLevel.Read, true), await LevelAsync(users));
        var plan = await client.Plan.SetPermissionAsync(Id(1), group, PermissionLevel.Read, true);
        Assert.Empty(plan.Warnings);
        await client.ApplyAsync(plan);
        Assert.Equal((PermissionLevel.Read, true), await LevelAsync(group));

        // Without "Authenticated Users", computers cannot read the policy.
        var without = await client.Plan.SetPermissionAsync(Id(1), users, PermissionLevel.None, false);
        Assert.Equal([new PolicyWarning.NotReadableByComputers()], without.Warnings);
        plan = await client.Plan.SetPermissionAsync(Id(1), users, PermissionLevel.Read, false);
        Assert.Empty(plan.Warnings);
        await client.ApplyAsync(plan);
        Assert.Equal((PermissionLevel.Read, false), await LevelAsync(users));
        await FailsAsync(GroupPolicyError.Changed, () => client.ApplyAsync(without));
        await Assert.ThrowsAsync<ArgumentException>(
            () => client.Plan.SetPermissionAsync(Id(1), users, PermissionLevel.None, true));

        async Task<(PermissionLevel, bool)> LevelAsync(Sid sid)
        {
            var account = (await client.GetPolicyAsync(Id(1))).Permissions!.Accounts.Single(item => item.Sid == sid);
            return (account.Level, account.Applies);
        }
    }

    [Fact]
    public async Task TheDefaultPolicies()
    {
        using var domain = new TestDomain { IsWritable = true };
        var id = DefaultPolicies.Domain;
        var name = $"CN={id.ToString("B").ToUpperInvariant()},CN=Policies,CN=System,{Base}";
        var unit = $"OU=Default,{Base}";
        domain.Put(
            name,
            new("objectClass", "groupPolicyContainer"),
            new("displayName", "Default Domain Policy"),
            new("gPCFileSysPath", $@"\\example.com\sysvol\example.com\Policies\{id:B}"),
            new("versionNumber", "1"),
            new("nTSecurityDescriptor", [Descriptor(11)]));
        domain.Put(unit, new("objectClass", "organizationalUnit"), new("gPLink", $"[LDAP://{name};0]"));
        await using var client = await domain.ConnectAsync();
        var plan = client.Plan;
        await RefusesAsync(GroupPolicyError.Refused, () => plan.DeleteAsync(id));
        await RefusesAsync(GroupPolicyError.Refused, () => client.PlanWithDefaultPolicies.DeleteAsync(id));
        await RefusesAsync(GroupPolicyError.Refused, () => plan.RenameAsync(id, "x"));
        await RefusesAsync(GroupPolicyError.Refused, () => plan.EditAsync(id));
        await RefusesAsync(GroupPolicyError.Refused, () => plan.UnlinkAsync(unit, id));
        await RefusesAsync(GroupPolicyError.Refused, () => plan.SetLinkDisabledAsync(unit, id, true));
        await RefusesAsync(
            GroupPolicyError.Refused, () => client.PlanWithDefaultPolicies.RepairAsync(new PolicyProblem.NoPolicy(id)));
        await client.ApplyAsync(await client.PlanWithDefaultPolicies.RenameAsync(id, "x"));
        await client.ApplyAsync(await client.PlanWithDefaultPolicies.UnlinkAsync(unit, id));
    }

    /// <summary>Stops each kind of change after every step, and both goes on with the plan and repairs without it.</summary>
    [Fact]
    public async Task Interruptions()
    {
        using var domain = new TestDomain { IsWritable = true };
        await using var client = await domain.ConnectAsync();
        Assert.Contains(new PolicyProblem.OtherPermissions(Id(1)), await FindProblemsAsync(client));
        await SecureAsync(client);
        Assert.Empty(await FindProblemsAsync(client));

        // Creation.
        var count = client.Plan.Create("x").Plan.Steps.Count;
        for (var stop = 1; stop < count; stop++)
        {
            var (id, plan) = client.Plan.Create("Half");
            plan = WithDefaultPermissions(plan);
            await client.ApplyAsync(First(plan, stop));
            Assert.IsType<SysvolState.Missing>((await client.GetPolicyAsync(id)).Sysvol);
            Assert.Equal([new PolicyProblem.NoFiles(id)], await FindProblemsAsync(client));
            if (stop % 2 == 0)
            {
                // The step before may have been done without an answer.
                await client.ResumeAsync(plan, stop - 1);
            }
            else
            {
                var repair = await client.Plan.RepairAsync(new PolicyProblem.NoFiles(id));
                Assert.Equal([new PolicyWarning.MayBeOnItsWay()], repair.Warnings);
                await client.ApplyAsync(repair);
            }

            Assert.Empty(await FindProblemsAsync(client));
            Assert.Equal(default, (await client.GetPolicyAsync(id)).Container.Version);
        }

        // Settings.
        foreach (var (stop, resumes) in ((int, bool)[])[(1, true), (1, false), (2, true), (2, false)])
        {
            var edit = await client.Plan.EditAsync(Id(2));
            edit.SetRegistry(PolicySides.User, Setting($"{stop}{resumes}"));
            var plan = edit.ToPlan();
            Assert.Equal(3, plan.Steps.Count);
            await client.ApplyAsync(First(plan, stop));
            var problem = new PolicyProblem.Apart(Id(2), PolicySides.User);
            Assert.Equal([problem], await FindProblemsAsync(client));
            if (resumes)
            {
                await client.ResumeAsync(plan, stop - 1);
                var files = await client.ReadFilesAsync((await client.GetPolicyAsync(Id(2))).Container);
                Assert.Equal(edit.Files[@"User\registry.pol"], files[@"User\registry.pol"]);
            }
            else
            {
                await client.ApplyAsync(await client.Plan.RepairAsync(problem));
            }

            Assert.Empty(await FindProblemsAsync(client));
            Assert.Empty((await client.Plan.RepairAsync(problem)).Steps);
        }

        // Deletion: of the links and nothing else, and of the object and not the files.
        var deletion = await client.Plan.DeleteAsync(Id(2));
        await client.ApplyAsync(First(deletion, 1));
        Assert.Empty(await FindProblemsAsync(client));
        await client.ResumeAsync(First(deletion, 2), 1);
        Assert.Equal([new PolicyProblem.NoPolicy(Id(2))], await FindProblemsAsync(client));
        await client.ApplyAsync(await client.Plan.RepairAsync(new PolicyProblem.NoPolicy(Id(2))));
        Assert.Empty(await FindProblemsAsync(client));

        // Permissions.
        var permissions = await client.Plan.SetPermissionAsync(
            Id(3), Sid.Parse("S-1-5-21-1-2-3-1200"), PermissionLevel.Edit, false);
        await client.ApplyAsync(First(permissions, 1));
        Assert.Equal([new PolicyProblem.OtherPermissions(Id(3))], await FindProblemsAsync(client));
        await client.ApplyAsync(await client.Plan.RepairAsync(new PolicyProblem.OtherPermissions(Id(3))));
        Assert.Empty(await FindProblemsAsync(client));

        // The link of the fixture to a policy that is not there.
        var dead = Assert.Single(await client.FindProblemsAsync());
        await client.ApplyAsync(await client.Plan.RepairAsync(dead));
        Assert.Empty(await client.FindProblemsAsync());

        // An interruption by the caller says how far it came.
        var stopped = await Assert.ThrowsAsync<PolicyPlanInterruptedException>(
            () => client.ApplyAsync(permissions, new CancellationToken(true)));
        Assert.Equal(0, stopped.Done);
        Assert.IsAssignableFrom<OperationCanceledException>(stopped.InnerException);
    }

    [Fact]
    public async Task Restore()
    {
        using var domain = new TestDomain { IsWritable = true };
        await using var client = await domain.ConnectAsync();
        await SecureAsync(client);
        var backup = await client.BackUpAsync(Id(4));

        // A new one, which needs no permissions from the directory.
        var (id, plan) = await client.Plan.RestoreAsync(backup, "Copy");
        Assert.Empty(plan.Warnings);
        await client.ApplyAsync(plan);
        var copy = await client.BackUpAsync(id);
        Assert.Equal(("Copy", new GpoVersion(1, 0)), (copy.ToContainer().DisplayName, copy.ToContainer().Version));
        const string File = @"Machine\registry.pol";
        Assert.Equal(backup.Files[File], copy.Files[File]);

        // Over the same one, after changes, with an interruption at every step.
        for (var stop = 1; stop <= 6; stop++)
        {
            await client.ApplyAsync(await client.Plan.SetPermissionAsync(
                Id(4), Sid.Parse("S-1-5-21-1-2-3-1200"), PermissionLevel.Full, true));
            var edit = await client.Plan.EditAsync(Id(4));
            edit.SetRegistry(PolicySides.Machine, null);
            edit.SetRegistry(PolicySides.User, Setting("Other"));
            await client.ApplyAsync(edit.ToPlan());

            plan = await client.Plan.RestoreOverAsync(Id(4), backup);
            Assert.Equal(6, plan.Steps.Count);
            await client.ApplyAsync(First(plan, Math.Min(stop, 5)));
            Assert.NotEmpty(await FindProblemsAsync(client));
            await client.ResumeAsync(plan, stop - 1);
            Assert.Empty(await FindProblemsAsync(client));
            var now = await client.BackUpAsync(Id(4));
            Assert.Equal(backup.Files[File], now.Files[File]);
            Assert.Null(now.Files[@"User\registry.pol"]);
            Assert.True(PolicyPermissions.Parse(now.ToContainer().SecurityDescriptor)
                .IsSameAs(PolicyPermissions.Parse(backup.ToContainer().SecurityDescriptor)));
            Assert.Empty((await client.Plan.RestoreOverAsync(Id(4), backup)).Steps);
        }

        await RefusesAsync(
            GroupPolicyError.Refused, () => client.Plan.RestoreOverAsync(DefaultPolicies.Domain, backup));
    }

    /// <summary>
    /// A real directory adds an owner and what comes from above to the permissions that an object is made with.
    /// </summary>
    [Fact]
    public async Task ResumeAfterTheDirectoryCompletedThePermissions()
    {
        using var domain = new TestDomain { IsWritable = true };
        await using var client = await domain.ConnectAsync();
        await SecureAsync(client);
        var (id, plan) = await client.Plan.RestoreAsync(await client.BackUpAsync(Id(4)));
        var made = Assert.IsType<PolicyStep.AddObject>(plan.Steps[0]);
        var others = made.Attributes.Where(item => item.Name != "nTSecurityDescriptor").ToList();
        Assert.NotEqual(made.Attributes.Count, others.Count);
        await client.ApplyAsync(new PolicyPlan(
            [made with { Attributes = [.. others, ("nTSecurityDescriptor", Descriptor(11, 9))] }], []));
        await client.ResumeAsync(plan, 0);
        Assert.Equal(PolicySides.None, (await client.GetPolicyAsync(id)).Versions?.Apart);
    }

    [Fact]
    public async Task ResumeAfterSomebodyElseChangedThePolicy()
    {
        using var domain = new TestDomain { IsWritable = true };
        await using var client = await domain.ConnectAsync();
        await SecureAsync(client);
        var edit = await client.Plan.EditAsync(Id(2));
        edit.SetRegistry(PolicySides.User, Setting("Old"));
        var plan = edit.ToPlan();
        await client.ApplyAsync(First(plan, 1));
        edit = await client.Plan.EditAsync(Id(2));
        edit.SetRegistry(PolicySides.User, Setting("Newer"));
        await client.ApplyAsync(edit.ToPlan());

        await FailsAsync(GroupPolicyError.Changed, () => client.ResumeAsync(plan, 1), 1);
        var files = await client.ReadFilesAsync((await client.GetPolicyAsync(Id(2))).Container);
        Assert.Equal(Setting("Newer").ToBytes(), files.Registry(PolicySides.User)?.ToBytes());
        Assert.Empty(await FindProblemsAsync(client));
    }

    /// <summary>
    /// The permissions of the files are only looked at in the folder of the policy, which must be the last to get them.
    /// </summary>
    [Fact]
    public async Task PermissionsOfAPartOfTheFiles()
    {
        using var domain = new TestDomain { IsWritable = true };
        await using var client = await domain.ConnectAsync();
        await SecureAsync(client);

        // More folders in each other than are looked at, so that it stops in between.
        Directory.CreateDirectory(domain.PathOf(3, Path.Combine([.. Enumerable.Repeat("a", 40)])));
        var plan = await client.Plan.SetPermissionAsync(
            Id(3), Sid.Parse("S-1-5-21-1-2-3-1200"), PermissionLevel.Edit, false);
        var stopped = await Assert.ThrowsAsync<PolicyPlanInterruptedException>(() => client.ApplyAsync(plan));
        Assert.Equal(1, stopped.Done);
        Assert.Equal([new PolicyProblem.OtherPermissions(Id(3))], await FindProblemsAsync(client));
    }

    /// <summary>A comment on the policy is in its folder, but of no side.</summary>
    [Fact]
    public async Task RestoreAFileOfNoSide()
    {
        using var domain = new TestDomain { IsWritable = true };
        var comment = domain.PathOf(4, "GPO.cmt");
        await File.WriteAllTextAsync(comment, "Old");
        await using var client = await domain.ConnectAsync();
        await SecureAsync(client);
        var backup = await client.BackUpAsync(Id(4));
        await File.WriteAllTextAsync(comment, "New");
        var version = (await client.GetPolicyAsync(Id(4))).Container.Version;
        var plan = await client.Plan.RestoreOverAsync(Id(4), backup);
        Assert.EndsWith("GPO.cmt", Assert.IsType<PolicyStep.WriteFile>(Assert.Single(plan.Steps)).Path, StringComparison.Ordinal);
        await client.ApplyAsync(plan);
        Assert.Equal("Old", await File.ReadAllTextAsync(comment));
        Assert.Equal(version, (await client.GetPolicyAsync(Id(4))).Container.Version);
    }

    [Fact]
    public async Task FilesThatAreGone()
    {
        using var domain = new TestDomain { IsWritable = true };
        Directory.Delete(domain.PathOf(4, ""), true);

        // The connection was lost between making gpt.ini empty and writing it.
        await File.WriteAllBytesAsync(domain.PathOf(1, "gpt.ini"), []);
        await using var client = await domain.ConnectAsync();
        var problems = await client.FindProblemsAsync();
        Assert.Contains(new PolicyProblem.NoFiles(Id(4)), problems);
        var unreadable = Assert.Single(problems.OfType<PolicyProblem.NotReadable>());
        foreach (var (problem, warning) in ((PolicyProblem, PolicyWarning)[])
            [(new PolicyProblem.NoFiles(Id(4)), new PolicyWarning.SettingsLost()), (unreadable, new PolicyWarning.FilesMayBeOld())])
        {
            var repair = await client.Plan.RepairAsync(problem);
            Assert.Equal([new PolicyWarning.MayBeOnItsWay(), warning], repair.Warnings);
            await client.ApplyAsync(repair);
        }

        var policy = await client.GetPolicyAsync(Id(4));
        Assert.Equal(PolicySides.None, policy.Versions?.Apart);
        Assert.NotEqual(new GpoVersion(2, 7), policy.Container.Version);
        Assert.NotNull((await client.ReadFilesAsync((await client.GetPolicyAsync(Id(1))).Container)).Registry(PolicySides.Machine));
    }

    /// <summary>
    /// The directory of a real domain gives an object the permissions of its class. That of the tests does not.
    /// </summary>
    private static PolicyPlan WithDefaultPermissions(PolicyPlan plan)
    {
        var first = Assert.IsType<PolicyStep.AddObject>(plan.Steps[0]);
        first = first with { Attributes = [.. first.Attributes, ("nTSecurityDescriptor", Descriptor(11))] };
        return plan with { Steps = [first, .. plan.Steps.Skip(1)] };
    }

    /// <summary>The plan up to a step, as when the connection is lost there.</summary>
    private static PolicyPlan First(PolicyPlan plan, int steps) => new([.. plan.Steps.Take(steps)], []);

    private static RegistryPolicy Setting(string name)
    {
        var policy = new RegistryPolicy();
        policy.Put(RegistryEntry.Set(@"Software\Policies\Example", name, new RegistryValue.DWord(1)));
        return policy;
    }

    /// <summary>Gives the files of the fixture the permissions of their policies, as in a real domain.</summary>
    private static async Task SecureAsync(GroupPolicyClient client)
    {
        for (var number = 1; number <= 5; number++)
        {
            await client.ApplyAsync(await client.Plan.RepairAsync(new PolicyProblem.OtherPermissions(Id(number))));
        }
    }

    /// <summary>The fixture has a link to a policy that is not there.</summary>
    private static async Task<IEnumerable<PolicyProblem>> FindProblemsAsync(GroupPolicyClient client) =>
        (await client.FindProblemsAsync()).Where(problem => problem is not PolicyProblem.DeadLink(_, var gpo)
            || !DistinguishedName.AreSame(gpo, TestDomain.PolicyName(99)));

    private static async Task RefusesAsync(GroupPolicyError error, Func<Task> action) =>
        Assert.Equal(error, (await Assert.ThrowsAsync<GroupPolicyException>(action)).Error);

    private static async Task FailsAsync(GroupPolicyError error, Func<Task> action, int done = 0)
    {
        var stopped = await Assert.ThrowsAsync<PolicyPlanInterruptedException>(action);
        Assert.Equal(done, stopped.Done);
        Assert.Equal(error, Assert.IsType<GroupPolicyException>(stopped.InnerException).Error);
    }
}
