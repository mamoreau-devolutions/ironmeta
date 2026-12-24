using System.Text;

using Devolutions.IronGpo.Pdu;

using Xunit;

using Item = Devolutions.IronGpo.Tests.DescriptorTests.Item;

namespace Devolutions.IronGpo.Tests;

/// <summary>Backups in another place.</summary>
public class RestoreTests
{
    private const string Old = "S-1-5-21-1-2-3";
    private const string New = "S-1-5-21-7-8-9";
    private const uint Read = 0x0002_0094;
    private const string Template = @"Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf";
    private const string Drives = @"Machine\Preferences\Drives\Drives.xml";

    private static readonly PolicyRestoreOptions s_options = new()
    {
        Accounts =
        [
            ("S-1-5-21-1-2-3-1200", "S-1-5-21-7-8-9-2200"),
            (@"old\bob", @"NEW\robert"),
            (@"OLD\Staff", "S-1-5-21-7-8-9-2300"),
        ],
        Paths = [(@"\\files\logs", @"\\nas\logs"), (@"\\files", @"\\nas2")],
        DomainSid = Sid.Parse(New),
    };

    [Fact]
    public void IntoAnotherDomain()
    {
        var plan = PolicyRestore.Create(Backup(), "CN=x", "new.example", Id(2), null, s_options);
        var made = Assert.IsType<PolicyStep.AddObject>(plan.Steps[0]).Attributes;
        Assert.Equal("Old", Text(Attribute("displayName")));
        Assert.Equal("65537", Text(Attribute("versionNumber")));
        Assert.Equal("1", Text(Attribute("flags")));
        Assert.NotNull(Attribute("gPCMachineExtensionNames"));
        Assert.Null(Attribute("gPCWQLFilter"));

        // The directory gives it an owner, and what comes from above.
        var permissions = PolicyPermissions.Parse(Attribute("nTSecurityDescriptor"));
        Assert.Null(permissions.Owner);
        Assert.Equal(
            [$"{New}-512", $"{New}-2200", $"{Old}-1201", "S-1-5-11"],
            permissions.Entries.Select(entry => entry.Sid.ToString()));

        var template = SecurityTemplate.Parse(Written(Template));
        Assert.Equal(
            ["*S-1-5-32-544", "*S-1-5-21-7-8-9-2200", @"NEW\robert", @"OLD\carol"],
            template.AccountsWithRight("SeBackupPrivilege"));
        Assert.Empty(template.AccountsWithRight("SeTcbPrivilege")!);
        Assert.Equal([@"NEW\robert"], template.MembersOf("*S-1-5-21-7-8-9-2200"));
        Assert.Equal(["*S-1-5-32-544"], template.GroupsOf("*S-1-5-21-7-8-9-2300"));
        Assert.Equal(
            "D:(A;;RP;;;S-1-5-21-7-8-9-512)(A;;RP;;;S-1-5-21-1-2-3-1201)",
            template.Objects(SecuritySections.Services)[0].Sddl);

        var scripts = PolicyScripts.Parse(Written(@"User\Scripts\scripts.ini")).Get(ScriptEvent.Logon);
        Assert.Equal(
            [
                $@"\\new.example\sysvol\new.example\Policies\{Id(2):B}\User\a.cmd", @"\\new.example\netlogon\b.cmd",
                "c.cmd", @"\\dc1\netlogon2\d.cmd",
            ],
            scripts.Select(script => script.Command));
        Assert.Equal(@"/log:x \\nas\logs\a.txt \\files2\logs", scripts[0].Parameters);

        var values = RegistryPolicy.Parse(Written(@"User\registry.pol")).Entries;
        Assert.Equal(new RegistryValue.Text(@"http://x/\\files\logs"), values[0].Value);
        Assert.Equal([@"\\nas\logs\x", "y"], Assert.IsType<RegistryValue.MultiText>(values[1].Value).Values);
        Assert.Equal(@"\\nas\logs", values[2].Name);

        Assert.Equal(
            [
                new PolicyWarning.FileNotSearched(Drives),
                new PolicyWarning.WmiFilterLeftOut(),
                new PolicyWarning.AccountNotMapped(Template, @"OLD\carol"),
                new PolicyWarning.AccountNotMapped(Template, "S-1-5-21-1-2-3-1201"),
                new PolicyWarning.AccountNotMapped("permissions", "S-1-5-21-1-2-3-1201"),
                new PolicyWarning.PathNotMapped(@"User\Scripts\scripts.ini", @"\\dc1\netlogon2"),
                new PolicyWarning.PathNotMapped(@"User\Scripts\scripts.ini", @"\\files2\logs"),
            ],
            plan.Warnings);
        Assert.Contains("gpt.ini", plan.Steps[^1].ToString(), StringComparison.Ordinal);

        byte[]? Attribute(string name) => made.FirstOrDefault(item => item.Name == name).Value;

        byte[] Written(string path) => plan.Steps.OfType<PolicyStep.WriteFile>()
            .Single(step => step.Path.EndsWith(path, StringComparison.Ordinal)).Data;
    }

    [Fact]
    public void OverAPolicy()
    {
        var backup = Backup();
        Assert.Empty(Over(backup, backup).Steps);

        // Also with an entry from above that was kept in a list that takes none.
        var protectedOne = Backup(control: 0x94);
        Assert.Empty(Over(protectedOne, protectedOne).Steps);

        var now = new PolicyBackup
        {
            DistinguishedName = backup.DistinguishedName,
            Domain = backup.Domain,
            Controller = backup.Controller,
            Created = backup.Created,
            Attributes =
            [
                .. backup.Attributes.Take(2),
                ("flags", "0"u8.ToArray()),
                backup.Attributes[3],
                ("gPCWQLFilter", " "u8.ToArray()),
                ("nTSecurityDescriptor", DescriptorTests.Descriptor([new(0, 2, Read, "S-1-5-11")], 0x90, $"{Old}-512")),
            ],
            Files = new PolicyFiles(
                [backup.Files.Files[0], new PolicyFile(@"Machine\other.txt", []), backup.Files.Files[4]],
                backup.Files.Folders),
        };
        var plan = Over(now, backup);
        Assert.Empty(plan.Warnings);
        string[] starts =
        [
            "directory: change",
            "directory: permissions of all accounts",
            "SYSVOL: permissions of x",
            $@"SYSVOL: write x\{Template}",
            @"SYSVOL: write x\User\Scripts\scripts.ini",
            @"SYSVOL: write x\User\registry.pol",
            @"SYSVOL: delete x\Machine\other.txt",
            @"SYSVOL: write x\gpt.ini",
        ];
        Assert.Equal(starts.Length, plan.Steps.Count);
        Assert.All(starts, (start, index) =>
            Assert.StartsWith(start, plan.Steps[index].ToString(), StringComparison.Ordinal));
        foreach (var part in (string[])
            ["flags from \"0\" to \"1\"", "gPCWQLFilter", "versionNumber from \"65537\" to \"131074\""])
        {
            Assert.Contains(part, plan.Steps[0].ToString(), StringComparison.Ordinal);
        }

        var to = PolicyPermissions.Parse(Assert.IsType<PolicyStep.SetSecurity>(plan.Steps[1]).To);
        Assert.Equal((4, $"{Old}-512"), (to.Entries.Count, to.Owner?.ToString()));

        plan = Over(now, backup, new PolicyRestoreOptions { WithoutPermissions = true });
        Assert.Equal(6, plan.Steps.Count);
        Assert.Equal([new PolicyWarning.PermissionsLeftOut()], plan.Warnings);

        static PolicyPlan Over(PolicyBackup policy, PolicyBackup backup, PolicyRestoreOptions? options = null) =>
            new PolicyEdit(policy.DistinguishedName, "x", policy.Attributes, policy.Files)
                .ToRestorePlan(backup, "old.example", options ?? new PolicyRestoreOptions());
    }

    [Theory]
    [InlineData("S-1-5-21-1-2-3-1200", @"NEW\name")]
    [InlineData(@"OLD\bob", "")]
    [InlineData(@"OLD\bob", "a,b")]
    [InlineData("", "S-1-5-11")]
    public void AccountsThatCannotBe(string from, string to) =>
        Assert.Throws<ArgumentException>(() => PolicyRestore.Create(
            Backup(), "CN=x", "new.example", Id(2), null, new PolicyRestoreOptions { Accounts = [(from, to)] }));

    [Theory]
    [InlineData(@"\\a\b\", @"\\c")]
    [InlineData("", @"\\c")]
    [InlineData(@"\\a", "\"")]
    public void PathsThatCannotBe(string from, string to) =>
        Assert.Throws<ArgumentException>(() => PolicyRestore.Create(
            Backup(), "CN=x", "new.example", Id(2), null, new PolicyRestoreOptions { Paths = [(from, to)] }));

    /// <summary>Two accounts of the old place are one in the new.</summary>
    [Fact]
    public void TwoAccountsAsOne()
    {
        var backup = Backup();
        var plan = Restore((@"OLD\bob", @"NEW\all"), (@"OLD\carol", @"new\All"));
        var template = SecurityTemplate.Parse(
            plan.Steps.OfType<PolicyStep.WriteFile>().Single(step => step.Path.EndsWith(Template, StringComparison.Ordinal)).Data);
        Assert.Equal(3, template.AccountsWithRight("SeBackupPrivilege")!.Count);

        // Each of these groups has its own line, and the members of one would be lost.
        backup = Backup(staff: "Staff__Members");
        Restore((@"OLD\Staff", @"NEW\all"), ($"{Old}-1200", $"{New}-1"));
        Assert.Throws<ArgumentException>(() => Restore((@"OLD\Staff", $"{New}-1"), ($"{Old}-1200", $"{New}-1")));

        // One account as two.
        Assert.Throws<ArgumentException>(() => Restore((@"OLD\bob", @"NEW\a"), (@"old\BOB", @"NEW\b")));
        Restore((@"OLD\bob", @"NEW\a"), (@"old\BOB", @"NEW\A"));

        PolicyPlan Restore(params (string From, string To)[] accounts) => PolicyRestore.Create(
            backup, "CN=x", "new.example", Id(2), null, s_options with { Accounts = accounts });
    }

    private static Guid Id(byte number) => new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, number);

    private static string? Text(byte[]? value) => value is null ? null : Encoding.UTF8.GetString(value);

    private static PolicyBackup Backup(byte control = 0x84, string staff = "Staff__Memberof")
    {
        const string Settings =
            "[Unicode]\r\nUnicode=yes\r\n[Privilege Rights]\r\n"
            + "SeBackupPrivilege = *S-1-5-32-544,*S-1-5-21-1-2-3-1200, OLD\\bob ,OLD\\carol\r\nSeTcbPrivilege =\r\n"
            + "[Group Membership]\r\n*S-1-5-21-1-2-3-1200__Members = OLD\\bob\r\nOLD\\Staff__Memberof = *S-1-5-32-544\r\n"
            + "[Service General Setting]\r\n"
            + "\"spooler\",4,\"D:(A;;RP;;;S-1-5-21-1-2-3-512)(A;;RP;;;S-1-5-21-1-2-3-1201)\"\r\n";
        var scripts = new PolicyScripts();
        string[] commands =
        [
            $@"\\OLD.example\SysVol\old.example\Policies\{Id(1):B}\User\a.cmd", @"\\old.example\netlogon\b.cmd",
            "c.cmd", @"\\dc1\netlogon2\d.cmd",
        ];
        scripts.Set(
            ScriptEvent.Logon,
            [.. commands.Select(command => new PolicyScript(command, @"/log:x \\files\logs\a.txt \\files2\logs"))]);
        var registry = new RegistryPolicy();
        foreach (var (name, value) in ((string, RegistryValue)[])
            [
                ("Url", new RegistryValue.Text(@"http://x/\\files\logs")),
                ("Paths", new RegistryValue.MultiText([@"\\FILES\Logs\x", "y"])),
                (@"\\files\logs", new RegistryValue.Text("1")),
                ("Number", new RegistryValue.DWord(1)),
            ])
        {
            registry.Put(RegistryEntry.Set(@"Software\X", name, value));
        }

        var extensions = new GpoExtensions();
        extensions.Add(ExtensionIds.Security, ExtensionIds.SecurityTool);
        var descriptor = DescriptorTests.Descriptor(
            [
                new Item(0, 2, 0x000F_00FF, $"{Old}-512"),
                new Item(0, 2, Read, $"{Old}-1200"),
                new Item(0, 2, Read, $"{Old}-1201"),
                new Item(0, 2, Read, "S-1-5-11"),
                new Item(0, 0x12, Read, "S-1-5-9"),
            ],
            control,
            $"{Old}-512");
        return new PolicyBackup
        {
            DistinguishedName = $"CN={Id(1).ToString("B").ToUpperInvariant()},CN=Policies,CN=System,DC=old,DC=example",
            Domain = "old.example",
            Controller = "dc1.old.example",
            Created = DateTimeOffset.UnixEpoch,
            Attributes =
            [
                ("displayName", "Old"u8.ToArray()),
                ("versionNumber", "65537"u8.ToArray()),
                ("flags", "1"u8.ToArray()),
                ("gPCMachineExtensionNames", Encoding.UTF8.GetBytes(extensions.ToString())),
                ("gPCWQLFilter", Encoding.UTF8.GetBytes($"[old.example;{Id(5):B};0]")),
                ("nTSecurityDescriptor", descriptor),
            ],
            Files = new PolicyFiles(
                [
                    new PolicyFile("gpt.ini", "[General]\r\nVersion=65537\r\n"u8.ToArray()),
                    new PolicyFile(
                        Template,
                        Encoding.ASCII.GetBytes(Settings.Replace("Staff__Memberof", staff, StringComparison.Ordinal))),
                    new PolicyFile(@"User\Scripts\scripts.ini", scripts.ToBytes()),
                    new PolicyFile(@"User\registry.pol", registry.ToBytes()),
                    new PolicyFile(Drives, "<a/>"u8.ToArray()),
                ],
                [
                    "Machine", @"Machine\Microsoft", @"Machine\Microsoft\Windows NT",
                    @"Machine\Microsoft\Windows NT\SecEdit", @"Machine\Preferences", @"Machine\Preferences\Drives",
                    "User", @"User\Scripts",
                ]),
        };
    }
}
