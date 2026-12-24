using System.Net;

using Devolutions.IronGpo.Pdu;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

using Xunit;

using static Devolutions.IronGpo.Tests.TestDomain;

namespace Devolutions.IronGpo.Tests;

/// <summary>The policies of a domain on the test servers of ironldap and ironsmb.</summary>
public class ClientTests
{
    /// <summary>The test server shows links as what they lead to.</summary>
    [Fact]
    public void LinkedFoldersAreNotRead()
    {
        const FileAttributes Link = FileAttributes.Directory | FileAttributes.ReparsePoint;
        Assert.True(PolicyShare.IsFolder("", new DirectoryEntry { FileAttributes = FileAttributes.Directory }));
        var refused = Assert.Throws<GroupPolicyException>(
            () => PolicyShare.IsFolder("", new DirectoryEntry { FileAttributes = Link }));
        Assert.Equal(GroupPolicyError.Refused, refused.Error);

        // Such as one whose contents the server stores in parts.
        Assert.False(PolicyShare.IsFolder("", new DirectoryEntry { FileAttributes = FileAttributes.ReparsePoint }));
    }

    [Fact]
    public async Task PoliciesOfADomain()
    {
        using var domain = new TestDomain();
        await File.WriteAllTextAsync(domain.PathOf(3, "gpt.ini"), "[General]\r\nVersion=2\r\n");
        File.Delete(domain.PathOf(4, "gpt.ini"));
        await File.WriteAllTextAsync(domain.PathOf(5, "gpt.ini"), "[General]\r\nVersion=x\r\n");
        domain.PutPolicy(6, "Trap", new(1, 1), Descriptor(11), @"\\evil.example\sysvol\example.com\Policies\x");
        domain.Put(TestDomain.PolicyName(7), new("objectClass", "groupPolicyContainer"), new("versionNumber", "many"));
        await using var client = await domain.ConnectAsync();
        Assert.Equal((Controller, "example.com"), (client.Controller.Name, client.Controller.Domain));
        Assert.Equal(@"\\dc1.example.com\sysvol", client.Controller.Sysvol, ignoreCase: true);
        Assert.Equal([(Controller, 389), (Controller, 445)], domain.Asked);

        var (policies, malformed) = await client.ListPoliciesAsync();
        Assert.Equal(
            ["Default", "Kiosk", "Off", "Site", "staff", "Trap"], policies.Select(policy => policy.Container.DisplayName));
        Assert.Equal(TestDomain.PolicyName(7), Assert.Single(malformed).DistinguishedName);
        Assert.Equal(
            [true, null, false, null, true, null],
            policies.Select(policy =>
                policy.Versions is { } versions ? versions.Directory == versions.Sysvol : (bool?)null));
        Assert.IsType<SysvolState.Missing>(policies[1].Sysvol);
        Assert.IsType<SysvolState.NotReadable>(policies[3].Sysvol);
        Assert.IsType<SysvolState.Elsewhere>(policies[5].Sysvol);

        var permissions = policies[4].Permissions!;
        Assert.Equal("S-1-5-32-544", permissions.Owner?.ToString());
        Assert.Equal(
            [
                ("S-1-5-21-1-2-3-1200", PermissionLevel.None),
                ("S-1-5-11", PermissionLevel.Read),
                ("S-1-5-32-544", PermissionLevel.Full),
            ],
            permissions.Accounts.Select(account => (account.Sid.ToString(), account.Level)));
        var first = await client.GetPolicyAsync(Id(1));
        Assert.Equal(("Default", policies[0].Versions), (first.Container.DisplayName, first.Versions));
        await FailsAsync(GroupPolicyError.NotFound, () => client.GetPolicyAsync(Id(50)));
        await FailsAsync(GroupPolicyError.NoFiles, () => client.ReadFilesAsync(policies[5].Container));
    }

    [Fact]
    public async Task LinksOfContainers()
    {
        using var domain = new TestDomain();
        await using var client = await domain.ConnectAsync();
        var ofDomain = await client.GetLinksAsync(client.DomainName);
        Assert.Equal((ScopeKind.Domain, 1), (ofDomain.Kind, ofDomain.Links.Links.Count));
        var ofUnit = await client.GetLinksAsync($"ou=staff, {Base}");
        Assert.Equal(ScopeKind.OrganizationalUnit, ofUnit.Kind);
        Assert.True(ofUnit.Links.ByOrder().First().Link.IsDisabled);
        var site = await client.FindSiteAsync(IPAddress.Parse("10.1.2.3"));
        var ofSite = await client.GetLinksAsync(site!);
        Assert.Equal((ScopeKind.Site, 1), (ofSite.Kind, ofSite.Links.Links.Count));
        Assert.Equal(ofSite.DistinguishedName, (await client.GetSiteLinksAsync("HQ")).DistinguishedName);
        Assert.Null(await client.FindSiteAsync(IPAddress.Parse("192.0.2.1")));
        Assert.Equal(4, (await client.ListLinksAsync()).Count);
        foreach (var other in (string[])["Other", "HQ,CN=x", ""])
        {
            await FailsAsync(GroupPolicyError.NotFound, () => client.GetSiteLinksAsync(other));
        }
    }

    [Fact]
    public async Task PoliciesThatApply()
    {
        using var domain = new TestDomain();
        await using (var client = await domain.ConnectAsync())
        {
            // The link to 99 leads to no policy, and the one of the site is for others.
            var computer = await client.GetComputerPoliciesAsync("PC1$", "HQ");
            Assert.Equal([4, 1], Applied(computer.Lists[0]));
            Assert.Equal(4, computer.Lists[0].Applied.Policies.Count);
            Assert.Equal(new LoopbackSetting(LoopbackMode.Replace, TestDomain.PolicyName(4)), computer.Loopback);

            await CheckUserAsync(client, null, null, LoopbackMode.Off, [2, 1]);
            await CheckUserAsync(client, "PC1$", null, LoopbackMode.Replace, [4, 1]);
            await CheckUserAsync(client, "PC1$", LoopbackMode.Merge, LoopbackMode.Merge, [4, 1], [2, 1]);
            await Assert.ThrowsAsync<ArgumentException>(
                () => client.GetUserPoliciesAsync("alice", new() { Loopback = LoopbackMode.Merge }));
            await FailsAsync(GroupPolicyError.NotFound, () => client.GetAccountAsync("nobody"));
        }

        // The weaker policy says "merge" too, and counts when the stronger one says nothing.
        File.Delete(domain.PathOf(4, "Machine/registry.pol"));
        await using (var client = await domain.ConnectAsync())
        {
            await CheckUserAsync(client, "PC1$", null, LoopbackMode.Merge, [4, 1], [2, 1]);
        }

        // A policy whose WMI filter only the computer can evaluate.
        domain.Add(4, "Kiosk", new(2, 7), Descriptor(11), 2);
        domain.PutPolicy(
            4,
            "Kiosk",
            new(2, 7),
            Descriptor(11),
            $@"\\example.com\sysvol\example.com\Policies\{Id(4):B}",
            new IronLdap.Pdu.PartialAttribute("gPCWQLFilter", $"[example.com;{Id(77):B};0]"));
        await using (var client = await domain.ConnectAsync())
        {
            var computer = await client.GetComputerPoliciesAsync("PC1$");
            Assert.Equal([1], Applied(computer.Lists[0]));
            Assert.Equal((LoopbackMode.Merge, true), (computer.Loopback.Mode, computer.Loopback.IsUncertain));
        }
    }

    [Fact]
    public async Task BackupInAFolder()
    {
        using var domain = new TestDomain();
        Directory.CreateDirectory(domain.PathOf(1, "User/Documents & more/Empty"));
        await File.WriteAllBytesAsync(domain.PathOf(1, "User/Documents & more/a b.bin"), new byte[(3 * 1024 * 1024) + 5]);
        await File.WriteAllBytesAsync(domain.PathOf(1, "User/none"), []);
        await using var client = await domain.ConnectAsync();
        var backup = await client.BackUpAsync(Id(1));
        Assert.Equal(Controller, backup.Controller);
        Assert.Equal(backup.Versions?.Directory, backup.Versions?.Sysvol);
        Assert.Equal(new BackupLink(Base, 1, 0), Assert.Single(backup.Links));
        Assert.Equal(4, backup.Files.Files.Count);
        Assert.Contains(backup.Attributes, attribute => attribute.Name == "nTSecurityDescriptor");
        Assert.Equal(LoopbackMode.Merge, backup.Files.Registry(PolicySides.Machine)?.Loopback);
        Assert.Equal(@"User\Documents & more\Empty", backup.Files.Folders[^1]);

        var place = Directory.CreateTempSubdirectory("irongpo");
        try
        {
            var target = Path.Combine(place.FullName, "backup");
            await BackupFolder.WriteAsync(backup, target);
            BackupTests.AssertSame(backup, await BackupFolder.ReadAsync(target));

            // Neither over another backup, nor below a folder that is not there, nor from one that is no backup.
            await Assert.ThrowsAsync<IOException>(() => BackupFolder.WriteAsync(backup, target));
            await Assert.ThrowsAsync<DirectoryNotFoundException>(
                () => BackupFolder.WriteAsync(backup, Path.Combine(place.FullName, "none", "backup")));
            File.Delete(Path.Combine(target, "backup.ini"));
            await Assert.ThrowsAnyAsync<WireFormatException>(() => BackupFolder.ReadAsync(target));
        }
        finally
        {
            place.Delete(true);
        }

        await FailsAsync(GroupPolicyError.NotFound, () => client.BackUpAsync(Id(50)));
    }

    [Fact]
    public async Task OneDomainController()
    {
        // Another one has SYSVOL, and this one does not say that it does.
        using var domain = new TestDomain { Targets = [@"\dc2.example.com\SYSVOL"] };
        var error = await FailsAsync(GroupPolicyError.Controller, domain.ConnectAsync);
        Assert.Contains("dc2.example.com", error.Message);

        var wrong = domain.Options with { Credential = new NetworkCredential("alice", Password + "x", "EXAMPLE") };
        Assert.DoesNotContain(Password, wrong.ToString());
        var refused = await Assert.ThrowsAnyAsync<Exception>(() => GroupPolicyClient.ConnectAsync(wrong));
        Assert.DoesNotContain(Password, refused.ToString());
        await Assert.ThrowsAsync<ArgumentException>(
            () => GroupPolicyClient.ConnectAsync(domain.Options with { UseCurrentUser = true }));

        domain.Targets = [@"\dc2.example.com\SYSVOL", @"\DC1\sysvol"];
        await using var client = await domain.ConnectAsync();
        Assert.Equal(5, (await client.ListPoliciesAsync()).Policies.Count);
    }

    /// <summary>Tickets for both services, from the KDC that comes with each connection.</summary>
    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task TicketsForBothHalves(SecurityPackage package)
    {
        await using var ldap = new TestKdc { Service = Key("ldap") };
        await using var smb = new TestKdc { Service = Key("cifs") };
        using var domain = new TestDomain { Kerberos = (new(ldap.Url, ldap.Service), new(smb.Url, smb.Service)) };
        await using var client = await GroupPolicyClient.ConnectAsync(domain.Options with
        {
            Credential = TestKdc.Client,
            Package = package,
            SecurityContextFactory = KerberosContextFactory.Instance,
        });
        Assert.Equal(5, (await client.ListPoliciesAsync()).Policies.Count(policy => policy.Versions is not null));

        static KerberosServiceKey Key(string service) => new()
        {
            ServicePrincipalName = $"{service}/{Controller}",
            Realm = TestKdc.Realm,
            Account = new NetworkCredential("svc-dc", "Another 7 staple ü"),
        };
    }

    [Theory]
    [InlineData("10.0.0.0/8", "10.200.0.1", 8)]
    [InlineData("10.0.0.0/8", "::ffff:10.200.0.1", 8)]
    [InlineData("10.0.0.0/8", "11.0.0.1", null)]
    [InlineData("0.0.0.0/0", "192.0.2.1", 0)]
    [InlineData("2001:db8::/33", "2001:db8:7fff::1", 33)]
    [InlineData("2001:db8::/33", "2001:db8:8000::1", null)]
    [InlineData("10.0.0.0/33", "10.0.0.0", null)]
    [InlineData("10.0.0.0/-1", "10.0.0.0", null)]
    [InlineData("10.0.0.0", "10.0.0.0", null)]
    [InlineData(null, "10.0.0.0", null)]
    public void Subnets(string? subnet, string address, int? length) =>
        Assert.Equal(length, PolicyDirectory.PrefixLength(subnet, IPAddress.Parse(address)));

    /// <summary>The numbers of the policies that apply, the strongest first.</summary>
    private static IEnumerable<int> Applied(PolicyList list) => list.Applied.Policies
        .Where(policy => policy.Outcome.Applies)
        .Select(policy => Enumerable.Range(1, 99)
            .First(number => DistinguishedName.AreSame(TestDomain.PolicyName(number), policy.GpoName)));

    private static async Task CheckUserAsync(
        GroupPolicyClient client, string? computer, LoopbackMode? asked, LoopbackMode mode, params int[][] expected)
    {
        var found = await client.GetUserPoliciesAsync(
            "alice", new UserPolicyOptions { Computer = computer, Site = "HQ", Loopback = asked });
        Assert.Equal(mode, found.Loopback.Mode);
        Assert.Equal(expected, found.Lists.Select(Applied));
    }

    private static async Task<GroupPolicyException> FailsAsync(GroupPolicyError error, Func<Task> action)
    {
        var thrown = await Assert.ThrowsAsync<GroupPolicyException>(action);
        Assert.Equal(error, thrown.Error);
        return thrown;
    }
}
