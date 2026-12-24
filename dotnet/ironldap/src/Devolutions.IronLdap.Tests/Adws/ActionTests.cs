using System.Net;
using System.Xml.Linq;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Adws;

/// <summary>The custom actions of Active Directory Web Services, against the test server.</summary>
public class ActionTests
{
    private const string Base = TestServer.Base;
    private const string Admin = $"CN=Admin,{Base}";

    [Fact]
    public async Task GivesMembersAndGroups()
    {
        await using var client = Client();
        async Task<string[]> MembersAsync(string group, bool isRecursive) =>
        [
            .. (await client.GetGroupMembersAsync(Base, $"CN={group},{Base}", isRecursive))
                .Select(member => member.Name)
                .Order(StringComparer.Ordinal),
        ];
        Assert.Equal(["DC1", "Inner"], await MembersAsync("Outer", false));

        // Groups that are members of one another end.
        Assert.Equal(["Admin", "DC1"], await MembersAsync("Outer", true));

        // By the primary group.
        Assert.Equal(["Admin"], await MembersAsync("Users", false));

        var direct = await client.GetDirectGroupsAsync(Base, Admin);
        Assert.Equal(
            [
                ("Inner", AdwsGroupScope.Universal, AdwsGroupKind.Security),
                ("Mail", AdwsGroupScope.Global, AdwsGroupKind.Distribution),
                ("Users", AdwsGroupScope.Global, AdwsGroupKind.Security),
            ],
            direct.Select(group => (group.Name, group.Scope, group.Kind)).Order());
        var all = (await client.GetAuthorizationGroupsAsync(Base, Admin))
            .OrderBy(group => group.Name, StringComparer.Ordinal)
            .ToList();
        Assert.Equal(["Inner", "Outer", "Users"], all.Select(group => group.Name));
        Assert.Equal([TestForest.Sid(1001), TestForest.Sid(1002), TestForest.Sid(513)], all.Select(group => group.Sid));

        foreach (var (partition, group) in new[] { (Base, $"CN=Gone,{Base}"), (Base, Admin), ("DC=other", Admin) })
        {
            var error = await Assert.ThrowsAsync<AdwsFaultException>(
                () => client.GetGroupMembersAsync(partition, group));
            Assert.Equal("GetADGroupMemberFault", error.Fault.Subcode);
            Assert.True(error.Fault.ActionError is { Message.Length: > 0, ParameterName: null, DirectoryError: null });
        }

        var half = new DirectGroupsAction { Partition = Base, Principal = Admin, ResourceServer = "other" };
        var argument = await Assert.ThrowsAsync<AdwsFaultException>(() => client.RunAsync(half));
        Assert.Equal("ResourceContextServer", argument.Fault.ActionError?.ParameterName);
        half.ResourcePartition = $"CN=Configuration,{Base}";
        Assert.Empty((await client.RunAsync(half)).Groups);
    }

    [Fact]
    public async Task TellsTheTopology()
    {
        const string Host = "dc1.example.com";
        await using var client = Client();

        var domain = await client.GetDomainAsync();
        Assert.Equal((Base, "domainDNS", 7, "EXAMPLE"), (domain.DistinguishedName, domain.Class, domain.Level, domain.NetbiosName));
        Assert.Equal([Host], domain.Controllers);
        Assert.Equal((Host, null), (domain.PdcEmulator, domain.RidMaster));
        Assert.Equal($"CN=Users,{Base}", domain.UsersContainer);
        Assert.Equal([$"CN=one,{Base}", $"CN=two,{Base}"], domain.LinkedGroupPolicies);
        Assert.Equal(TimeSpan.FromDays(14), domain.LastLogonReplicationInterval);

        var forest = await client.GetForestAsync();
        Assert.Equal(("example.com", Host, null), (forest.RootDomain, forest.DomainNamingMaster, forest.SchemaMaster));
        Assert.Equal(["example.com"], forest.Domains);
        Assert.Equal(["Paris"], forest.Sites);
        Assert.Equal([Host], forest.GlobalCatalogs);
        Assert.Equal(["example.net"], forest.UpnSuffixes);

        var controller = Assert.Single(await client.GetDomainControllersAsync());
        Assert.Equal(("DC1", Host, "Paris", "Test"), (controller.Name, controller.HostName, controller.Site, controller.OSName));
        Assert.Equal([OperationMasterRole.PdcEmulator, OperationMasterRole.DomainNamingMaster], controller.Roles);
        Assert.Equal((389, 2), (controller.LdapPort, controller.Partitions.Count));
        Assert.True(controller is { IsEnabled: true, IsGlobalCatalog: true, IsReadOnly: false });

        var feature = Assert.Single(await client.GetOptionalFeaturesAsync());
        Assert.Equal((OptionalFeature.RecycleBin, OptionalFeatureScopes.Forest), (feature.Id, feature.Flags));
        Assert.Empty(feature.EnabledScopes);
        Assert.Equal(1, (await client.RunAsync(new VersionAction())).Major);
    }

    [Fact]
    public async Task TranslatesNames()
    {
        await using var client = Client();
        var canonical = await client.TranslateNamesAsync(
            [@"CN=a/b\, c,OU=Paris,DC=example,DC=com", Base, "nothing"],
            AdwsNameFormat.DistinguishedName,
            AdwsNameFormat.CanonicalName);
        Assert.Equal(
            [(@"example.com/Paris/a\/b, c", 0), ("example.com/", 0), (null, 2)],
            canonical.Select(name => (name.Name, name.Result)));
        var found = await client.TranslateNamesAsync(
            ["example.com/admin", "example.com/Gone"], AdwsNameFormat.CanonicalName, AdwsNameFormat.DistinguishedName);
        Assert.Equal([(Admin, 0), (null, 2)], found.Select(name => (name.Name, name.Result)));
    }

    [Fact]
    public async Task SetsAndChangesPasswords()
    {
        const string Last = "Third-\u00e9<1";
        var options = ClientTests.OptionsOf(TestForest.Create());
        await using var client = new AdwsClient(options);
        await client.SetPasswordAsync(Base, Admin, "Second-1");
        await client.ChangePasswordAsync(Base, Admin, "Second-1", Last);

        var error = await Assert.ThrowsAsync<AdwsFaultException>(
            () => client.ChangePasswordAsync(Base, Admin, "Second-1", "Fourth-1"));
        Assert.Equal("ChangePasswordFault", error.Fault.Subcode);
        Assert.Equal((ResultCode.ConstraintViolation, 0x56u), (error.Fault.DirectoryError?.ResultCode, error.Fault.DirectoryError?.Win32Error));
        Assert.DoesNotContain("Fourth", error.ToString(), StringComparison.Ordinal);
        await Assert.ThrowsAsync<AdwsFaultException>(() => client.SetPasswordAsync(Base, $"CN=Gone,{Base}", "Second-1"));

        // The next session needs the new one.
        await using var old = new AdwsClient(options);
        await Assert.ThrowsAsync<AdwsLogonException>(() => old.GetDomainAsync());
        var credential = new NetworkCredential("admin", Last, "EXAMPLE");
        var credentials = new LdapCredentials { Credential = credential, Package = SecurityPackage.Ntlm };
        await using var next = new AdwsClient(options with { Credentials = credentials });
        Assert.Equal(Base, (await next.GetDomainAsync()).DistinguishedName);
    }

    [Fact]
    public async Task MovesRolesAndEnablesFeatures()
    {
        const string Partitions = $"CN=Partitions,CN=Configuration,{Base}";
        var directory = TestForest.Create()
            .Put($"CN=Schema,CN=Configuration,{Base}", new PartialAttribute("objectClass", "dMD"));
        await using var client = new AdwsClient(ClientTests.OptionsOf(directory));
        await client.TransferOperationMasterRoleForGoodAsync(OperationMasterRole.PdcEmulator);

        // No one has this role: it can only be taken.
        const OperationMasterRole Role = OperationMasterRole.SchemaMaster;
        var error = await Assert.ThrowsAsync<AdwsFaultException>(
            () => client.TransferOperationMasterRoleForGoodAsync(Role));
        Assert.Equal(
            ("MoveADOperationMasterRoleFault", ResultCode.UnwillingToPerform),
            (error.Fault.Subcode, error.Fault.DirectoryError?.ResultCode));
        Assert.True(await client.SeizeOperationMasterRoleForGoodAsync(Role));
        Assert.Equal("dc1.example.com", (await client.GetForestAsync()).SchemaMaster);
        Assert.False(await client.SeizeOperationMasterRoleForGoodAsync(Role));

        var feature = OptionalFeature.RecycleBin;
        Func<Task>[] refused =
        [
            () => client.EnableOptionalFeatureForGoodAsync(Base, feature),
            () => client.EnableOptionalFeatureForGoodAsync(Partitions, Guid.Empty),
            () => client.DisableOptionalFeatureAsync(Partitions, feature),
        ];
        foreach (var change in refused)
        {
            var refusal = await Assert.ThrowsAsync<AdwsFaultException>(change);
            Assert.Equal("ChangeOptionalFeatureFault", refusal.Fault.Subcode);
        }

        Assert.Empty((await client.GetOptionalFeaturesAsync())[0].EnabledScopes);
        await client.EnableOptionalFeatureForGoodAsync(Partitions, feature);
        Assert.Equal([Partitions], (await client.GetOptionalFeaturesAsync())[0].EnabledScopes);
    }

    /// <summary>An answer as Windows writes it: other prefixes, null elements, and one that is not known.</summary>
    [Fact]
    public void ReadsAnAnswer()
    {
        const string Answer = """
            <GetADDomainControllerResponse xmlns="http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions"
                xmlns:i="http://www.w3.org/2001/XMLSchema-instance">
              <DomainControllers>
                <ActiveDirectoryDomainController>
                  <HostName>server01.example.com</HostName>
                  <LdapPort>389</LdapPort>
                  <OperationMasterRole>
                    <ActiveDirectoryOperationMasterRole>PDCEmulator</ActiveDirectoryOperationMasterRole>
                    <ActiveDirectoryOperationMasterRole>RIDMaster</ActiveDirectoryOperationMasterRole>
                  </OperationMasterRole>
                  <Partitions xmlns:a="http://schemas.microsoft.com/2003/10/Serialization/Arrays">
                    <a:string>DC=example,DC=com</a:string>
                  </Partitions>
                  <Enabled>true</Enabled>
                  <OSHotFix i:nil="true"/>
                  <Other>1</Other>
                </ActiveDirectoryDomainController>
              </DomainControllers>
            </GetADDomainControllerResponse>
            """;
        DomainControllersResponse Read(string xml)
        {
            var message = new SoapMessage("", "");
            message.Body.Add(XElement.Parse(xml));
            return new DomainControllersAction().ReadResponse(message);
        }

        var controller = Assert.Single(Read(Answer).Controllers);
        Assert.Equal(("server01.example.com", 389, 0), (controller.HostName, controller.LdapPort, controller.SslPort));
        Assert.Equal([OperationMasterRole.PdcEmulator, OperationMasterRole.RidMaster], controller.Roles);
        Assert.Equal(["DC=example,DC=com"], controller.Partitions);
        Assert.Equal((true, null, null), (controller.IsEnabled, controller.OSHotFix, controller.OSName));

        foreach (var (valid, invalid) in new[]
        {
            (">389<", ">99999999999<"),
            (">389<", "><"),
            (">RIDMaster<", ">1<"),
            (">true<", ">yes<"),
            ("GetADDomainControllerResponse", "Other"),
        })
        {
            Assert.Throws<WireFormatException>(
                () => Read(Answer.Replace(valid, invalid, StringComparison.Ordinal)));
        }
    }

    private static AdwsClient Client() => new(ClientTests.OptionsOf(TestForest.Create()));
}
