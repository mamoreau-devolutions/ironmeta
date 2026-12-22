using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// Reads the policy of the domain controller, over the named pipe: Windows denies these calls over TCP. Nothing here
/// changes a right, an account or a trust.
/// </summary>
public class SecurityPolicyLiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task PolicyAndLookups(SecurityPackage package)
    {
        var caller = LiveServer.Credential.UserName.Split('\\')[^1];
        await using var rpc = await LiveServer.ConnectPipeAsync(
            LocalSecurityAuthority.Pipe, LocalSecurityAuthority.Interface, AuthLevel.PacketPrivacy, package);
        var lsa = new LsaClient(rpc);
        Assert.Equal(caller, (await lsa.GetUserNameAsync()).UserName, ignoreCase: true);

        await using var policy = await lsa.OpenPolicyAsync();
        var domain = await lsa.GetAccountDomainAsync(policy);
        var domainSid = domain.Sid!;
        Assert.StartsWith("S-1-5-21-", domainSid.ToString(), StringComparison.Ordinal);
        Assert.Equal(domain, await lsa.GetPrimaryDomainAsync(policy));
        var dns = await lsa.GetDnsDomainAsync(policy);
        Assert.Equal((domain.Name, domainSid), (dns.Name, dns.Sid));
        Assert.Contains('.', dns.DnsDomainName!);
        Assert.NotEqual(Guid.Empty, dns.DomainGuid);

        // The caller, a well-known group, an alias, the domain, and names of nobody, with and without a domain.
        string[] names =
        [
            caller, "Everyone", @"BUILTIN\Administrators", domain.Name!, "no-such-account-ironmsrpc",
            $@"{domain.Name}\no-such-account-ironmsrpc",
        ];
        var found = await lsa.LookupNamesAsync(policy, names);
        Assert.Equal(SidNameUse.User, found[0].Use);
        Assert.Equal("S-1-1-0", found[1].Sid!.ToString());
        Assert.Equal("S-1-5-32-544", found[2].Sid!.ToString());
        Assert.Equal((SidNameUse.Domain, domainSid), (found[3].Use, found[3].Sid));
        Assert.All(found.Skip(4), t => Assert.Equal((false, null), (t.IsMapped, t.Sid)));
        Assert.Equal(found, await lsa.LookupNamesV1Async(policy, names));

        // Back again, with the administrator of the domain, a RID of nobody and a domain of nobody.
        var callerSid = found[0].Sid!;
        RpcSid[] sids =
        [
            callerSid, domainSid.WithRid(500), new(5, 32, 544), new(5, 18), new(1, 0),
            domainSid.WithRid(0x7FFF_FFF0), new(5, 21, 1, 2, 3, 1000),
        ];
        var named = await lsa.LookupSidsAsync(policy, sids);
        Assert.Equal(sids, named.Select(t => t.Sid!));
        Assert.Equal($@"{domain.Name}\{caller}", named[0].DisplayName, ignoreCase: true);
        Assert.Equal(SidNameUse.User, named[1].Use);
        Assert.Equal((SidNameUse.Alias, "Administrators"), (named[2].Use, named[2].Name));
        Assert.Equal((SidNameUse.WellKnownGroup, @"NT AUTHORITY\SYSTEM"), (named[3].Use, named[3].DisplayName));
        Assert.Equal("Everyone", named[4].DisplayName);
        Assert.All(named.Skip(5), t => Assert.Equal((false, t.Sid!.ToString()), (t.IsMapped, t.DisplayName)));
        Assert.Equal(named, await lsa.LookupSidsV1Async(policy, sids));

        // Nobody at all, and more than one call takes.
        Assert.All(await lsa.LookupSidsAsync(policy, [.. sids.Skip(5)]), t => Assert.False(t.IsMapped));
        Assert.All(await lsa.LookupNamesAsync(policy, [names[4]]), t => Assert.False(t.IsMapped));
        RpcSid[] many = [.. Enumerable.Range(0, 2500).Select(i => i % 2 == 0 ? callerSid : sids[6])];
        var manyNamed = await lsa.LookupSidsAsync(policy, many);
        Assert.Equal(many, manyNamed.Select(t => t.Sid!));
        Assert.All(manyNamed.Select((t, i) => (t, i)), e => Assert.Equal(e.i % 2 == 0, e.t.IsMapped));
        var manyFound = await lsa.LookupNamesAsync(policy, [.. Enumerable.Repeat(caller, 1500)]);
        Assert.Equal(1500, manyFound.Count(t => callerSid.Equals(t.Sid)));

        // Through the global catalog.
        named = await lsa.LookupSidsAsync(policy, sids, LookupLevel.GlobalCatalog);
        Assert.Equal($@"{domain.Name}\{caller}", named[0].DisplayName, ignoreCase: true);
        Assert.Equal(sids[6].ToString(), named[6].DisplayName);
    }

    [SkippableFact]
    public async Task RightsAndTrusts()
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(
            LocalSecurityAuthority.Pipe, LocalSecurityAuthority.Interface, AuthLevel.PacketPrivacy);
        var lsa = new LsaClient(rpc);
        await using var policy = await lsa.OpenPolicyAsync();
        var administrators = new RpcSid(5, 32, 544);
        Assert.Contains(administrators, await lsa.GetAccountsWithRightAsync(policy, "SeBackupPrivilege"));
        Assert.Empty(await lsa.GetAccountsWithRightAsync(policy, "SeCreateTokenPrivilege"));
        await FailsAsync(
            LsaStatus.NoSuchPrivilege, () => lsa.GetAccountsWithRightAsync(policy, "SeNoSuchRightIronmsrpc"));
        var rights = await lsa.GetAccountRightsAsync(policy, administrators);
        Assert.Contains("SeBackupPrivilege", rights);
        Assert.Contains(administrators, await lsa.GetAccountsAsync(policy));

        // The lab may have no trust.
        Assert.All(
            await lsa.GetTrustedDomainsAsync(policy),
            t => Assert.True(t.FlatName is not null && t.Sid is not null));

        var backup = await lsa.GetPrivilegeValueAsync(policy, "SeBackupPrivilege");
        Assert.Equal("SeBackupPrivilege", await lsa.GetPrivilegeNameAsync(policy, backup));
        await FailsAsync(LsaStatus.NoSuchPrivilege, () => lsa.GetPrivilegeValueAsync(policy, "SeNoSuchPrivilege"));

        // The account object of the administrators, opened to read it.
        await using (var account = await lsa.OpenAccountAsync(policy, administrators, LsaAccountAccess.View))
        {
            Assert.Contains(await lsa.GetAccountPrivilegesAsync(account), p => p.Luid == backup);
            var access = await lsa.GetSystemAccessAsync(account);
            Assert.Equal(rights.Contains("SeInteractiveLogonRight"), access.HasFlag(SystemAccess.Interactive));
        }

        var nobody = new RpcSid(5, 21, 1, 2, 3, 1000);
        Assert.Empty(await lsa.GetAccountRightsAsync(policy, nobody));
        await FailsAsync(
            LsaStatus.ObjectNameNotFound, () => lsa.OpenAccountAsync(policy, nobody, LsaAccountAccess.View));
    }

    private static async Task FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }
}
