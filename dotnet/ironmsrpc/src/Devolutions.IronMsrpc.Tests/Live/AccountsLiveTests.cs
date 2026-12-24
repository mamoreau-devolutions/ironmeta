using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.NamedPipes;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>Reads the accounts of the domain controller. Nothing here creates an account.</summary>
public class AccountsLiveTests
{
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task DomainsAndAccounts(SecurityPackage package)
    {
        await using var rpc = await RpcConnection.ConnectAsync(
            LiveServer.Host, SecurityAccountManager.Interface, LiveServer.OptionsFor(package));
        var sam = new SamClient(rpc);
        Assert.InRange((await sam.GetPasswordRulesAsync()).MinimumLength, 0, 256);
        await using var server = await sam.OpenServerAsync();
        var domains = await sam.GetDomainsAsync(server);
        Assert.Contains("Builtin", domains);
        var name = domains.First(d => d != "Builtin");
        var sid = await sam.LookupDomainAsync(server, name);
        Assert.StartsWith("S-1-5-21-", sid.ToString(), StringComparison.Ordinal);
        var builtinSid = await sam.LookupDomainAsync(server, "Builtin");
        Assert.Equal("S-1-5-32", builtinSid.ToString());
        var error = await Assert.ThrowsAsync<RpcException>(() => sam.LookupDomainAsync(server, "no-such-domain"));
        Assert.Equal((RpcError.Status, SamStatus.NoSuchDomain), (error.Error, error.Status));

        await using var domain = await sam.OpenDomainAsync(
            server,
            sid,
            DomainAccess.ListAccounts | DomainAccess.Lookup | DomainAccess.ReadPasswordParameters
                | DomainAccess.ReadOtherParameters);
        var password = await sam.GetPasswordPolicyAsync(domain);
        Assert.True(password.MaximumAge is null || password.MaximumAge >= TimeSpan.Zero);
        var lockout = await sam.GetLockoutPolicyAsync(domain);
        Assert.True(lockout.Duration is null || lockout.Duration >= TimeSpan.Zero);
        var information = await sam.GetDomainInformationAsync(domain);
        Assert.Equal(name, information.DomainName);
        Assert.True(information.UserCount > 0);

        var users = await sam.GetUsersAsync(domain);
        var administrator = Assert.Single(users, u => u.Rid == WellKnownRid.Administrator).Name;
        var computers = await sam.GetUsersAsync(domain, UserAccountControl.ServerTrustAccount);
        Assert.NotEmpty(computers);
        Assert.True(computers.Count < users.Count);
        Assert.Contains(await sam.GetGroupsAsync(domain), g => g.Rid == WellKnownRid.DomainUsers);
        Assert.NotEmpty(await sam.GetAliasesAsync(domain));

        // By name and back by RID.
        var found = await sam.LookupNamesAsync(domain, [administrator, "no-such-account-ironmsrpc"]);
        Assert.Equal(new SamLookup(WellKnownRid.Administrator, administrator, SidNameUse.User), found[0]);
        Assert.Equal(SidNameUse.Unknown, found[1].Use);
        found = await sam.LookupNamesAsync(domain, ["no-such-account-ironmsrpc"]);
        Assert.Equal(SidNameUse.Unknown, Assert.Single(found).Use);
        found = await sam.LookupRidsAsync(domain, [WellKnownRid.Administrator, 0x7FFF_FFF0]);
        Assert.Equal(new SamLookup(WellKnownRid.Administrator, administrator, SidNameUse.User), found[0]);
        Assert.Equal(SidNameUse.Unknown, found[1].Use);
        found = await sam.LookupRidsAsync(domain, [.. Enumerable.Range(500, 1001).Select(r => (uint)r)]);
        Assert.Equal(1001, found.Count);

        IReadOnlyList<GroupMembership> groups;
        await using (var user = await sam.OpenUserAsync(
            domain,
            WellKnownRid.Administrator,
            UserAccess.ListGroups | UserAccess.ReadGeneral | UserAccess.ReadPreferences | UserAccess.ReadLogon
                | UserAccess.ReadAccount))
        {
            var account = await sam.GetUserInformationAsync(user);
            Assert.Equal((WellKnownRid.Administrator, administrator), (account.Rid, account.UserName));
            Assert.True(account.AccountControl.HasFlag(UserAccountControl.NormalAccount));
            Assert.NotNull(account.PasswordLastSet);
            Assert.True(account.LogonHours.UnitsPerWeek > 0);
            groups = await sam.GetUserGroupsAsync(user);
            Assert.NotEmpty(groups);
        }

        await using (var group = await sam.OpenGroupAsync(
            domain, groups[0].Rid, GroupAccess.ListMembers | GroupAccess.ReadInformation))
        {
            var members = await sam.GetGroupMembersAsync(group);
            Assert.Contains(members, m => m.Rid == WellKnownRid.Administrator);
            var groupInformation = await sam.GetGroupInformationAsync(group);
            Assert.Equal((uint)members.Count, groupInformation.MemberCount);
            Assert.False(string.IsNullOrEmpty(groupInformation.Name));
        }

        // The administrator is in the alias Administrators of Builtin.
        var administratorSid = sid.WithRid(WellKnownRid.Administrator);
        await using var builtin = await sam.OpenDomainAsync(
            server, builtinSid, DomainAccess.Lookup | DomainAccess.GetAliasMembership);
        Assert.Contains(WellKnownRid.Administrators, await sam.GetAliasMembershipAsync(builtin, [administratorSid]));
        var alias = await sam.OpenAliasAsync(
            builtin, WellKnownRid.Administrators, AliasAccess.ListMembers | AliasAccess.ReadInformation);
        var aliasMembers = await sam.GetAliasMembersAsync(alias);
        Assert.Contains(administratorSid, aliasMembers);
        var aliasInformation = await sam.GetAliasInformationAsync(alias);
        Assert.Equal((uint)aliasMembers.Count, aliasInformation.MemberCount);
        Assert.NotNull(aliasInformation.Description);

        // Disposing a handle does not say whether the server closed it.
        var (closed, status) = await rpc.CallAsync(SecurityAccountManager.CloseHandle, alias.Value);
        Assert.Equal((true, 0u), (closed.IsNull, status));
    }

    /// <summary>
    /// Sets the password of the local account <c>IRONMSRPC_TEST_ACCOUNT</c>, which is there for nothing else, to
    /// <c>IRONMSRPC_TEST_ACCOUNT_PASSWORD</c>, which is not the one it has. The account logs in with it then, and not before.
    /// </summary>
    [SkippableFact]
    public async Task SetsAPassword()
    {
        var name = LiveServer.Require("IRONMSRPC_TEST_ACCOUNT");
        var password = LiveServer.Require("IRONMSRPC_TEST_ACCOUNT_PASSWORD");
        await using var rpc = await LiveServer.ConnectPipeAsync(
            SecurityAccountManager.Pipe, SecurityAccountManager.Interface);
        var sam = new SamClient(rpc);
        await using var server = await sam.OpenServerAsync();
        var machine = (await sam.GetDomainsAsync(server)).First(d => d != "Builtin");
        var sid = await sam.LookupDomainAsync(server, machine);
        await using var domain = await sam.OpenDomainAsync(server, sid, DomainAccess.Lookup);
        var rid = (await sam.LookupNamesAsync(domain, [name]))[0].Rid;
        await using var user = await sam.OpenUserAsync(
            domain, rid, UserAccess.ForcePasswordChange | UserAccess.ReadAccount | UserAccess.ReadLogon);

        Assert.False(await LogsInAsync());
        await sam.SetUserPasswordAsync(user, password);
        Assert.True(await LogsInAsync());

        async Task<bool> LogsInAsync()
        {
            var options = LiveServer.Options with { Credential = new NetworkCredential(name, password, machine) };
            try
            {
                await using var session = await PipeConnection.ConnectAsync(
                    LiveServer.Host,
                    LocalSecurityAuthority.Pipe,
                    LocalSecurityAuthority.Interface,
                    options with { Bind = new BindConfig { AuthLevel = AuthLevel.None } });
                Assert.Equal(name, (await new LsaClient(session).GetUserNameAsync()).UserName, ignoreCase: true);
                return true;
            }
            catch (Exception e) when (e is not Xunit.Sdk.XunitException)
            {
                return false;
            }
        }
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task FindsAccounts(SecurityPackage package)
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(
            SecurityAccountManager.Pipe, SecurityAccountManager.Interface, AuthLevel.PacketPrivacy, package);
        var sam = new SamClient(rpc);
        await using var server = await sam.OpenServerAsync();
        var name = (await sam.GetDomainsAsync(server)).First(d => d != "Builtin");
        var sid = await sam.LookupDomainAsync(server, name);
        await using var domain = await sam.OpenDomainAsync(server, sid, DomainAccess.ListAccounts);

        // The display information has the same users and groups as the enumerations, whatever the pages.
        var users = new List<uint>();
        await foreach (var user in sam.GetDisplayUsersAsync(domain))
        {
            Assert.True(user.AccountControl.HasFlag(UserAccountControl.NormalAccount));
            users.Add(user.Rid);
        }

        var normal = await sam.GetUsersAsync(domain, UserAccountControl.NormalAccount);
        Assert.Equal(normal.Select(u => u.Rid).Order(), users.Order());
        var groups = new List<uint>();
        await foreach (var group in sam.GetDisplayGroupsAsync(domain))
        {
            groups.Add(group.Rid);
        }

        Assert.Equal((await sam.GetGroupsAsync(domain)).Select(g => g.Rid).Order(), groups.Order());

        // By SID, by a part of the name, and in Builtin.
        var administratorSid = sid.WithRid(WellKnownRid.Administrator);
        var bySid = await sam.FindAccountsAsync(administratorSid.ToString());
        Assert.Empty(bySid.Failures);
        var administrator = Assert.Single(bySid.Accounts);
        Assert.Equal((administratorSid, SidNameUse.User), (administrator.Sid, administrator.Kind));
        Assert.NotNull(administrator.IsDisabled);
        var byName = await sam.FindAccountsAsync(
            $@"{name}\{administrator.Name[1..].ToUpperInvariant()}", AccountKinds.Users);
        Assert.Empty(byName.Failures);
        Assert.Contains(administrator, byName.Accounts);
        var aliases = await sam.FindAccountsAsync(@"BUILTIN\", AccountKinds.Aliases);
        Assert.Empty(aliases.Failures);
        Assert.Contains(aliases.Accounts, a => a.Sid.ToString() == "S-1-5-32-544" && a.Description is not null);
        Assert.True((await sam.FindAccountsAsync("", limit: 1)).HasMore);

        // Everyone is of no domain of the server: with MS-LSAT only.
        Assert.Single((await sam.FindAccountsAsync("S-1-1-0")).Failures);
        await using var lsa = await LiveServer.ConnectPipeAsync(
            LocalSecurityAuthority.Pipe, LocalSecurityAuthority.Interface, AuthLevel.PacketPrivacy, package);
        var everyone = await sam.FindAccountsAsync("S-1-1-0", policy: new LsaClient(lsa));
        Assert.Empty(everyone.Failures);
        Assert.Equal(SidNameUse.WellKnownGroup, Assert.Single(everyone.Accounts).Kind);
    }

    /// <summary>
    /// The groups of the first administrator of a computer, whose name depends on the language, and of the user of the
    /// tests.
    /// </summary>
    [SkippableFact]
    public async Task GroupsOfAccounts()
    {
        await using var rpc = await LiveServer.ConnectPipeAsync(
            SecurityAccountManager.Pipe, SecurityAccountManager.Interface);
        await using var user = await LiveServer.ConnectPipeAsync(
            LocalSecurityAuthority.Pipe, LocalSecurityAuthority.Interface);
        var sam = new SamClient(rpc);
        var lsa = new LsaClient(user);
        await using var policy = await lsa.OpenPolicyAsync();
        var computer = await lsa.GetAccountDomainAsync(policy);
        var sid = computer.Sid!.WithRid(500);
        var name = Assert.Single(await lsa.LookupSidsAsync(policy, [sid])).DisplayName;
        var account = await sam.GetAccountGroupsAsync(name);
        Assert.Equal(sid, account!.Sid);
        Assert.Subset(
            account.GroupSids.Select(group => group.ToString()).ToHashSet(),
            new HashSet<string> { "S-1-5-32-544", "S-1-5-32-545", "S-1-5-114" });

        // The user of the tests is of the domain, unless this is its controller.
        var isLocal = string.Equals(
            (await lsa.GetUserNameAsync()).Domain, computer.Name, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(isLocal, await sam.GetLogonIdentityAsync(lsa) is not null);
    }
}
