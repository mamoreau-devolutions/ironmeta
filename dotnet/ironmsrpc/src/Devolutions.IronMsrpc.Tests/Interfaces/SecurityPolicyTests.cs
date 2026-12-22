using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;
using Lsa = Devolutions.IronMsrpc.Interfaces.SecurityPolicy.LocalSecurityAuthority;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

public class SecurityPolicyTests
{
    private static readonly ContextHandle Handle = new(0, new Guid(1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4));
    private static readonly RpcSid Domain = new(5, 21, 1, 2, 3);
    private static readonly RpcSid Administrators = new(5, 32, 544);

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    private static ReferencedDomains Domains => new()
    {
        Domains = [new() { Name = "CONTOSO", Sid = Domain }],
        MaxEntries = 32,
    };

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        string[] names = [@"CONTOSO\Administrator", "nobody"];
        RpcSid[] sids = [Domain.WithRid(500), Administrators];
        Check("OpenPolicy", Lsa.OpenPolicy2)((null, new ObjectAttributes(), 0x801));
        Check("Handle", Lsa.Close)(Handle);
        Check("Handle", Lsa.DeleteObject)(Handle);
        Check("Handle", Lsa.EnumeratePrivilegesAccount)(Handle);
        Check("Handle", Lsa.GetSystemAccessAccount)(Handle);
        Check("QueryPolicy", Lsa.QueryInformationPolicy)((Handle, 12));
        Check("LookupNames", Lsa.LookupNames)((Handle, 2, names, null, 1, 0));
        Check("LookupNames3", Lsa.LookupNames3)((Handle, 2, names, null, 4, 0, 0, 2));
        Check("LookupSids", Lsa.LookupSids)((Handle, sids, null, 1, 0));
        Check("LookupSids2", Lsa.LookupSids2)((Handle, sids, null, 4, 0, 0, 2));
        Check("GetUserName", Lsa.GetUserName)((null, null, new NamePointer()));
        Check("AccountsWithRight", Lsa.EnumerateAccountsWithUserRight)((Handle, "SeBackupPrivilege"));
        Check("AccountRights", Lsa.EnumerateAccountRights)((Handle, Administrators));
        Check("Enumerate", Lsa.EnumerateAccounts)((Handle, 3, 0x1_0000));
        Check("Enumerate", Lsa.EnumerateTrustedDomainsEx)((Handle, 3, 0x1_0000));
        Check("AddRights", Lsa.AddAccountRights)((Handle, Administrators, ["SeBatchLogonRight"]));
        Check("RemoveRights", Lsa.RemoveAccountRights)((Handle, Administrators, false, ["SeBatchLogonRight"]));
        Check("RemoveAllRights", Lsa.RemoveAccountRights)((Handle, Administrators, true, []));
        Check("Account", Lsa.CreateAccount)((Handle, Administrators, 0x1_0009));
        Check("Account", Lsa.OpenAccount)((Handle, Administrators, 0x1_0009));
        Check("SetSystemAccess", Lsa.SetSystemAccessAccount)((Handle, 0x84));
        Check("PrivilegeValue", Lsa.LookupPrivilegeValue)((Handle, "SeShutdownPrivilege"));
        Check("PrivilegeName", Lsa.LookupPrivilegeName)((Handle, new Luid(19)));

        // In two steps, for the type of the literals to come from the operation.
        Action<TRequest> Check<TRequest, TResponse>(
            string name, RpcOperation<TRequest, TResponse> operation) => request =>
        {
            var expected = SecurityPolicyVectors.Get(name, syntax);
            Assert.Equal(expected, operation.Request.Encode(syntax, request));
            Assert.Equal(expected, operation.Request.Encode(syntax, operation.Request.Decode(syntax, expected)));
            CheckHostile(operation.Request, syntax, expected);
        };
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void LookupResponses(NdrSyntax syntax)
    {
        var rids = CheckResponse("LookupNamesResponse", Lsa.LookupNames, syntax)((
            Domains,
            [
                new() { Use = SidNameUse.User, Rid = 500 },
                new() { Use = SidNameUse.Unknown, DomainIndex = -1 },
                new() { Use = SidNameUse.Unknown },
            ],
            1,
            LsaStatus.SomeNotMapped));
        Assert.Equal("CONTOSO", Assert.Single(rids.Domains!.Domains!).Name);
        Assert.Equal((500u, -1), (rids.Sids![0].Rid, rids.Sids[1].DomainIndex));

        var sids = CheckResponse("LookupNames3Response", Lsa.LookupNames3, syntax)((
            Domains,
            [
                new() { Use = SidNameUse.WellKnownGroup, Sid = new RpcSid(1, 0), Flags = 1 },
                new() { Use = SidNameUse.Unknown, DomainIndex = -1 },
            ],
            1,
            LsaStatus.SomeNotMapped));
        Assert.Equal("S-1-1-0", sids.Sids![0].Sid!.ToString());
        Assert.Null(sids.Sids[1].Sid);

        var administrator = new TranslatedName { Use = SidNameUse.User, Name = "Administrator" };
        var names = CheckResponse("LookupSidsResponse", Lsa.LookupSids, syntax)((
            Domains,
            [administrator, new() { Use = SidNameUse.Unknown, Name = "", DomainIndex = -1 }],
            1,
            LsaStatus.SomeNotMapped));
        Assert.Equal(administrator, names.Names![0]);
        administrator.Flags = 4;
        names = CheckResponse("LookupSids2Response", Lsa.LookupSids2, syntax)((
            Domains,
            [administrator, new() { Use = SidNameUse.Unknown, DomainIndex = -1 }],
            1,
            LsaStatus.SomeNotMapped));
        Assert.Equal(administrator, names.Names![0]);
        Assert.Null(names.Names[1].Name);
        names = CheckResponse("LookupDenied", Lsa.LookupSids2, syntax)((null, null, 0, LsaStatus.AccessDenied));
        Assert.Null(names.Names);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void PolicyResponses(NdrSyntax syntax)
    {
        PolicyInformation[] all =
        [
            new PolicyInformation.PrimaryDomain(new PolicyDomain { Name = "WORKGROUP" }),
            new PolicyInformation.AccountDomain(new PolicyDomain { Name = "CONTOSO", Sid = Domain }),
            new PolicyInformation.DnsDomain(new PolicyDnsDomain
            {
                Name = "CONTOSO",
                DnsDomainName = "contoso.com",
                DnsForestName = "contoso.com",
                DomainGuid = Handle.Uuid,
                Sid = Domain,
            }),
        ];
        foreach (var information in all)
        {
            Assert.Equal(
                (information, 0u),
                CheckResponse(information.GetType().Name, Lsa.QueryInformationPolicy, syntax)((information, 0)));
        }

        Assert.Null(
            CheckResponse("PolicyDenied", Lsa.QueryInformationPolicy, syntax)((null, LsaStatus.AccessDenied))
                .Information);

        Assert.Equal((Handle, 5u), CheckResponse("HandleResponse", Lsa.OpenPolicy2, syntax)((Handle, 5)));
        Assert.Equal((Handle, 5u), CheckResponse("HandleResponse", Lsa.Close, syntax)((Handle, 5)));
        Assert.Equal((Handle, 5u), CheckResponse("HandleResponse", Lsa.CreateAccount, syntax)((Handle, 5)));
        Assert.Equal((Handle, 5u), CheckResponse("HandleResponse", Lsa.OpenAccount, syntax)((Handle, 5)));
        Assert.Equal((Handle, 5u), CheckResponse("HandleResponse", Lsa.DeleteObject, syntax)((Handle, 5)));
        Assert.Equal(
            ("alice", new NamePointer { Name = "CONTOSO" }, 0u),
            CheckResponse("GetUserNameResponse", Lsa.GetUserName, syntax)(
                ("alice", new NamePointer { Name = "CONTOSO" }, 0)));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void RightsResponses(NdrSyntax syntax)
    {
        var holders = CheckResponse("AccountsWithRightResponse", Lsa.EnumerateAccountsWithUserRight, syntax)(
            ([Administrators], 0));
        Assert.Equal(Administrators, Assert.Single(holders.Accounts));
        string[] names = ["SeBackupPrivilege", "SeInteractiveLogonRight"];
        Assert.Equal(
            names, CheckResponse("AccountRightsResponse", Lsa.EnumerateAccountRights, syntax)((names, 0)).Rights);

        var accounts = CheckResponse("AccountsResponse", Lsa.EnumerateAccounts, syntax)((1, [Administrators], 0));
        Assert.Equal(Administrators, Assert.Single(accounts.Entries));
        accounts = Lsa.EnumerateAccounts.Response.Decode(syntax, SecurityPolicyVectors.Get("AccountsEnd", syntax));
        Assert.Equal((1u, 0, LsaStatus.NoMoreEntries), (accounts.Context, accounts.Entries.Length, accounts.Status));

        var trust = new TrustedDomain
        {
            Name = "fabrikam.com",
            FlatName = "FABRIKAM",
            Sid = Domain,
            Direction = TrustDirection.Bidirectional,
            Type = 2,
            Attributes = 8,
        };
        var trusts = CheckResponse("TrustsResponse", Lsa.EnumerateTrustedDomainsEx, syntax)(
            (1, [trust], LsaStatus.NoMoreEntries));
        Assert.Equal([trust], trusts.Entries);

        AccountPrivilege[] privileges =
            [new() { Luid = new Luid(19) }, new() { Luid = new Luid(20, -1), Attributes = 3 }];
        var set = CheckResponse("Privileges", Lsa.EnumeratePrivilegesAccount, syntax)(
            (new PrivilegeSet { Privileges = privileges }, 0));
        Assert.Equal(privileges, set.Privileges!.Privileges);
        Assert.Equal((7u, 0u), CheckResponse("Number", Lsa.GetSystemAccessAccount, syntax)((7, 0)));
        Assert.Equal(
            (new Luid(19), 0u),
            CheckResponse("PrivilegeValueResponse", Lsa.LookupPrivilegeValue, syntax)((new(19), 0)));
        Assert.Equal(
            ("SeShutdownPrivilege", 0u),
            CheckResponse("PrivilegeNameResponse", Lsa.LookupPrivilegeName, syntax)(("SeShutdownPrivilege", 0)));
        Assert.Equal(5u, CheckResponse("Status", Lsa.AddAccountRights, syntax)(5));
        Assert.Equal(5u, CheckResponse("Status", Lsa.RemoveAccountRights, syntax)(5));
        Assert.Equal(5u, CheckResponse("Status", Lsa.SetSystemAccessAccount, syntax)(5));
    }

    [Fact]
    public void PrivilegesOfAnAccount()
    {
        byte[] stub =
        [
            0, 0, 2, 0, // The referent ID.
            1, 0, 0, 0, // The maximum count of the array, ahead of the conformant structure.
            1, 0, 0, 0, // PrivilegeCount.
            0, 0, 0, 0, // Control.
            0x13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // SeShutdownPrivilege (19), attributes 0.
            0, 0, 0, 0,
        ];
        var (set, status) = Lsa.EnumeratePrivilegesAccount.Response.Decode(NdrSyntax.Ndr20, stub);
        Assert.Equal(0u, status);
        Assert.Equal(new Luid(19), Assert.Single(set!.Privileges).Luid);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void AttributesOfWindowsClients(NdrSyntax syntax)
    {
        // Windows clients send a quality of service, which must not shift the access that follows.
        var attributes = new ObjectAttributes
        {
            Length = 24,
            QualityOfService = new QualityOfService
            {
                Length = 12,
                ImpersonationLevel = 2,
                ContextTrackingMode = 1,
            },
        };
        var stub = Lsa.OpenPolicy2.Request.Encode(syntax, (@"\\server", attributes, 0x801));
        if (syntax == NdrSyntax.Ndr20)
        {
            Assert.Equal([12, 0, 0, 0, 2, 0, 1, 0, 1, 8, 0, 0], stub[^12..]);
        }

        Assert.Equal((@"\\server", attributes, 0x801u), Lsa.OpenPolicy2.Request.Decode(syntax, stub));

        // An object name is not understood, so refused.
        var named = SecurityPolicyVectors.Get("OpenPolicy", NdrSyntax.Ndr20);
        named[12] = 1;
        Assert.Throws<WireFormatException>(
            () => Lsa.OpenPolicy2.Request.Decode(NdrSyntax.Ndr20, (byte[])[.. named, .. new byte[8]]));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task Lookups(NdrSyntax syntax)
    {
        await using var rpc = await ConnectAsync(new TestLsa().Service, syntax);
        var client = new LsaClient(rpc);
        var policy = await client.OpenPolicyAsync();
        Assert.Equal(
            new PolicyDomain { Name = "CONTOSO", Sid = TestLsa.Contoso }, await client.GetAccountDomainAsync(policy));
        Assert.Equal("CONTOSO", (await client.GetPrimaryDomainAsync(policy)).Name);
        var dns = await client.GetDnsDomainAsync(policy);
        Assert.Equal(("contoso.example", TestLsa.DomainGuid), (dns.DnsDomainName, dns.DomainGuid));
        var (none, status) = await rpc.CallAsync(Lsa.QueryInformationPolicy, (policy.Value, (ushort)99));
        Assert.Equal((null, LsaStatus.InvalidParameter), (none, status));

        string[] names =
            [@"CONTOSO\alice", "Administrators", @"NT AUTHORITY\SYSTEM", "CONTOSO", "nobody", @"EMEA\carol"];
        AccountTranslation[] expected =
        [
            new(SidNameUse.User, "alice", "CONTOSO", TestLsa.Contoso.WithRid(1105)),
            new(SidNameUse.Alias, "Administrators", "BUILTIN", Administrators),
            new(SidNameUse.WellKnownGroup, "SYSTEM", "NT AUTHORITY", new RpcSid(5, 18)),
            new(SidNameUse.Domain, "CONTOSO", "CONTOSO", TestLsa.Contoso),
            new(SidNameUse.Unknown, "nobody", null, null),
            new(SidNameUse.Unknown, "carol", null, null),
        ];
        var translated = await client.LookupNamesV1Async(policy, names);
        Assert.Equal(expected, translated);
        Assert.True(translated[0].IsMapped && !translated[4].IsMapped);
        Assert.Equal(expected, await client.LookupNamesAsync(policy, names));
        Assert.Equal(
            [@"CONTOSO\alice", @"BUILTIN\Administrators", @"NT AUTHORITY\SYSTEM", "CONTOSO", "nobody", "carol"],
            translated.Select(t => t.DisplayName));

        // The global catalog reaches the forest.
        Assert.Equal(
            [
                new(SidNameUse.User, "carol", "EMEA", TestLsa.Emea.WithRid(2201)),
                new(SidNameUse.Domain, "EMEA", "EMEA", TestLsa.Emea),
            ],
            await client.LookupNamesAsync(policy, [@"EMEA\carol", "EMEA"], LookupLevel.GlobalCatalog));

        // Nothing found is still an answer.
        Assert.All(await client.LookupNamesV1Async(policy, ["ghost", @"CONTOSO\ghost"]), t => Assert.False(t.IsMapped));

        var unknown = new RpcSid(5, 21, 9, 9, 9, 500);
        var carol = TestLsa.Emea.WithRid(2201);
        RpcSid[] sids =
        [
            TestLsa.Contoso.WithRid(512), new(5, 32, 551), TestLsa.Contoso.WithRid(1000), unknown, carol,
        ];
        foreach (var level in Enum.GetValues<LookupLevel>())
        {
            expected =
            [
                new(SidNameUse.Group, "Domain Admins", "CONTOSO", sids[0]),
                new(SidNameUse.Alias, "Backup Operators", "BUILTIN", sids[1]),
                new(SidNameUse.Computer, "DC1$", "CONTOSO", sids[2]),
                new(SidNameUse.Unknown, "S-1-5-21-9-9-9-500", null, unknown),
                level == LookupLevel.GlobalCatalog
                    ? new(SidNameUse.User, "carol", "EMEA", carol)
                    : new(SidNameUse.Unknown, carol.ToString(), null, carol),
            ];
            Assert.Equal(expected, await client.LookupSidsV1Async(policy, sids, level));
            Assert.Equal(expected, await client.LookupSidsAsync(policy, sids, level));
        }

        Assert.Equal(("alice", "EXAMPLE"), await client.GetUserNameAsync());

        var backup = await client.GetPrivilegeValueAsync(policy, "SeBackupPrivilege");
        Assert.Equal(new Luid(17), backup);
        Assert.Equal("SeBackupPrivilege", await client.GetPrivilegeNameAsync(policy, backup));
        await FailsAsync(
            LsaStatus.NoSuchPrivilege, () => client.GetPrivilegeValueAsync(policy, "SeMadeUpPrivilege"));
        await FailsAsync(LsaStatus.NoSuchPrivilege, () => client.GetPrivilegeNameAsync(policy, new Luid(17, 1)));
        Assert.Equal(TestLsa.Trusts, await client.GetTrustedDomainsAsync(policy));

        var closed = policy.Value;
        await policy.DisposeAsync();
        await policy.DisposeAsync();
        Assert.Throws<ObjectDisposedException>(() => policy.Value);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.LookupSidsAsync(policy, sids));
        Assert.Equal(LsaStatus.InvalidHandle, (await rpc.CallAsync(Lsa.Close, closed)).Status);

        // A policy opened without the access that each call needs.
        await using var narrow = await client.OpenPolicyAsync(PolicyAccess.ViewLocalInformation);
        await FailsAsync(LsaStatus.AccessDenied, () => client.LookupNamesV1Async(narrow, ["alice"]));
        await FailsAsync(LsaStatus.AccessDenied, () => client.LookupSidsAsync(narrow, sids));
        await FailsAsync(
            LsaStatus.AccessDenied, () => client.GetAccountsWithRightAsync(narrow, "SeBackupPrivilege"));
        await FailsAsync(
            LsaStatus.AccessDenied,
            () => client.AddAccountRightsAsync(narrow, TestLsa.Contoso.WithRid(1106), ["SeBatchLogonRight"]));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task AccountRights(NdrSyntax syntax)
    {
        var lsa = new TestLsa();
        await using var rpc = await ConnectAsync(lsa.Service, syntax);
        var client = new LsaClient(rpc);
        var policy = await client.OpenPolicyAsync(
            PolicyAccess.ViewLocalInformation | PolicyAccess.LookupNames | PolicyAccess.CreateAccount);
        var backupOperators = new RpcSid(5, 32, 551);
        var bob = TestLsa.Contoso.WithRid(1106);

        // In two pages.
        Assert.Equal(
            [Administrators, new RpcSid(5, 32, 545), backupOperators], await client.GetAccountsAsync(policy));
        Assert.Equal(
            [Administrators, backupOperators], await client.GetAccountsWithRightAsync(policy, "SeBackupPrivilege"));
        Assert.Equal(
            [Administrators], await client.GetAccountsWithRightAsync(policy, "SeRemoteInteractiveLogonRight"));
        Assert.Empty(await client.GetAccountsWithRightAsync(policy, "SeServiceLogonRight"));
        await FailsAsync(
            LsaStatus.NoSuchPrivilege, () => client.GetAccountsWithRightAsync(policy, "SeMadeUpRight"));
        Assert.Equal(
            [
                "SeBackupPrivilege", "SeRestorePrivilege", "SeShutdownPrivilege", "SeInteractiveLogonRight",
                "SeBatchLogonRight",
            ],
            await client.GetAccountRightsAsync(policy, backupOperators));
        Assert.Empty(await client.GetAccountRightsAsync(policy, bob));

        // Rights given to bob create his account object; taking them all away deletes it.
        await client.AddAccountRightsAsync(policy, bob, ["SeBatchLogonRight", "SeShutdownPrivilege"]);
        await client.AddAccountRightsAsync(policy, bob, ["SeServiceLogonRight"]);
        Assert.Equal(
            ["SeShutdownPrivilege", "SeBatchLogonRight", "SeServiceLogonRight"],
            await client.GetAccountRightsAsync(policy, bob));
        Assert.Equal([bob], await client.GetAccountsWithRightAsync(policy, "SeServiceLogonRight"));
        await FailsAsync(
            LsaStatus.NoSuchPrivilege, () => client.AddAccountRightsAsync(policy, bob, ["SeMadeUpRight"]));
        await client.RemoveAccountRightsAsync(policy, bob, ["SeServiceLogonRight", "SeShutdownPrivilege"]);
        Assert.Equal(["SeBatchLogonRight"], await client.GetAccountRightsAsync(policy, bob));
        await client.RemoveAccountRightsAsync(policy, bob, ["SeBatchLogonRight"]);
        Assert.Equal(3, (await client.GetAccountsAsync(policy)).Count);
        await FailsAsync(LsaStatus.ObjectNameNotFound, () => client.RemoveAllAccountRightsAsync(policy, bob));
        await client.AddAccountRightsAsync(policy, bob, ["SeBatchLogonRight"]);
        await client.RemoveAllAccountRightsAsync(policy, bob);
        Assert.Empty(await client.GetAccountRightsAsync(policy, bob));

        // An account object by hand.
        await FailsAsync(
            LsaStatus.ObjectNameNotFound, () => client.OpenAccountAsync(policy, bob, LsaAccountAccess.View));
        const LsaAccountAccess Wanted =
            LsaAccountAccess.View | LsaAccountAccess.AdjustSystemAccess | LsaAccountAccess.Delete;
        var account = await client.CreateAccountAsync(policy, bob, Wanted);
        await FailsAsync(LsaStatus.ObjectNameCollision, () => client.CreateAccountAsync(policy, bob, Wanted));
        Assert.Empty(await client.GetAccountPrivilegesAsync(account));
        Assert.Equal(SystemAccess.None, await client.GetSystemAccessAsync(account));
        await client.SetSystemAccessAsync(account, SystemAccess.Network | SystemAccess.DenyNetwork);
        Assert.Equal(
            ["SeNetworkLogonRight", "SeDenyNetworkLogonRight"], await client.GetAccountRightsAsync(policy, bob));
        await client.AddAccountRightsAsync(policy, bob, ["SeDebugPrivilege"]);
        var privilege = Assert.Single(await client.GetAccountPrivilegesAsync(account));
        Assert.Equal("SeDebugPrivilege", await client.GetPrivilegeNameAsync(policy, privilege.Luid));
        var deleted = account.Value;
        await client.DeleteAccountAsync(account);
        await account.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.GetSystemAccessAsync(account));
        Assert.Empty(await client.GetAccountRightsAsync(policy, bob));
        Assert.Equal(LsaStatus.InvalidHandle, (await rpc.CallAsync(Lsa.GetSystemAccessAccount, deleted)).Status);

        // An account handle that only views.
        var viewer = await client.OpenAccountAsync(policy, backupOperators, LsaAccountAccess.View);
        Assert.Equal(
            [17u, 18u, 19u], (await client.GetAccountPrivilegesAsync(viewer)).Select(p => p.Luid.LowPart));
        Assert.Equal(SystemAccess.Interactive | SystemAccess.Batch, await client.GetSystemAccessAsync(viewer));
        await FailsAsync(LsaStatus.AccessDenied, () => client.SetSystemAccessAsync(viewer, SystemAccess.None));
        await FailsAsync(LsaStatus.AccessDenied, () => client.DeleteAccountAsync(viewer));

        // The failed deletion left it open.
        await viewer.DisposeAsync();
        await policy.DisposeAsync();
        Assert.Equal(0, lsa.OpenHandles);

        var fault = await Assert.ThrowsAsync<RpcException>(() => rpc.CallAsync(Lsa.Interface, 3, _ => { }, _ => 0));
        Assert.Equal((RpcError.Fault, RpcStatus.NcaSOpRngError), (fault.Error, fault.Status));
    }

    [Fact]
    public async Task LookupsOfAnyLength()
    {
        // The second batch finds nothing and returns nothing, and the third one stops short.
        var batches = new List<int>();
        var service = Opening().Serve(Lsa.LookupSids2, (_, request) =>
        {
            batches.Add(request.Sids.Length);
            var found = request.Sids
                .Select(s => new TranslatedName { Use = SidNameUse.User, Name = $"u{s!.SubAuthority[^1]}" });
            return batches.Count switch
            {
                1 => (Domains, [.. found], 1000, 0),
                2 => (null, null, 0, LsaStatus.NoneMapped),
                _ => (Domains, [.. found.Take(1)], 1, LsaStatus.SomeNotMapped),
            };
        }).Serve(Lsa.LookupNames3, (_, request) =>
        {
            batches.Add(request.Names.Length);
            Assert.Equal((uint)request.Names.Length, request.Count);
            return (null, null, 0, LsaStatus.NoneMapped);
        });
        await using var rpc = await TestServer.ConnectAsync(service);
        var client = new LsaClient(rpc);
        await using var policy = await client.OpenPolicyAsync();
        RpcSid[] sids = [.. Enumerable.Range(0, 2010).Select(i => Domain.WithRid((uint)i))];
        var translations = await client.LookupSidsAsync(policy, sids);
        Assert.Equal([1000, 1000, 10], batches);
        Assert.Equal(sids, translations.Select(t => t.Sid!));
        Assert.Equal(@"CONTOSO\u999", translations[999].DisplayName);
        Assert.Equal(new AccountTranslation(SidNameUse.Unknown, "", null, sids[1000]), translations[1000]);
        Assert.Equal(sids[1000].ToString(), translations[1000].DisplayName);
        Assert.Equal(@"CONTOSO\u2000", translations[2000].DisplayName);
        Assert.All(translations.Skip(2001), t => Assert.False(t.IsMapped));

        batches.Clear();
        var names = await client.LookupNamesAsync(policy, [.. Enumerable.Range(0, 1001).Select(i => $@"D\n{i}")]);
        Assert.Equal([1000, 1], batches);
        Assert.Equal(new AccountTranslation(SidNameUse.Unknown, "n1000", null, null), names[1000]);

        // Nothing to look up is no call.
        batches.Clear();
        Assert.Empty(await client.LookupSidsAsync(policy, []));
        Assert.Empty(batches);
        await Assert.ThrowsAsync<ArgumentException>(() => client.LookupSidsAsync(policy, [null!]));
    }

    [Fact]
    public async Task HostileLookups()
    {
        var domain = new PolicyDomain { Name = "D", Sid = Domain };
        TranslatedRid[] sids = [];
        var service = Opening()
            .Serve(
                Lsa.LookupNames,
                (_, _) => (new ReferencedDomains { Domains = [domain] }, (TranslatedRid[]?)sids, 9u, 0u))
            .Serve(
                Lsa.QueryInformationPolicy,
                (_, _) => ((PolicyInformation?)new PolicyInformation.PrimaryDomain(domain), 0u))
            .Serve(Lsa.GetUserName, (_, _) => ((string?)null, (NamePointer?)null, 0u));
        await using var rpc = await TestServer.ConnectAsync(service);
        var client = new LsaClient(rpc);
        await using var policy = await client.OpenPolicyAsync();

        // Domains out of range, and more translations than names. A name unknown to its domain has no SID.
        foreach (var index in (int[])[-1, 1, int.MinValue, int.MaxValue])
        {
            sids = [new() { Use = SidNameUse.User, Rid = 500, DomainIndex = index }, new(), new()];
            var found = Assert.Single(await client.LookupNamesV1Async(policy, ["a"]));
            Assert.Equal(new AccountTranslation(SidNameUse.User, "a", null, null), found);
        }

        sids = [new() { Use = SidNameUse.Unknown }];
        Assert.Equal(
            [new AccountTranslation(SidNameUse.Unknown, "a", "D", null)],
            await client.LookupNamesV1Async(policy, [@"D\a"]));

        // The SID of a domain with no room for a RID.
        sids = [new() { Use = SidNameUse.User, Rid = 500 }];
        domain.Sid = new RpcSid(5, new uint[255]);
        await Assert.ThrowsAsync<WireFormatException>(() => client.LookupNamesV1Async(policy, ["a"]));
        domain.Sid = Domain;

        // Something else than what was asked for, or nothing.
        await Assert.ThrowsAsync<WireFormatException>(() => client.GetAccountDomainAsync(policy));
        await Assert.ThrowsAsync<WireFormatException>(() => client.GetUserNameAsync());
    }

    [Fact]
    public async Task EnumerationsThatDoNotEnd()
    {
        (uint Context, RpcSid?[] Entries, uint Status) page = default;
        var calls = 0;
        var service = Opening().Serve(Lsa.EnumerateAccounts, (_, _) =>
        {
            Assert.True(++calls < 100);
            return page;
        });
        await using var rpc = await TestServer.ConnectAsync(service);
        var client = new LsaClient(rpc);
        await using var policy = await client.OpenPolicyAsync();

        // The same context again, or no entry: the next page would be the same.
        page = (0, [Administrators], 0);
        Assert.Equal([Administrators], await client.GetAccountsAsync(policy));
        page = (5, [], 0);
        Assert.Empty(await client.GetAccountsAsync(policy));
        page = (0, [Administrators], LsaStatus.MoreEntries);
        await FailsAsync(LsaStatus.MoreEntries, () => client.GetAccountsAsync(policy));
        page = (5, [], LsaStatus.MoreEntries);
        await FailsAsync(LsaStatus.MoreEntries, () => client.GetAccountsAsync(policy));

        // A page with the end, and entries without a SID.
        page = (5, [Administrators, null], LsaStatus.NoMoreEntries);
        Assert.Equal([Administrators], await client.GetAccountsAsync(policy));
        page = (5, [Administrators], LsaStatus.AccessDenied);
        await FailsAsync(LsaStatus.AccessDenied, () => client.GetAccountsAsync(policy));
        Assert.Equal(6, calls);
    }

    [Fact]
    public async Task EnumerationsThatGrow()
    {
        // Always a new context: the client stops at its limit.
        var entries = new RpcSid?[100_000];
        var service = Opening().Serve(
            Lsa.EnumerateAccounts, (_, request) => (request.Context + 1, entries, LsaStatus.MoreEntries));
        await using var rpc = await TestServer.ConnectAsync(service);
        var client = new LsaClient(rpc);
        await using var policy = await client.OpenPolicyAsync();
        await Assert.ThrowsAsync<WireFormatException>(() => client.GetAccountsAsync(policy));
    }

    private static RpcService Opening() => new RpcService(Lsa.Interface)
        .Serve(Lsa.OpenPolicy2, (_, _) => (Handle, 0u))
        .Serve(Lsa.Close, (_, _) => (default(ContextHandle), 0u));

    /// <summary>With NTLM and packet privacy.</summary>
    private static async Task<RpcClient> ConnectAsync(IRpcService service, NdrSyntax syntax)
    {
        var options = new RpcServerOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MinimumAuthLevel = AuthLevel.PacketPrivacy,
        };
        var config = new BindConfig(service.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 };
        var rpc = await TestServer.ConnectAsync(new RpcServer([service], options), TestServer.Authenticated(config));
        Assert.Equal(syntax, rpc.Context(service.Interface).Syntax);
        return rpc;
    }

    private static async Task FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    /// <summary>Checks what the response encodes to, and returns it decoded.</summary>
    private static Func<TResponse, TResponse> CheckResponse<TRequest, TResponse>(
        string name, RpcOperation<TRequest, TResponse> operation, NdrSyntax syntax) => response =>
    {
        var expected = SecurityPolicyVectors.Get(name, syntax);
        Assert.Equal(expected, operation.Response.Encode(syntax, response));
        CheckHostile(operation.Response, syntax, expected);
        return operation.Response.Decode(syntax, expected);
    };

    /// <summary>A stub cut short or with a wrong byte decodes to something, or fails as malformed.</summary>
    private static void CheckHostile<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        for (var i = 0; i < stub.Length; i++)
        {
            Assert.ThrowsAny<WireFormatException>(() => parameters.Decode(syntax, stub.AsMemory(0, i)));
            foreach (var value in (byte[])[0, 1, 0x7F, 0x80, 0xFF])
            {
                var changed = (byte[])stub.Clone();
                changed[i] = value;
                try
                {
                    parameters.Decode(syntax, changed);
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }

    /// <summary>The LSA of a domain controller, in memory, which checks the access of its handles.</summary>
    private sealed class TestLsa
    {
        public static readonly RpcSid Contoso = new(5, 21, 1_000_001, 2_000_002, 3_000_003);

        /// <summary>A domain of the forest, reached through the global catalog only.</summary>
        public static readonly RpcSid Emea = new(5, 21, 4_000_004, 5_000_005, 6_000_006);
        public static readonly Guid DomainGuid = new("15a00001-0002-0003-0404-040404040404");

        public static readonly TrustedDomain[] Trusts =
        [
            Trust("emea.contoso.example", "EMEA", Emea, TrustDirection.Bidirectional, 0x20),
            Trust("fabrikam.example", "FABRIKAM", new RpcSid(5, 21, 7, 8, 9), TrustDirection.Outbound, 8),
            Trust("legacy.example", "LEGACY", new RpcSid(5, 21, 10, 11, 12), TrustDirection.Inbound, 0),
        ];

        /// <summary>Entries of a page: every enumeration takes several calls.</summary>
        private const int PageSize = 2;

        private static readonly PolicyDomain[] KnownDomains =
        [
            new() { Name = "CONTOSO", Sid = Contoso },
            new() { Name = "BUILTIN", Sid = new RpcSid(5, 32) },
            new() { Name = "NT AUTHORITY", Sid = new RpcSid(5) },
            new() { Name = "EMEA", Sid = Emea },
        ];

        private static readonly (int Domain, string Name, uint Rid, SidNameUse Use)[] KnownAccounts =
        [
            (0, "alice", 1105, SidNameUse.User),
            (0, "bob", 1106, SidNameUse.User),
            (0, "Domain Admins", 512, SidNameUse.Group),
            (0, "DC1$", 1000, SidNameUse.Computer),
            (1, "Administrators", 544, SidNameUse.Alias),
            (1, "Users", 545, SidNameUse.Alias),
            (1, "Backup Operators", 551, SidNameUse.Alias),
            (2, "SYSTEM", 18, SidNameUse.WellKnownGroup),
            (3, "carol", 2201, SidNameUse.User),
        ];

        private static readonly (string Name, uint Value)[] Privileges =
        [
            ("SeBackupPrivilege", 17),
            ("SeRestorePrivilege", 18),
            ("SeShutdownPrivilege", 19),
            ("SeDebugPrivilege", 20),
            ("SeChangeNotifyPrivilege", 23),
        ];

        private static readonly (string Name, SystemAccess Bit)[] LogonRights =
        [
            ("SeInteractiveLogonRight", SystemAccess.Interactive),
            ("SeNetworkLogonRight", SystemAccess.Network),
            ("SeBatchLogonRight", SystemAccess.Batch),
            ("SeServiceLogonRight", SystemAccess.Service),
            ("SeRemoteInteractiveLogonRight", SystemAccess.RemoteInteractive),
            ("SeDenyNetworkLogonRight", SystemAccess.DenyNetwork),
        ];

        private readonly Dictionary<ContextHandle, (RpcSid? Account, uint Access)> _handles = [];
        private readonly List<Rights> _rights =
        [
            new(new RpcSid(5, 32, 544), [17, 18, 19, 20])
            {
                Access = SystemAccess.Interactive | SystemAccess.Network | SystemAccess.Batch
                    | SystemAccess.RemoteInteractive,
            },
            new(new RpcSid(5, 32, 545), [19, 23]) { Access = SystemAccess.Interactive | SystemAccess.Network },
            new(new RpcSid(5, 32, 551), [17, 18, 19]) { Access = SystemAccess.Interactive | SystemAccess.Batch },
        ];

        private int _lastHandle;

        public TestLsa() => Service = new RpcService(Lsa.Interface)
            .Serve(Lsa.OpenPolicy2, (_, r) => (Open(null, r.DesiredAccess), 0u))
            .Serve(Lsa.Close, (_, h) => _handles.Remove(h) ? (default, 0) : (h, LsaStatus.InvalidHandle))
            .Serve(Lsa.QueryInformationPolicy, (_, r) => Query(r.Policy, r.Class))
            .Serve(Lsa.LookupNames, (_, r) =>
            {
                var (domains, found, mapped, status) = Lookup(r.Policy, r.Names, n => Find(n!, r.Level));
                return (
                    domains,
                    found?.Select(f => new TranslatedRid
                    {
                        Use = f.Use,
                        Rid = f.Use is SidNameUse.Domain or SidNameUse.Unknown ? 0 : f.Sid!.SubAuthority[^1],
                        DomainIndex = f.Domain,
                    }).ToArray(),
                    mapped,
                    status);
            })
            .Serve(Lsa.LookupNames3, (_, r) =>
            {
                Assert.Equal((0u, Lsa.ClientRevision), (r.Options, r.ClientRevision));
                var (domains, found, mapped, status) = Lookup(r.Policy, r.Names, n => Find(n!, r.Level));
                return (
                    domains,
                    found?.Select(f => new TranslatedSid { Use = f.Use, Sid = f.Sid, DomainIndex = f.Domain })
                        .ToArray(),
                    mapped,
                    status);
            })
            .Serve(Lsa.LookupSids, (_, r) => LookupSids(r.Policy, r.Sids, r.Level))
            .Serve(Lsa.LookupSids2, (_, r) => LookupSids(r.Policy, r.Sids, r.Level))
            .Serve(Lsa.GetUserName, (call, r) =>
            {
                var client = call.Client!.Split('\\');
                return ((string?)client[1], r.DomainName is null ? null : new NamePointer { Name = client[0] }, 0u);
            })
            .Serve(Lsa.EnumerateAccountsWithUserRight, (_, r) => WithRight(r.Policy, r.Right!))
            .Serve(Lsa.EnumerateAccountRights, (_, r) =>
                Check(r.Policy, (uint)PolicyAccess.LookupNames) is var status and not 0 ? ([], status)
                : Find(r.Sid) is { } rights ? (rights.Names, 0)
                : ([], LsaStatus.ObjectNameNotFound))
            .Serve(Lsa.EnumerateAccounts, (_, r) => Page(r.Policy, r.Context, _rights.ConvertAll(a => (RpcSid?)a.Sid)))
            .Serve(Lsa.EnumerateTrustedDomainsEx, (_, r) => Page(r.Policy, r.Context, Trusts))
            .Serve(Lsa.AddAccountRights, (_, r) => Add(r.Policy, r.Sid, r.Rights))
            .Serve(Lsa.RemoveAccountRights, (_, r) => Remove(r.Policy, r.Sid, r.All, r.Rights))
            .Serve(Lsa.CreateAccount, (_, r) =>
            {
                if (Check(r.Policy, (uint)PolicyAccess.CreateAccount) is var status and not 0)
                {
                    return (default, status);
                }

                if (Find(r.Sid) is not null)
                {
                    return (default, LsaStatus.ObjectNameCollision);
                }

                _rights.Add(new Rights(r.Sid, []));
                return (Open(r.Sid, r.DesiredAccess), 0u);
            })
            .Serve(Lsa.OpenAccount, (_, r) =>
                Check(r.Policy, 0) is var status and not 0 ? (default, status)
                : Find(r.Sid) is null ? (default, LsaStatus.ObjectNameNotFound)
                : (Open(r.Sid, r.DesiredAccess), 0u))
            .Serve(Lsa.EnumeratePrivilegesAccount, (_, h) =>
                Account(h, LsaAccountAccess.View, out var status) is not { } rights ? (null, status)
                : (new PrivilegeSet
                {
                    Privileges = [.. rights.Privileges.Select(p => new AccountPrivilege { Luid = new Luid(p) })],
                }, 0u))
            .Serve(Lsa.GetSystemAccessAccount, (_, h) =>
                ((uint)(Account(h, LsaAccountAccess.View, out var status)?.Access ?? 0), status))
            .Serve(Lsa.SetSystemAccessAccount, (_, r) =>
            {
                if (Account(r.Account, LsaAccountAccess.AdjustSystemAccess, out var status) is { } rights)
                {
                    rights.Access = (SystemAccess)r.SystemAccess;
                }

                return status;
            })
            .Serve(Lsa.DeleteObject, (_, h) =>
            {
                if (Account(h, LsaAccountAccess.Delete, out var status) is not { } rights)
                {
                    return (h, status);
                }

                _rights.Remove(rights);
                _handles.Remove(h);
                return (default, 0);
            })
            .Serve(Lsa.LookupPrivilegeValue, (_, r) =>
                Check(r.Policy, (uint)PolicyAccess.LookupNames) is var status and not 0 ? (default, status)
                : Privilege(r.Name) is { } value ? (new Luid(value), 0u)
                : (default, LsaStatus.NoSuchPrivilege))
            .Serve(Lsa.LookupPrivilegeName, (_, r) =>
                Check(r.Policy, (uint)PolicyAccess.LookupNames) is var status and not 0 ? (null, status)
                : Privileges.FirstOrDefault(p => new Luid(p.Value) == r.Value).Name is { } name ? (name, 0u)
                : (null, LsaStatus.NoSuchPrivilege));

        public RpcService Service { get; }

        public int OpenHandles => _handles.Count;

        private static TrustedDomain Trust(
            string name, string flatName, RpcSid sid, TrustDirection direction, uint attributes) => new()
            {
                Name = name,
                FlatName = flatName,
                Sid = sid,
                Direction = direction,
                Type = 2,
                Attributes = attributes,
            };

        private static bool Same(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

        private static uint? Privilege(string? name) =>
            Privileges.FirstOrDefault(p => Same(p.Name, name)) is { Name: not null } found ? found.Value : null;

        private static SystemAccess LogonRight(string? name) => LogonRights.FirstOrDefault(r => Same(r.Name, name)).Bit;

        private static bool IsKnown(string? right) =>
            Privilege(right) is not null || LogonRight(right) != SystemAccess.None;

        private static bool IsReachable(int domain, ushort level) =>
            domain != 3 || level == (ushort)LookupLevel.GlobalCatalog;

        /// <summary>A name: that of a domain, or of an account of one.</summary>
        private static Found? Find(string name, ushort level)
        {
            var slash = name.IndexOf('\\');
            var domain = Array.FindIndex(KnownDomains, d => Same(d.Name, slash < 0 ? name : name[..slash]));
            if (slash < 0 && domain >= 0)
            {
                return IsReachable(domain, level)
                    ? new Found(SidNameUse.Domain, name, KnownDomains[domain].Sid, domain)
                    : null;
            }

            return Find((d, a) => (slash < 0 || d == domain) && Same(a.Name, name[(slash + 1)..]), level);
        }

        private static Found? Find(Func<int, Found, bool> predicate, ushort level) => KnownAccounts
            .Where(a => IsReachable(a.Domain, level))
            .Select(a => new Found(a.Use, a.Name, KnownDomains[a.Domain].Sid!.WithRid(a.Rid), a.Domain))
            .FirstOrDefault(f => predicate(f.Domain, f));

        private ContextHandle Open(RpcSid? account, uint access)
        {
            var handle = new ContextHandle(0, new Guid(++_lastHandle, 0x4C53, 0x4100, 8, 0, 0, 0, 0, 0, 0, 8));
            _handles.Add(handle, (account, access));
            return handle;
        }

        private Rights? Find(RpcSid sid) => _rights.Find(r => r.Sid.Equals(sid));

        /// <summary>The status of a call that needs this access to the policy.</summary>
        private uint Check(ContextHandle policy, uint access) =>
            !_handles.TryGetValue(policy, out var open) || open.Account is not null ? LsaStatus.InvalidHandle
            : (open.Access & access) != access ? LsaStatus.AccessDenied
            : 0;

        private Rights? Account(ContextHandle handle, LsaAccountAccess access, out uint status)
        {
            var isOpen = _handles.TryGetValue(handle, out var open) && open.Account is not null;
            var rights = isOpen ? Find(open.Account!) : null;
            status = !isOpen ? LsaStatus.InvalidHandle
                : (open.Access & (uint)access) != (uint)access ? LsaStatus.AccessDenied
                : rights is null ? LsaStatus.ObjectNameNotFound
                : 0;
            return status == 0 ? rights : null;
        }

        private (PolicyInformation? Information, uint Status) Query(ContextHandle policy, ushort level)
        {
            if (Check(policy, (uint)PolicyAccess.ViewLocalInformation) is var status and not 0)
            {
                return (null, status);
            }

            return level switch
            {
                3 => (new PolicyInformation.PrimaryDomain(KnownDomains[0]), 0),
                5 => (new PolicyInformation.AccountDomain(KnownDomains[0]), 0),
                12 => (
                    new PolicyInformation.DnsDomain(new PolicyDnsDomain
                    {
                        Name = "CONTOSO",
                        DnsDomainName = "contoso.example",
                        DnsForestName = "contoso.example",
                        DomainGuid = DomainGuid,
                        Sid = Contoso,
                    }),
                    0),
                _ => (null, LsaStatus.InvalidParameter),
            };
        }

        /// <summary>Finds everything, with the domains that are referred to by index.</summary>
        private (ReferencedDomains? Domains, Found[]? Found, uint Mapped, uint Status) Lookup<T>(
            ContextHandle policy, T[] keys, Func<T, Found?> find)
        {
            if (Check(policy, (uint)PolicyAccess.LookupNames) is var status and not 0)
            {
                return (null, null, 0, status);
            }

            var domains = new List<int>();
            var mapped = 0u;
            var found = keys.Select(key =>
            {
                if (find(key) is not { } entry)
                {
                    // Windows names an unknown SID with its text.
                    return new Found(SidNameUse.Unknown, key!.ToString()!, null, -1);
                }

                mapped++;
                if (!domains.Contains(entry.Domain))
                {
                    domains.Add(entry.Domain);
                }

                return entry with { Domain = domains.IndexOf(entry.Domain) };
            }).ToArray();
            return (
                new ReferencedDomains { Domains = [.. domains.Select(d => KnownDomains[d])], MaxEntries = 32 },
                found,
                mapped,
                mapped == keys.Length ? 0 : mapped == 0 ? LsaStatus.NoneMapped : LsaStatus.SomeNotMapped);
        }

        private (ReferencedDomains? Domains, TranslatedName[]? Names, uint Mapped, uint Status) LookupSids(
            ContextHandle policy, RpcSid?[] sids, ushort level)
        {
            var (domains, found, mapped, status) = Lookup(policy, sids, s => Find((_, a) => a.Sid!.Equals(s), level));
            return (
                domains,
                found?.Select(f => new TranslatedName { Use = f.Use, Name = f.Name, DomainIndex = f.Domain }).ToArray(),
                mapped,
                status);
        }

        private (RpcSid?[] Accounts, uint Status) WithRight(ContextHandle policy, string right)
        {
            const PolicyAccess Needed = PolicyAccess.ViewLocalInformation | PolicyAccess.LookupNames;
            if (Check(policy, (uint)Needed) is var status and not 0)
            {
                return ([], status);
            }

            if (!IsKnown(right))
            {
                return ([], LsaStatus.NoSuchPrivilege);
            }

            RpcSid?[] holders = [.. _rights.Where(r => r.Names.Any(n => Same(n, right))).Select(r => r.Sid)];
            return (holders, holders.Length == 0 ? LsaStatus.NoMoreEntries : 0);
        }

        private (uint Context, T[] Entries, uint Status) Page<T>(
            ContextHandle policy, uint context, IReadOnlyList<T> all)
        {
            if (Check(policy, (uint)PolicyAccess.ViewLocalInformation) is var status and not 0)
            {
                return (context, [], status);
            }

            T[] page = [.. all.Skip((int)context).Take(PageSize)];
            return (context + (uint)page.Length, page, page.Length == 0 ? LsaStatus.NoMoreEntries : 0);
        }

        private uint Add(ContextHandle policy, RpcSid sid, string?[] names)
        {
            if (Check(policy, (uint)PolicyAccess.CreateAccount) is var status and not 0)
            {
                return status;
            }

            if (!names.All(IsKnown))
            {
                return LsaStatus.NoSuchPrivilege;
            }

            var rights = Find(sid);
            if (rights is null)
            {
                _rights.Add(rights = new Rights(sid, []));
            }

            foreach (var name in names)
            {
                rights.Access |= LogonRight(name);
                if (Privilege(name) is { } value)
                {
                    rights.Privileges.Add(value);
                }
            }

            return 0;
        }

        private uint Remove(ContextHandle policy, RpcSid sid, bool all, string?[] names)
        {
            if (Check(policy, (uint)PolicyAccess.LookupNames) is var status and not 0)
            {
                return status;
            }

            if (Find(sid) is not { } rights)
            {
                return LsaStatus.ObjectNameNotFound;
            }

            foreach (var name in names)
            {
                rights.Access &= ~LogonRight(name);
                rights.Privileges.RemoveWhere(p => p == Privilege(name));
            }

            // An account object with nothing left goes away.
            if (all || rights.Names.Length == 0)
            {
                _rights.Remove(rights);
            }

            return 0;
        }

        private sealed record Found(SidNameUse Use, string Name, RpcSid? Sid, int Domain);

        /// <summary>An account object: what a SID was given.</summary>
        private sealed class Rights(RpcSid sid, uint[] privileges)
        {
            public RpcSid Sid => sid;

            public SortedSet<uint> Privileges { get; } = [.. privileges];

            public SystemAccess Access { get; set; }

            public string[] Names =>
            [
                .. TestLsa.Privileges.Where(p => Privileges.Contains(p.Value)).Select(p => p.Name),
                .. LogonRights.Where(r => Access.HasFlag(r.Bit)).Select(r => r.Name),
            ];
        }
    }
}
