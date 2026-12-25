using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;
using Lsa = Devolutions.IronMsrpc.Interfaces.SecurityPolicy.LocalSecurityAuthority;
using Sam = Devolutions.IronMsrpc.Interfaces.Accounts.SecurityAccountManager;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The display information of accounts, whose bytes are worked out from the IDL of MS-SAMR 6, and the search over it,
/// on a server in memory.
/// </summary>
public class AccountSearchTests
{
    private static readonly ContextHandle Handle = new(0, new Guid(1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4));

    /// <summary>The 20 bytes of <see cref="Handle"/>.</summary>
    private static readonly byte[] HandleBytes = [0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 3, 0, 4, 4, 4, 4, 4, 4, 4, 4];

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void DisplayRequest(NdrSyntax syntax)
    {
        Assert.Equal(51, Sam.QueryDisplayInformation3.Opnum);

        // The class has 2 bytes and padding in NDR20, and 4 bytes in NDR64.
        byte[] expected = [.. HandleBytes, 3, 0, 0, 0, 7, 0, 0, 0, 0xE8, 3, 0, 0, 0, 0, 1, 0];
        var parameters = Sam.QueryDisplayInformation3.Request;
        Assert.Equal(expected, parameters.Encode(syntax, (Handle, 3, 7, 1000, 0x10000)));
        Assert.Equal((Handle, 3, 7u, 1000u, 0x10000u), parameters.Decode(syntax, expected));
        CheckHostile(parameters, syntax, expected);
    }

    [Fact]
    public void DisplayResponses()
    {
        // Both totals, the class, the count, a referent, the maximum count, then the structures: the index, the RID,
        // the account control or the attributes, and the strings (Length, MaximumLength, referent), whose characters
        // follow.
        var user = new DisplayUser
        {
            Index = 1,
            Rid = 500,
            AccountControl = UserAccountControl.NormalAccount | UserAccountControl.AccountDisabled,
            Name = "a",
            Description = "bc",
        };
        var users = new DisplayInfoBuffer.Users([user]);
        Check(
            NdrSyntax.Ndr20,
            users,
            [
                9, 0, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0,
                1, 0, 0, 0, 0xF4, 1, 0, 0, 0x11, 0, 0, 0,
                2, 0, 2, 0, 4, 0, 2, 0, 4, 0, 4, 0, 8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, (byte)'a', 0, 0, 0,
                2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, (byte)'b', 0, (byte)'c', 0,
                5, 1, 0, 0,
            ]);
        Check(
            NdrSyntax.Ndr64,
            users,
            [
                9, 0, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0xF4, 1, 0, 0, 0x11, 0, 0, 0, 0, 0, 0, 0,
                2, 0, 2, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0, 0, 0, 0,
                4, 0, 4, 0, 0, 0, 0, 0, 8, 0, 2, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, (byte)'a', 0,
                0, 0, 0, 0, 0, 0,
                2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, (byte)'b', 0, (byte)'c', 0,
                5, 1, 0, 0,
            ]);

        var group = new DisplayGroup { Index = 2, Rid = 513, Attributes = (GroupAttributes)7, Name = "a" };
        Check(
            NdrSyntax.Ndr20,
            new DisplayInfoBuffer.Groups([group]),
            [
                9, 0, 0, 0, 8, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0,
                2, 0, 0, 0, 1, 2, 0, 0, 7, 0, 0, 0, 2, 0, 2, 0, 4, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, (byte)'a', 0, 0, 0,
                5, 1, 0, 0,
            ]);

        // The other classes are not described.
        Assert.Throws<WireFormatException>(() => Sam.QueryDisplayInformation3.Response.Decode(
            NdrSyntax.Ndr20, new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }));

        static void Check(NdrSyntax syntax, DisplayInfoBuffer buffer, byte[] expected)
        {
            var parameters = Sam.QueryDisplayInformation3.Response;
            Assert.Equal(expected, parameters.Encode(syntax, (9, 8, buffer, SamStatus.MoreEntries)));
            var decoded = parameters.Decode(syntax, expected);
            Assert.Equal(
                (9u, 8u, SamStatus.MoreEntries), (decoded.TotalAvailable, decoded.TotalReturned, decoded.Status));
            Assert.Equal(expected, parameters.Encode(syntax, decoded));
            if (buffer is DisplayInfoBuffer.Users users)
            {
                Assert.Equal(users.Entries, Assert.IsType<DisplayInfoBuffer.Users>(decoded.Buffer).Entries);
            }

            CheckHostile(parameters, syntax, expected);
        }
    }

    [Fact]
    public async Task Pages()
    {
        var accounts = new Computer { PageSize = 2 };
        await using var rpc = await TestServer.ConnectAsync(accounts.CreateService());
        var sam = new SamClient(rpc);
        await using var server = await sam.OpenServerAsync();
        await using var domain = await sam.OpenDomainAsync(server, Computer.Sid, DomainAccess.ListAccounts);
        var users = new List<DisplayUser>();
        await foreach (var user in sam.GetDisplayUsersAsync(domain))
        {
            users.Add(user);
        }

        Assert.Equal(accounts.Users.Select(u => u.Name), users.Select(u => u.Name));
        Assert.Equal([0u, 2u, 4u], accounts.Pages);

        // A loop that stops reads no more pages.
        accounts.Pages.Clear();
        await foreach (var user in sam.GetDisplayUsersAsync(domain))
        {
            break;
        }

        Assert.Equal([0u], accounts.Pages);

        // STATUS_NO_MORE_ENTRIES, from a server that has nothing.
        accounts.Groups.Clear();
        accounts.EmptyStatus = SamStatus.NoMoreEntries;
        await foreach (var group in sam.GetDisplayGroupsAsync(domain))
        {
            Assert.Fail(group.Name);
        }
    }

    /// <summary>Servers that always have more: without entries, without a new index, and with another class.</summary>
    [Fact]
    public async Task HostilePages()
    {
        DisplayInfoBuffer buffer = new DisplayInfoBuffer.Users([]);
        var calls = 0;
        var service = new RpcService(Sam.Interface)
            .Serve(Sam.Connect, (_, _) => (Handle, 0u))
            .Serve(Sam.CloseHandle, (_, _) => (default(ContextHandle), 0u))
            .Serve(Sam.QueryDisplayInformation3, (_, _) =>
            {
                calls++;
                return (0u, 0u, buffer, SamStatus.MoreEntries);
            });
        await using var rpc = await TestServer.ConnectAsync(service);
        var sam = new SamClient(rpc);
        await using var domain = await sam.OpenServerAsync();
        Assert.Equal(SamStatus.MoreEntries, (await Assert.ThrowsAsync<RpcException>(ReadAsync)).Status);
        Assert.Equal(1, calls);
        buffer = new DisplayInfoBuffer.Users([new DisplayUser { Index = 5, Name = "a" }]);
        Assert.Equal(SamStatus.MoreEntries, (await Assert.ThrowsAsync<RpcException>(ReadAsync)).Status);
        Assert.Equal(3, calls);
        buffer = new DisplayInfoBuffer.Groups([]);
        await Assert.ThrowsAsync<WireFormatException>(ReadAsync);

        async Task ReadAsync()
        {
            await foreach (var user in sam.GetDisplayUsersAsync(domain))
            {
            }
        }
    }

    [Fact]
    public async Task FindsByAPartOfTheName()
    {
        var computer = new Computer();
        await using var rpc = await TestServer.ConnectAsync(computer.CreateService());
        var sam = new SamClient(rpc);

        // In the names, the full names, and both domains; in any case.
        var search = await sam.FindAccountsAsync(" ADMIN ");
        Assert.Empty(search.Failures);
        Assert.False(search.HasMore);
        Assert.Equal(
            [
                new FoundAccount(Computer.Sid.WithRid(500), "Administrator", "PC1", SidNameUse.User)
                {
                    FullName = "",
                    Description = "Built-in account",
                    IsDisabled = true,
                },
                new(Computer.Sid.WithRid(1001), "alice", "PC1", SidNameUse.User)
                {
                    FullName = "Alice, admin of PC1", Description = "", IsDisabled = false,
                },
                new(Computer.Sid.WithRid(1100), "App admins", "PC1", SidNameUse.Alias) { Description = "Of an app" },
                new(new RpcSid(5, 32, 544), "Administrators", "BUILTIN", SidNameUse.Alias)
                {
                    Description = "Full control",
                },
            ],
            search.Accounts);
        Assert.Equal(@"BUILTIN\Administrators", search.Accounts[^1].DisplayName);

        // Only the matching aliases are opened, and every handle is closed.
        Assert.Equal([1100u, 544u], computer.OpenedAliases);
        Assert.Empty(computer.Handles);

        // Everything, without the account of the computer.
        search = await sam.FindAccountsAsync("");
        Assert.Equal(
            ["Administrator", "Guest", "alice", "bob", "None", "App admins", "Administrators", "Users"],
            search.Accounts.Select(a => a.Name));

        Assert.Equal(["None"], await NamesAsync("", AccountKinds.Groups));
        Assert.Equal(["Administrator", "alice"], await NamesAsync("admin", AccountKinds.Users));
        Assert.Equal(["App admins", "Administrators"], await NamesAsync("admin", AccountKinds.Aliases));
        Assert.Empty(await NamesAsync("", AccountKinds.None));

        // One domain of the server, or all of them.
        Assert.Equal(["Administrators"], await NamesAsync(@"builtin\admin"));
        Assert.Equal(["Administrator", "alice", "App admins"], await NamesAsync(@"pc1\admin"));
        Assert.Equal(["bob"], await NamesAsync(@".\bob"));

        async Task<IEnumerable<string>> NamesAsync(string text, AccountKinds kinds = AccountKinds.All)
        {
            var found = await sam.FindAccountsAsync(text, kinds);
            Assert.Empty(found.Failures);
            return found.Accounts.Select(a => a.Name);
        }
    }

    [Fact]
    public async Task StopsAtTheLimit()
    {
        var computer = new Computer { PageSize = 1 };
        await using var rpc = await TestServer.ConnectAsync(computer.CreateService());
        var sam = new SamClient(rpc);
        var search = await sam.FindAccountsAsync("", limit: 2);
        Assert.Equal(["Administrator", "Guest"], search.Accounts.Select(a => a.Name));
        Assert.True(search.HasMore);
        Assert.Equal([0u, 1u, 2u], computer.Pages);
        Assert.Empty(computer.OpenedAliases);

        // As many as there are.
        search = await sam.FindAccountsAsync("admin", limit: 4);
        Assert.Equal((4, false), (search.Accounts.Count, search.HasMore));
        search = await sam.FindAccountsAsync("admin", limit: 3);
        Assert.Equal((3, true), (search.Accounts.Count, search.HasMore));

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => sam.FindAccountsAsync("a", limit: 0));
    }

    [Fact]
    public async Task FindsBySid()
    {
        var computer = new Computer();
        await using var rpc = await TestServer.ConnectAsync(computer.CreateService());
        var sam = new SamClient(rpc);
        Assert.Equal(
            new FoundAccount(Computer.Sid.WithRid(500), "Administrator", "PC1", SidNameUse.User)
            {
                FullName = "",
                Description = "Built-in account",
                IsDisabled = true,
            },
            await FindAsync("s-1-5-21-1-2-3-500"));
        Assert.Equal(
            new FoundAccount(Computer.Sid.WithRid(513), "None", "PC1", SidNameUse.Group)
            {
                Description = "Ordinary users",
            },
            await FindAsync("S-1-5-21-1-2-3-513"));
        Assert.Equal(@"BUILTIN\Users", (await FindAsync("S-1-5-32-545"))!.DisplayName);

        // Nobody, a kind that is not wanted, and the account of a computer.
        Assert.Null(await FindAsync("S-1-5-21-1-2-3-9999"));
        Assert.Null(await FindAsync("S-1-5-21-1-2-3-500", AccountKinds.Aliases));
        Assert.Null(await FindAsync("S-1-5-21-1-2-3-1003"));
        Assert.Empty(computer.Handles);

        // The server lets the name be known, but nothing else.
        computer.Denied.Add("PC1 user 500");
        var search = await sam.FindAccountsAsync("S-1-5-21-1-2-3-500");
        var account = Assert.Single(search.Accounts);
        Assert.Equal(("Administrator", null, null), (account.Name, account.Description, account.IsDisabled));
        AssertDenied(search, "description of Administrator");

        async Task<FoundAccount?> FindAsync(string sid, AccountKinds kinds = AccountKinds.All)
        {
            var found = await sam.FindAccountsAsync(sid, kinds);
            Assert.Empty(found.Failures);
            return found.Accounts.SingleOrDefault();
        }
    }

    [Fact]
    public async Task ReportsWhatIsRefused()
    {
        var computer = new Computer { Denied = { "PC1 users", "Builtin alias 544" } };
        await using var rpc = await TestServer.ConnectAsync(computer.CreateService());
        var sam = new SamClient(rpc);
        var search = await sam.FindAccountsAsync("admin");
        Assert.Equal(["App admins", "Administrators"], search.Accounts.Select(a => a.Name));
        Assert.Null(search.Accounts[1].Description);
        Assert.Equal(
            [("PC1", "users"), ("Builtin", "description of Administrators")],
            search.Failures.Select(f => (f.Domain!, f.Operation)));
        Assert.All(
            search.Failures, f => Assert.Equal(SamStatus.AccessDenied, Assert.IsType<RpcException>(f.Error).Status));

        // A whole domain.
        computer.Denied.Clear();
        computer.Denied.Add("PC1");
        search = await sam.FindAccountsAsync("admin");
        Assert.Equal(["Administrators"], search.Accounts.Select(a => a.Name));
        AssertDenied(search, "domain");
        Assert.Empty(computer.Handles);

        // The server: nothing to report on.
        computer.Denied.Add("server");
        Assert.Equal(
            SamStatus.AccessDenied,
            (await Assert.ThrowsAsync<RpcException>(() => sam.FindAccountsAsync("admin"))).Status);
        using var canceled = new CancellationTokenSource();
        await canceled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => sam.FindAccountsAsync("admin", cancellationToken: canceled.Token));
    }

    [Fact]
    public async Task FindsTheAccountsOfOtherDomains()
    {
        await using var rpc = await TestServer.ConnectAsync(new Computer().CreateService());
        await using var lsaRpc = await TestServer.ConnectAsync(CreateLsa());
        var sam = new SamClient(rpc);
        var policy = new LsaClient(lsaRpc);
        var carol = new FoundAccount(new RpcSid(5, 21, 7, 8, 9, 1104), "carol", "CONTOSO", SidNameUse.User);
        Assert.Equal(carol, Assert.Single(await FindAsync(@"contoso\CAROL")));
        Assert.Equal(carol, Assert.Single(await FindAsync("S-1-5-21-7-8-9-1104")));
        Assert.Equal(@"CONTOSO\carol", carol.DisplayName);
        Assert.Equal("Everyone", Assert.Single(await FindAsync("S-1-1-0")).DisplayName);

        // A kind that is not wanted, a computer, and nobody.
        Assert.Empty(await FindAsync(@"contoso\carol", AccountKinds.Groups));
        Assert.Empty(await FindAsync(@"contoso\PC1$"));
        Assert.Empty(await FindAsync(@"contoso\nobody"));

        // Without MS-LSAT.
        var search = await sam.FindAccountsAsync(@"CONTOSO\carol");
        Assert.Empty(search.Accounts);
        var failure = Assert.Single(search.Failures);
        Assert.Equal(("CONTOSO", "lookup"), (failure.Domain, failure.Operation));
        Assert.IsType<InvalidOperationException>(failure.Error);

        async Task<IReadOnlyList<FoundAccount>> FindAsync(string text, AccountKinds kinds = AccountKinds.All)
        {
            var found = await sam.FindAccountsAsync(text, kinds, policy: policy);
            Assert.Empty(found.Failures);
            return found.Accounts;
        }
    }

    [Theory]
    [InlineData("S-1-5-32-544", "S-1-5-32-544")]
    [InlineData("s-1-0x5-18", "S-1-5-18")]
    [InlineData("S-1-5", null)]
    [InlineData("S-2-5-18", null)]
    [InlineData("S-1-5-4294967296", null)]
    [InlineData("S-1-281474976710656-1", null)]
    [InlineData("S-1-5--1", null)]
    [InlineData("S-1-5- 18", null)]
    [InlineData("S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", null)]
    [InlineData("alice", null)]
    public void SidsInText(string text, string? expected) =>
        Assert.Equal(expected, WindowsTypes.ParseSid(text)?.ToString());

    private static void AssertDenied(AccountSearch search, string operation)
    {
        var failure = Assert.Single(search.Failures);
        Assert.Equal(("PC1", operation), (failure.Domain, failure.Operation));
        Assert.Equal(SamStatus.AccessDenied, Assert.IsType<RpcException>(failure.Error).Status);
    }

    /// <summary>A policy that knows a user and a computer of a domain, and a group of no domain.</summary>
    private static RpcService CreateLsa()
    {
        var contoso = new RpcSid(5, 21, 7, 8, 9);
        (string Name, RpcSid Sid, SidNameUse Use)[] accounts =
        [
            ("carol", contoso.WithRid(1104), SidNameUse.User),
            ("PC1$", contoso.WithRid(1105), SidNameUse.Computer),
            ("Everyone", new RpcSid(1, 0), SidNameUse.WellKnownGroup),
        ];
        var domains = new ReferencedDomains
        {
            Domains = [new PolicyDomain { Name = "CONTOSO", Sid = contoso }, new PolicyDomain { Name = "" }],
        };
        var nobody = new TranslatedSid { Use = SidNameUse.Unknown, DomainIndex = -1 };
        var nameless = new TranslatedName { Use = SidNameUse.Unknown, DomainIndex = -1 };
        return new RpcService(Lsa.Interface)
            .Serve(Lsa.OpenPolicy2, (_, _) => (Handle, 0u))
            .Serve(Lsa.Close, (_, _) => (default(ContextHandle), 0u))
            .Serve(Lsa.LookupNames3, (_, r) =>
            {
                var name = r.Names[0]!.Split('\\')[^1];
                var account = Array.Find(accounts, a => a.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
                return account.Sid is null
                    ? (domains, [nobody], 0, SamStatus.NoneMapped)
                    : (domains, [new TranslatedSid { Use = account.Use, Sid = account.Sid }], 1u, 0u);
            })
            .Serve(Lsa.LookupSids2, (_, r) =>
            {
                var account = Array.Find(accounts, a => a.Sid.Equals(r.Sids[0]));
                return account.Sid is null
                    ? (domains, [nameless], 0, SamStatus.NoneMapped)
                    : (domains,
                        [
                            new TranslatedName
                            {
                                Use = account.Use,
                                Name = account.Name,
                                DomainIndex = account.Use == SidNameUse.WellKnownGroup ? 1 : 0,
                            },
                        ],
                        1u,
                        0u);
            });
    }

    /// <summary>The user logs in to a connection of its own; an administrator reads the groups.</summary>
    [Fact]
    public async Task GroupsOfALogin()
    {
        var computer = new Computer();
        await using var rpc = await TestServer.ConnectAsync(computer.CreateService());
        var sam = new SamClient(rpc);
        string[] everyone = ["S-1-5-21-1-2-3-513", "S-1-1-0", "S-1-5-113"];
        string[] authenticated = [.. everyone, "S-1-5-11", "S-1-5-15"];

        var alice = await LogInAsync(@"pc1\ALICE");
        Assert.Equal(("alice", "PC1", "S-1-5-21-1-2-3-1001"), (alice!.Name, alice.Domain, alice.Sid.ToString()));
        string[] expected = [.. authenticated, "S-1-5-21-1-2-3-1100", "S-1-5-32-544", "S-1-5-32-545", "S-1-5-114"];
        Assert.Equal(expected, Sids(alice));
        expected = [.. authenticated, "S-1-5-32-545"];
        Assert.Equal(expected, Sids((await LogInAsync(@"PC1\bob"))!));

        // Nobody, whoever they said they are, and a user of a domain with the name of one of the computer.
        foreach (var nobody in (string[])[
            @"PC1\Guest", @"NT AUTHORITY\ANONYMOUS LOGON", @"\alice", @"CONTOSO\alice", @"PC1\None", @"Builtin\alice"])
        {
            Assert.Null(await LogInAsync(nobody));
        }

        // A server that does not tell whose user it is, which is no answer to that.
        await Assert.ThrowsAsync<WireFormatException>(() => LogInAsync("alice"));

        expected = [.. everyone, "S-1-5-32-546"];
        Assert.Equal(expected, Sids((await sam.GetAccountGroupsAsync("guest"))!));
        Assert.Equal(Sids(alice), Sids((await sam.GetAccountGroupsAsync(@".\alice"))!));
        Assert.Null(await sam.GetAccountGroupsAsync("nobody"));

        // The groups of a domain, too many for a request.
        var contoso = new RpcSid(5, 21, 7, 8, 9);
        RpcSid[] sids = [.. Enumerable.Range(3000, 2000).Select(rid => contoso.WithRid((uint)rid))];
        Assert.Empty(await sam.GetLocalGroupsAsync(sids));
        var groups = await sam.GetLocalGroupsAsync([.. sids, contoso.WithRid(2000), new RpcSid(5, 11)]);
        Assert.Equal(["S-1-5-21-1-2-3-1100", "S-1-5-32-545"], groups.Select(g => g.ToString()));

        // A refusal is no login without groups. No handle stays open.
        Assert.Empty(computer.Handles);
        computer.Denied.Add("PC1 user 1001");
        var error = await Assert.ThrowsAsync<RpcException>(() => sam.GetAccountGroupsAsync("alice"));
        Assert.Equal(SamStatus.AccessDenied, error.Status);
        Assert.Empty(computer.Handles);

        async Task<AccountGroups?> LogInAsync(string user)
        {
            var end = user.IndexOf('\\');
            var domain = end < 0 ? null : new NamePointer { Name = user[..end] };
            var service = new RpcService(Lsa.Interface).Serve(
                Lsa.GetUserName, (_, _) => ((string?)user[(end + 1)..], domain, 0u));
            await using var connection = await TestServer.ConnectAsync(service);
            return await sam.GetLogonIdentityAsync(new LsaClient(connection));
        }

        static string[] Sids(AccountGroups account) => [.. account.GroupSids.Select(sid => sid.ToString())];
    }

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

    /// <summary>
    /// The accounts of a computer in memory. A handle stands for the name of what it opened, and
    /// <see cref="Denied"/> has the names of what is refused.
    /// </summary>
    private sealed class Computer
    {
        public static readonly RpcSid Sid = new(5, 21, 1, 2, 3);

        private static readonly (uint Rid, string Name, string Description)[] LocalAliases =
            [(1100, "App admins", "Of an app")];

        private static readonly (uint Rid, string Name, string Description)[] BuiltinAliases =
            [(544, "Administrators", "Full control"), (545, "Users", "Ordinary use")];

        private int _nextHandle = 1;

        public int PageSize { get; set; } = 100;

        /// <summary>The status of a list without entries.</summary>
        public uint EmptyStatus { get; set; }

        public HashSet<string> Denied { get; } = [];

        public Dictionary<Guid, string> Handles { get; } = [];

        /// <summary>The indices that display information was asked for.</summary>
        public List<uint> Pages { get; } = [];

        public List<uint> OpenedAliases { get; } = [];

        public List<DisplayUser> Users { get; } =
        [
            User(500, "Administrator", "", "Built-in account", UserAccountControl.AccountDisabled),
            User(501, "Guest", "", "Guests", UserAccountControl.AccountDisabled),
            User(1001, "alice", "Alice, admin of PC1", ""),
            User(1002, "bob", "Bob", ""),
            User(1003, "ADMINPC$", "", "", UserAccountControl.WorkstationTrustAccount),
        ];

        public List<DisplayGroup> Groups { get; } =
            [new() { Index = 1, Rid = 513, Name = "None", Description = "Ordinary users" }];

        public RpcService CreateService() => new RpcService(Sam.Interface)
            .Serve(Sam.Connect, (_, _) => Open("server"))
            .Serve(Sam.CloseHandle, (_, handle) => (default(ContextHandle), Handles.Remove(handle.Uuid) ? 0u : 1u))
            .Serve(Sam.EnumerateDomainsInSamServer, (_, _) =>
                (0u, [new SamEntry { Name = "PC1" }, new SamEntry { Name = "Builtin" }], 2u, 0u))
            .Serve(Sam.LookupDomainInSamServer, (_, r) => (r.Name == "PC1" ? Sid : new RpcSid(5, 32), 0u))
            .Serve(Sam.OpenDomain, (_, r) => Open(r.Domain.Equals(Sid) ? "PC1" : "Builtin"))
            .Serve(Sam.QueryDisplayInformation3, (_, r) => QueryDisplay(Handles[r.Domain.Uuid], r.Class, r.Index))
            .Serve(Sam.EnumerateAliasesInDomain, (_, r) =>
            {
                var aliases = AliasesOf(Handles[r.Domain.Uuid]);
                SamEntry[] entries = [.. aliases.Select(a => new SamEntry { Rid = a.Rid, Name = a.Name })];
                return (0u, entries, (uint)entries.Length, 0u);
            })
            .Serve(Sam.LookupNamesInDomain, (_, r) =>
            {
                var name = r.Names.Items[0];
                bool IsSame(string? other) => string.Equals(name, other, StringComparison.OrdinalIgnoreCase);
                return Users.Find(u => IsSame(u.Name)) is { } user ? ([user.Rid], [(uint)SidNameUse.User], 0u)
                    : Groups.Find(g => IsSame(g.Name)) is { } group ? ([group.Rid], [(uint)SidNameUse.Group], 0u)
                    : (Array.Empty<uint>(), Array.Empty<uint>(), SamStatus.NoneMapped);
            })
            .Serve(Sam.GetGroupsForUser, (_, _) =>
                ((GroupMembership[]?)[new GroupMembership { Rid = 513, Attributes = (GroupAttributes)7 }], 0u))
            .Serve(Sam.GetAliasMembership, (_, r) =>
            {
                Assert.True(r.Sids.Length <= 1024, "more than a request takes");
                (uint Rid, string Domain, RpcSid Member)[] members =
                [
                    (1100, "PC1", new RpcSid(5, 21, 7, 8, 9, 2000)),
                    (1100, "PC1", Sid.WithRid(1001)),
                    (544, "Builtin", Sid.WithRid(1001)),
                    (545, "Builtin", new RpcSid(5, 11)),
                    (546, "Builtin", Sid.WithRid(501)),
                ];
                var aliases = members.Where(m => m.Domain == Handles[r.Domain.Uuid] && r.Sids.Any(m.Member.Equals));
                return ((uint[])[.. aliases.Select(m => m.Rid)], 0u);
            })
            .Serve(Sam.LookupIdsInDomain, (_, r) =>
            {
                var (name, use) = Lookup(Handles[r.Domain.Uuid], r.Rids.Items[0]);
                return ([name], [(uint)use], name is null ? SamStatus.NoneMapped : 0);
            })
            .Serve(Sam.OpenUser, (_, r) => Open($"{Handles[r.Domain.Uuid]} user {r.Rid}"))
            .Serve(Sam.OpenGroup, (_, r) => Open($"{Handles[r.Domain.Uuid]} group {r.Rid}"))
            .Serve(Sam.OpenAlias, (_, r) =>
            {
                OpenedAliases.Add(r.Rid);
                return Open($"{Handles[r.Domain.Uuid]} alias {r.Rid}");
            })
            .Serve(Sam.QueryInformationUser2, (_, r) =>
            {
                var user = Users.Single(u => u.Rid == RidOf(r.User));
                var information = new UserInformation
                {
                    UserName = user.Name,
                    FullName = user.FullName,
                    Description = user.Description,
                    AccountControl = user.AccountControl,
                    WhichFields = 0x00FF_FFFF,
                };
                return (new UserInfoBuffer.All(information), 0u);
            })
            .Serve(Sam.QueryInformationGroup, (_, r) =>
            {
                var group = Groups.Single(g => g.Rid == RidOf(r.Group));
                var information = new GroupInformation { Name = group.Name, Description = group.Description };
                return (new GroupInfoBuffer.General(information), 0u);
            })
            .Serve(Sam.QueryInformationAlias, (_, r) =>
            {
                var alias = LocalAliases.Concat(BuiltinAliases).Single(a => a.Rid == RidOf(r.Alias));
                var information = new AliasInformation { Name = alias.Name, Description = alias.Description };
                return (new AliasInfoBuffer.General(information), 0u);
            });

        private static DisplayUser User(
            uint rid, string name, string fullName, string description, UserAccountControl control = 0)
        {
            var isComputer = control.HasFlag(UserAccountControl.WorkstationTrustAccount);
            return new DisplayUser
            {
                // The index on the server is that of the entry, from 1.
                Index = rid < 1000 ? rid - 499 : rid - 998,
                Rid = rid,
                Name = name,
                FullName = fullName,
                Description = description,
                AccountControl = isComputer ? control : control | UserAccountControl.NormalAccount,
            };
        }

        private static (uint Rid, string Name, string Description)[] AliasesOf(string domain) =>
            domain == "PC1" ? LocalAliases : BuiltinAliases;

        private uint RidOf(ContextHandle handle) => uint.Parse(Handles[handle.Uuid].Split(' ')[^1]);

        private (string? Name, SidNameUse Use) Lookup(string domain, uint rid)
        {
            if (Array.Find(AliasesOf(domain), a => a.Rid == rid).Name is { } alias)
            {
                return (alias, SidNameUse.Alias);
            }

            return domain == "PC1" && Users.Find(u => u.Rid == rid) is { } user ? (user.Name, SidNameUse.User)
                : domain == "PC1" && Groups.Find(g => g.Rid == rid) is { } group ? (group.Name, SidNameUse.Group)
                : (null, SidNameUse.Unknown);
        }

        private (ContextHandle Handle, uint Status) Open(string name)
        {
            if (Denied.Contains(name))
            {
                return (default, SamStatus.AccessDenied);
            }

            var handle = new ContextHandle(0, new Guid(_nextHandle++, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8));
            Handles.Add(handle.Uuid, name);
            return (handle, 0);
        }

        private (uint TotalAvailable, uint TotalReturned, DisplayInfoBuffer Buffer, uint Status) QueryDisplay(
            string domain, ushort level, uint index)
        {
            Assert.Equal("PC1", domain);
            if (level == 1)
            {
                Pages.Add(index);
            }

            var isDenied = Denied.Contains(level == 1 ? "PC1 users" : "PC1 groups");
            var count = level == 1 ? Users.Count : Groups.Count;
            var start = isDenied ? count : (int)index;
            DisplayInfoBuffer buffer = level == 1
                ? new DisplayInfoBuffer.Users([.. Users.Skip(start).Take(PageSize)])
                : new DisplayInfoBuffer.Groups([.. Groups.Skip(start).Take(PageSize)]);
            var status = isDenied ? SamStatus.AccessDenied
                : count == 0 ? EmptyStatus
                : start + PageSize < count ? SamStatus.MoreEntries
                : 0;
            return (0, 0, buffer, status);
        }
    }
}
