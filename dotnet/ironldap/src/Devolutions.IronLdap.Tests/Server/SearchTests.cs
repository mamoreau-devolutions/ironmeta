using System.Buffers.Binary;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Xunit;
using static Devolutions.IronLdap.Tests.Server.TestServer;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>Searches and their controls.</summary>
public class SearchTests
{
    private const string All = "(objectClass=*)";

    [Fact]
    public async Task Searches()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(LdapAuthentication.Anonymous);
        var root = await client.ReadRootDseAsync();
        Assert.Equal(Base, root.DefaultNamingContext);
        Assert.Contains(AdControlOids.VerifyName, root.SupportedControls);
        Assert.Contains(ExtendedOids.BatchRequest, root.SupportedExtensions);
        var users = await client.FindAsync(Users, SearchScope.SingleLevel, "(objectClass=user)", ["cn"]);
        Assert.Equal(8, users.Entries.Count);
        Assert.All(users.Entries, entry => Assert.Equal("cn", Assert.Single(entry.Attributes).AttributeType));
        Assert.Empty((await client.FindAsync(Users, SearchScope.BaseObject, "(cn=*)")).Entries);
        Assert.False((await client.ReadAsync(Admin)).Has("userPassword"));

        // Disabled accounts, through Active Directory's bitwise matching rule.
        const string Disabled = "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2)(cn=user*))";
        Assert.Equal(4, (await client.FindAsync(Users, SearchScope.WholeSubtree, Disabled)).Entries.Count);
        await client.ReadAsync($"CN=Nobody,{Users}").AssertFailsAsync(ResultCode.NoSuchObject);
        var types = await client.SearchAsync(
            new SearchRequest(Admin, SearchScope.BaseObject, Filter.MatchAll) { TypesOnly = true });
        Assert.All(Assert.Single(types.Entries).Attributes, attribute => Assert.Empty(attribute.Values));
    }

    [Fact]
    public async Task AnonymousSearchesCanBeRefused()
    {
        await using var server = Start(new LdapServerOptions { AllowAnonymousSearch = false });
        await using var client = await server.ConnectAsync();
        await client.ReadAsync(Admin).AssertFailsAsync(ResultCode.InsufficientAccessRights);
        await client.BindAsync(Simple);
        await client.ReadAsync(Admin);
    }

    [Fact]
    public async Task PagingAndLimits()
    {
        await using var server = Start(new LdapServerOptions { SizeLimit = 5 });
        await using var client = await server.ConnectAsync(LdapAuthentication.Anonymous);
        var request = new SearchRequest(Base, SearchScope.WholeSubtree, Filter.Parse("(objectClass=user)"));
        await client.SearchAsync(request).AssertFailsAsync(ResultCode.SizeLimitExceeded);

        // As a domain controller: the entries up to the limit, and no diagnostic message.
        var messages = await client.RespondAsync(request);
        Assert.Equal(6, messages.Count);
        Assert.Equal("", ((SearchResultDone)messages[^1].ProtocolOp).Result.DiagnosticMessage);
        using var paged = client.SearchPaged(request, 3);
        Assert.Equal(8, (await paged.ToResultsAsync()).Entries.Count);
        Assert.Equal(3, paged.Pages);
    }

    /// <summary>
    /// A cookie belongs to its search, not to its page size, and any number of paged searches go on together.
    /// </summary>
    [Fact]
    public async Task PagedCookies()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var cookies = new List<byte[]>();
        for (var i = 0; i < 12; i++)
        {
            var (code, count, cookie) = await PageAsync("objectClass", 2, []);
            Assert.Equal((ResultCode.Success, 2), (code, count));
            Assert.NotEmpty(cookie);
            cookies.Add(cookie);
        }

        foreach (var cookie in cookies)
        {
            var (code, count, _) = await PageAsync("objectClass", 2, cookie);
            Assert.Equal((ResultCode.Success, 2), (code, count));
        }

        Assert.Equal(1, (await PageAsync("objectClass", 1, cookies[0])).Count);
        Assert.Equal(ResultCode.UnavailableCriticalExtension, (await PageAsync("cn", 2, cookies[0])).Code);

        // A cookie the server did not make: refused in a critical control, and no paging otherwise.
        Assert.Equal(ResultCode.UnavailableCriticalExtension, (await PageAsync("objectClass", 2, [1, 2, 3])).Code);
        var ignored = await PageAsync("objectClass", 2, [1, 2, 3], false);
        Assert.Equal(ResultCode.Success, ignored.Code);
        Assert.True(ignored.Count > 2 && ignored.Cookie.Length == 0);

        // A size of 0 ends the search, and an offset past the end is an empty page.
        var end = await PageAsync("objectClass", 0, cookies[0]);
        Assert.Equal((0, 0), (end.Count, end.Cookie.Length));
        BinaryPrimitives.WriteUInt32BigEndian(cookies[0], uint.MaxValue);
        Assert.Equal(0, (await PageAsync("objectClass", 2, cookies[0])).Count);

        async Task<(ResultCode Code, int Count, byte[] Cookie)> PageAsync(
            string present,
            int size,
            byte[] cookie,
            bool critical = true)
        {
            var messages = await client.RespondAsync(
                new SearchRequest(Base, SearchScope.WholeSubtree, new Filter.Present(present), "1.1"),
                Control.Create(new PagedResults(size, cookie), critical));
            return (((SearchResultDone)messages[^1].ProtocolOp).Result.ResultCode,
                messages.Count - 1,
                messages[^1].Controls.Find<PagedResults>()?.Cookie ?? []);
        }
    }

    [Fact]
    public async Task RangedValues()
    {
        await using var server = Start(new LdapServerOptions { MaxValueRange = 3 });
        await using var client = await server.ConnectAsync(LdapAuthentication.Anonymous);

        // A plain read gets the first range only.
        Assert.Equal("member;range=0-2", (await client.ReadAsync(Group, "member")).Attributes[0].AttributeType);
        const string Last = "member;range=6-*";
        Assert.Equal(Last, (await client.ReadAsync(Group, Last)).Attributes[0].AttributeType);
        Assert.Empty((await client.ReadAsync(Group, "member;range=7-*")).Attributes);
        Assert.Equal(7, (await client.ReadAllValuesAsync(Group, "member")).Count);
    }

    [Fact]
    public async Task Sorting()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var (names, controls) = await SortAsync(new SortKey("cn", ReverseOrder: true));
        Assert.Equal("6543210", names);
        Assert.Equal(ResultCode.Success, controls.Find<SortResponse>()!.SortResult);

        // Enabled accounts (512) before disabled ones (514), each by name.
        Assert.Equal("1350246", (await SortAsync(new("userAccountControl"), new("cn"))).Names);

        // The order holds across pages, and entries without the key come last.
        using var paged = client.SearchPaged(
            new SearchRequest(Base, SearchScope.WholeSubtree, Filter.MatchAll, "cn"),
            2,
            [Control.Create(new SortRequest(new SortKey("cn")), true)]);
        var entries = (await paged.ToResultsAsync()).Entries;
        Assert.Equal("Admin", entries[0].Text("cn"));
        Assert.Equal("User6", entries[7].Text("cn"));
        Assert.All(entries.Skip(8), entry => Assert.False(entry.Has("cn")));

        async Task<(string Names, IReadOnlyList<Control> Controls)> SortAsync(params SortKey[] keys)
        {
            var found = await client.FindAsync(
                Base,
                SearchScope.WholeSubtree,
                "(cn=User*)",
                ["cn"],
                Control.Create(new SortRequest(keys), true));
            return (string.Concat(found.Entries.Select(entry => entry.Text("cn")[^1])), found.Controls);
        }
    }

    [Fact]
    public async Task VirtualListViews()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var sort = Control.Create(new SortRequest(new SortKey("cn")), true);
        await CheckAsync("123", 3, new VlvRequest(1, 1, new VlvTarget.ByOffset(3, 0)));

        // The client thinks the list holds 100 entries: the middle of it is the 4th of 7.
        await CheckAsync("3", 4, new VlvRequest(0, 0, new VlvTarget.ByOffset(50, 100)));
        await CheckAsync("56", 6, new VlvRequest(0, 5, new VlvTarget.GreaterThanOrEqual("user5"u8.ToArray())));

        // Past the end: the target is one after the last entry, the window holds the ones before it.
        await CheckAsync("56", 8, new VlvRequest(2, 2, new VlvTarget.GreaterThanOrEqual("zzz"u8.ToArray())));

        // Offsets 0 and past the end are the last entry, as on Active Directory.
        foreach (var offset in new[] { 0, 100, int.MaxValue })
        {
            await CheckAsync("56", 7, new VlvRequest(1, 1, new VlvTarget.ByOffset(offset, 0)));
        }

        await CheckAsync(
            "0123456",
            7,
            new VlvRequest(int.MaxValue, int.MaxValue, new VlvTarget.ByOffset(int.MaxValue, int.MaxValue)));
        var messages = await RunAsync(Control.Create(new VlvRequest(0, 1, new VlvTarget.ByOffset(1, 0)), true));
        Assert.Equal(
            ResultCode.SortControlMissing,
            Assert.Single(messages).Controls.Find<VlvResponse>()!.Result);

        async Task CheckAsync(string names, int position, VlvRequest view)
        {
            var messages = await RunAsync(sort, Control.Create(view, true));
            Assert.Equal(names, string.Concat(messages
                .Select(m => m.ProtocolOp)
                .OfType<SearchResultEntry>()
                .Select(entry => entry.Text("cn")[^1])));
            var response = messages[^1].Controls.Find<VlvResponse>()!;
            Assert.Equal(
                (position, 7, ResultCode.Success),
                (response.TargetPosition, response.ContentCount, response.Result));
        }

        Task<List<LdapMessage>> RunAsync(params Control[] controls) => client.RespondAsync(
            new SearchRequest(Base, SearchScope.WholeSubtree, Filter.Parse("(cn=User*)"), "cn"),
            controls);
    }

    /// <summary>What changed since the cookie, deletions included, and only the attributes that did.</summary>
    [Fact]
    public async Task DirSync()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var (entries, cookie) = await SyncAsync([]);
        Assert.Equal(8, entries.Count);
        var admin = entries.Single(e => e.ObjectName == Admin);
        Assert.True(admin.Has("sAMAccountName") && !admin.Has("userPassword"));
        (entries, cookie) = await SyncAsync(cookie);
        Assert.Empty(entries);

        await client.ModifyAsync(User(1), Change.Add("description", "changed"));
        await client.DeleteAsync(User(2));
        await client.AddAsync(User(7), new PartialAttribute("objectClass", "user"));
        await client.ModifyDnAsync(new ModifyDnRequest(User(3), "CN=User9", true));

        // Not a user: filtered out.
        await client.ModifyAsync(Group, Change.Add("description", "changed"));

        // Asking for description only: the one entry whose description changed, not the deletion or the others.
        (entries, _) = await SyncAsync(cookie, "description");
        Assert.Equal(User(1), Assert.Single(entries).ObjectName);
        (entries, cookie) = await SyncAsync(cookie);
        Assert.Equal(4, entries.Count);
        Assert.Equal(["description"], Attributes(User(1)));
        Assert.Equal(["cn", "objectclass"], Attributes(User(7)));
        Assert.Equal(["cn"], Attributes(User(9)));
        var tombstone = entries.Single(e => e.ObjectName.StartsWith("CN=User2\\0ADEL:", StringComparison.Ordinal));
        Assert.EndsWith($",CN=Deleted Objects,{Base}", tombstone.ObjectName, StringComparison.Ordinal);
        Assert.Equal("TRUE", tombstone.Text("isDeleted"));
        Assert.Empty((await SyncAsync(cookie)).Entries);

        // A DirSync search starts at a naming context, and its cookie is the server's.
        foreach (var (start, bad) in new (string, byte[])[] { (Users, []), (Base, [1, 2, 3]) })
        {
            var control = new DirSyncRequest(new DirSyncRequestValue(DirSyncFlags.None, 0, bad));
            await client.FindAsync(start, SearchScope.WholeSubtree, All, null, Control.Create(control, true))
                .AssertFailsAsync(ResultCode.UnwillingToPerform);
        }

        string[] Attributes(string dn) =>
        [
            .. entries.Single(e => e.ObjectName == dn).Attributes
                .Select(a => a.AttributeType.ToLowerInvariant())
                .Order(StringComparer.Ordinal),
        ];
        Task<(IReadOnlyList<SearchResultEntry> Entries, byte[] Cookie)> SyncAsync(
            byte[] from,
            params string[] attributes) => client.DirSyncAsync(
                new SearchRequest(Base, SearchScope.WholeSubtree, Filter.Parse("(objectClass=user)"), attributes),
                DirSyncFlags.None,
                from);
    }

    /// <summary>With <c>LDAP_DIRSYNC_INCREMENTAL_VALUES</c>, the values of a linked attribute that changed.</summary>
    [Fact]
    public async Task DirSyncIncrementalValues()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var (first, cookie) = await SyncAsync([], DirSyncFlags.IncrementalValues);
        Assert.Equal(("member;range=1-1", 7), (Assert.Single(first).Name, first[0].Values.Length));
        await client.ModifyAsync(Group, Change.Add("member", Admin), Change.Delete("member", User(1)));
        var (changed, _) = await SyncAsync(cookie, DirSyncFlags.IncrementalValues);
        Assert.Equal(["member;range=1-1", "member;range=0-0"], changed.Select(c => c.Name));
        Assert.Equal([Admin, User(1)], changed.Select(c => Assert.Single(c.Values)));

        // Without the flag, the whole attribute.
        var (whole, _) = await SyncAsync(cookie, DirSyncFlags.None);
        Assert.Equal(("member", 7), (Assert.Single(whole).Name, whole[0].Values.Length));

        // A value added then removed again counts as removed; a replace removes what it drops.
        await client.ModifyAsync(Group, Change.Replace("member", User(0)));
        var (replaced, _) = await SyncAsync(cookie, DirSyncFlags.IncrementalValues);
        Assert.Equal("member;range=0-0", Assert.Single(replaced).Name);
        Assert.Equal(
            [Admin, .. Enumerable.Range(1, 6).Select(User)],
            replaced[0].Values.Order(StringComparer.Ordinal));

        async Task<(List<(string Name, string[] Values)>, byte[])> SyncAsync(byte[] from, DirSyncFlags flags)
        {
            var (entries, next) = await client.DirSyncAsync(
                new SearchRequest(Base, SearchScope.WholeSubtree, Filter.Parse("(objectClass=group)"), "member"),
                flags,
                from);
            return ([.. entries
                .SelectMany(e => e.Attributes)
                .Select(a => (a.AttributeType, a.Values.Select(Encoding.UTF8.GetString).ToArray()))], next);
        }
    }

    /// <summary>More changes than the size limit come in rounds, which together hold them all.</summary>
    [Fact]
    public async Task DirSyncRounds()
    {
        var request = new SearchRequest(Base, SearchScope.WholeSubtree, Filter.MatchAll, "cn");
        await using var unlimited = Start();
        await using var client = await unlimited.ConnectAsync(Simple);
        var (all, _) = await client.DirSyncAsync(request, DirSyncFlags.None, []);
        Assert.True(all.Count > 4);

        await using var server = Start(new LdapServerOptions { SizeLimit = 2 });
        await using var limited = await server.ConnectAsync(Simple);
        var control = new DirSyncRequest(new DirSyncRequestValue(DirSyncFlags.None, 0, []));
        var round = await limited.SearchAsync(request, [Control.Create(control, true)]);
        Assert.Equal(2, round.Entries.Count);
        Assert.True(round.Controls.Find<DirSyncResponse>()!.MoreResults);
        var (rounds, cookie) = await limited.DirSyncAsync(request, DirSyncFlags.None, []);
        Assert.Equal(all.Select(e => e.ObjectName).Order(), rounds.Select(e => e.ObjectName).Order());
        Assert.Empty((await limited.DirSyncAsync(request, DirSyncFlags.None, cookie)).Entries);
    }

    /// <summary>DirSync EX: attributes marked <c>dirSyncAlwaysReturn</c> come with every entry returned.</summary>
    [Fact]
    public async Task DirSyncEx()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);

        // Every user has a cn: all come back the first time through DirSync EX, none through DirSync.
        Assert.Empty((await SyncAsync([], false)).Entries);
        var first = await SyncAsync([], true);
        Assert.Equal(8, first.Entries.Count);
        var cookie = first.Controls.Find<DirSyncResponse>()!.Cookie;
        await client.ModifyAsync(User(1), Change.Replace("description", "changed"));
        var entry = Assert.Single((await SyncAsync(cookie, true)).Entries);
        Assert.Equal((User(1), "User1", "changed"), (entry.ObjectName, entry.Text("cn"), entry.Text("description")));
        entry = Assert.Single((await SyncAsync(cookie, false)).Entries);
        Assert.Equal((User(1), false), (entry.ObjectName, entry.Has("cn")));

        Task<LdapSearchResults> SyncAsync(byte[] from, bool extended)
        {
            var value = new DirSyncRequestValue(DirSyncFlags.None, 0, from);
            return client.FindAsync(
                Base,
                SearchScope.WholeSubtree,
                "(objectClass=user)",
                ["description", "cn;dirSyncAlwaysReturn"],
                extended
                    ? Control.Create(new DirSyncExRequest(value), true)
                    : Control.Create(new DirSyncRequest(value), true));
        }
    }

    /// <summary>Attribute scoped queries: the entries that a DN attribute of the base names.</summary>
    [Fact]
    public async Task AttributeScopedQueries()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var members = Enumerable.Range(0, 7).Select(User);

        // In the order of the attribute; then filtered, and sorted.
        await CheckAsync(members, ResultCode.Success, "member", All);
        await CheckAsync(
            [User(5), User(3), User(1)],
            ResultCode.Success,
            "member",
            "(userAccountControl=512)",
            Control.Create(new SortRequest(new SortKey("cn", ReverseOrder: true))));

        // A member that is not in the directory: the others, and a partial result.
        await client.ModifyAsync(Group, Change.Add("member", $"CN=Ghost,{Base}"));
        await CheckAsync(members, ResultCode.AffectsMultipleDsas, "member", All);

        // A DN-valued attribute the entry does not have: no entries.
        await CheckAsync([], ResultCode.Success, "managedBy", All);

        // Refusals, whether the control is critical or not.
        await RefusedAsync(ResultCode.UnwillingToPerform, "member", SearchScope.SingleLevel, true);
        await RefusedAsync(ResultCode.InvalidAttributeSyntax, "objectClass", SearchScope.BaseObject, true);
        await RefusedAsync(ResultCode.InvalidAttributeSyntax, "objectClass", SearchScope.BaseObject, false);

        async Task CheckAsync(
            IEnumerable<string> names,
            ResultCode code,
            string attribute,
            string filter,
            params Control[] others)
        {
            var found = await client.FindAsync(
                Group,
                SearchScope.BaseObject,
                filter,
                ["1.1"],
                [Control.Create(new Asq(attribute), true), .. others]);
            Assert.Equal(names, found.Entries.Select(e => e.ObjectName));
            Assert.Equal(code, found.Controls.Find<AsqResponse>()!.Result);
        }

        async Task RefusedAsync(ResultCode code, string attribute, SearchScope scope, bool critical)
        {
            var error = await Assert.ThrowsAnyAsync<LdapResultException>(
                () => client.FindAsync(Group, scope, All, null, Control.Create(new Asq(attribute), critical)));
            Assert.Equal(ResultCode.UnavailableCriticalExtension, error.ResultCode);
            Assert.Equal(code, error.Controls.Find<AsqResponse>()!.Result);
        }
    }

    /// <summary>With the example values of MS-ADTS 3.1.1.3.4.1.5.</summary>
    [Fact]
    public async Task ExtendedDns()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var guid = Convert.FromHexString("B3D4BFBD3C45EE4298E27B4A698A61B8");
        var sid = Convert.FromHexString("01050000000000051500000061EB5B8C50EF705BEFDA808BF4010000");
        await client.ModifyAsync(
            User(1),
            Change.Replace("objectGUID", guid),
            Change.Replace("objectSid", sid));
        guid[0] = 0;
        await client.ModifyAsync(Group, Change.Replace("objectGUID", guid));

        var entry = await ReadAsync(ExtendedDnFormat.String);
        Assert.Equal($"<GUID=bdbfd400-453c-42ee-98e2-7b4a698a61b8>;{Group}", entry.ObjectName);
        Assert.Equal(
            "<GUID=bdbfd4b3-453c-42ee-98e2-7b4a698a61b8>;"
                + "<SID=S-1-5-21-2354834273-1534127952-2340477679-500>;" + User(1),
            entry.Texts("member")[1]);

        // Entries without objectGUID keep their DN.
        Assert.Equal(User(0), entry.Texts("member")[0]);
        Assert.Equal(
            "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b8>;"
                + "<SID=01050000000000051500000061eb5b8c50ef705befda808bf4010000>;" + User(1),
            (await ReadAsync(null)).Texts("member")[1]);

        async Task<SearchResultEntry> ReadAsync(ExtendedDnFormat? format) => Assert.Single((await client.FindAsync(
            Group,
            SearchScope.BaseObject,
            All,
            ["member"],
            Control.Create(new ExtendedDn(format), true))).Entries);
    }

    /// <summary>The entries come all the same, and the result says whether their number is the one expected.</summary>
    [Fact]
    public async Task ExpectedEntryCount()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        foreach (var (minimum, maximum, code) in new[]
        {
            (1u, 1u, ResultCode.Success),
            (2u, 5u, ResultCode.ConstraintViolation),
            (0u, 0u, ResultCode.ConstraintViolation),
        })
        {
            var messages = await client.RespondAsync(
                new SearchRequest(User(1), SearchScope.BaseObject, Filter.MatchAll),
                Control.Create(new ExpectedEntryCount(minimum, maximum), true));
            Assert.Equal(2, messages.Count);
            Assert.Equal(code, ((SearchResultDone)messages[^1].ProtocolOp).Result.ResultCode);
        }
    }

    /// <summary>The parts of a security descriptor that the control asks for.</summary>
    [Fact]
    public async Task SecurityDescriptorFlags()
    {
        // Self-relative, with an owner, a group, an empty SACL and an empty DACL.
        byte[] descriptor =
        [
            1, 0, 0x14, 0x80, 20, 0, 0, 0, 36, 0, 0, 0, 48, 0, 0, 0, 56, 0, 0, 0,
            1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0,
            1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0,
            2, 0, 8, 0, 0, 0, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0,
        ];
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        await client.ModifyAsync(
            Users,
            Change.Replace("nTSecurityDescriptor", descriptor));
        Assert.Equal(descriptor, await ReadAsync());
        var owner = await ReadAsync(Control.Create(new SdFlags(SecurityInformation.Owner), true));
        Assert.Equal([20, 0, 0, 0], Offsets(owner));
        Assert.Equal(36, owner.Length);
        var usual = SecurityInformation.Owner | SecurityInformation.Group | SecurityInformation.Dacl;
        var most = await ReadAsync(Control.Create(new SdFlags(usual), true));
        Assert.Equal([20, 36, 0, 48], Offsets(most));

        async Task<byte[]> ReadAsync(params Control[] controls) => Assert.Single((await client.FindAsync(
            Users,
            SearchScope.BaseObject,
            All,
            ["nTSecurityDescriptor"],
            controls)).Entries).Attributes[0].Values[0];
        static int[] Offsets(byte[] value) =>
            [.. Enumerable.Range(1, 4).Select(i => BinaryPrimitives.ReadInt32LittleEndian(value.AsSpan(4 * i)))];
    }

    [Fact]
    public async Task Statistics()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        foreach (var flags in new GetStatsFlags?[] { null, GetStatsFlags.Stats, 0 })
        {
            var (count, stats) = await SearchAsync(flags);
            Assert.Equal(7, count);
            Assert.Equal([1, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], stats.Select(s => (int)s.Tag!));
            Assert.Equal(7, Stat(5).Number);

            // The Admin and the seven users are in the scope.
            Assert.Equal(8, Stat(6).Number);
            if (flags == 0)
            {
                Assert.Equal((0, null), (Stat(7).Number, Stat(7).Text));
            }
            else
            {
                Assert.Equal(" (cn=User*) \0", Encoding.UTF8.GetString(Stat(7).Text!));
            }

            Stat Stat(int tag) => stats.Single(s => s.Tag == tag);
        }

        var (none, optimized) = await SearchAsync(GetStatsFlags.OnlyOptimize);
        Assert.Equal((0, 0), (none, optimized.Single(s => s.Tag == 5).Number));
        var (all, named) = await SearchAsync(GetStatsFlags.Stats | GetStatsFlags.ExtendedFormat);
        Assert.Equal((7, 7), (all, named.Single(s => s.Name == "Entries Returned").Number));
        Assert.Equal(" (cn=User*) "u8.ToArray(), named.Single(s => s.Name == "Used Filter").Text);
        (_, named) = await SearchAsync(GetStatsFlags.ExtendedFormat);
        Assert.Equal([], named.Single(s => s.Name == "Used Filter").Text!);

        async Task<(int, IReadOnlyList<Stat>)> SearchAsync(GetStatsFlags? flags)
        {
            var found = await client.FindAsync(
                Users,
                SearchScope.SingleLevel,
                "(cn=User*)",
                ["1.1"],
                Control.Create(new GetStats(flags), true));
            return (found.Entries.Count, found.Controls.Find<GetStatsResponse>()!.Stats);
        }
    }

    /// <summary>
    /// As a domain controller does: one control twice is a protocol error, critical or not and also with the same value,
    /// unless the server does not know it. The first problem in the order of the controls is the answer.
    /// </summary>
    [Fact]
    public async Task DoubledControls()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        static Control Flags(bool critical) => Control.Create(new SdFlags(SecurityInformation.Owner), critical);
        static Control Unknown(bool critical) => new("1.2.3.4", critical);
        await SearchAsync(Flags(true));
        await SearchAsync(Unknown(false), Unknown(false));
        await SearchAsync(Flags(true), Flags(true)).AssertFailsAsync(ResultCode.ProtocolError);
        await SearchAsync(Flags(false), Flags(false)).AssertFailsAsync(ResultCode.ProtocolError);
        await SearchAsync(Flags(true), Flags(true), Unknown(true)).AssertFailsAsync(ResultCode.ProtocolError);
        await SearchAsync(Unknown(true), Flags(true), Flags(true))
            .AssertFailsAsync(ResultCode.UnavailableCriticalExtension);

        Task SearchAsync(params Control[] controls) =>
            client.SearchAsync(new SearchRequest(Base, SearchScope.BaseObject, Filter.MatchAll), controls);
    }
}
