using System.Buffers.Binary;
using System.Globalization;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Xunit;
using static Devolutions.IronLdap.Tests.Server.TestServer;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>Operations that change the directory.</summary>
public class WriteTests
{
    private static PartialAttribute Class(params string[] names) => new("objectClass", names);

    private static Task<bool> HasAsync(LdapClient client, string dn, string attribute, string value) =>
        client.CompareAsync(new CompareRequest(dn, attribute, System.Text.Encoding.UTF8.GetBytes(value)));

    private static Change SetPassword(ModifyOperation operation, string password) =>
        new(operation, UnicodePwd(password));

    private static PartialAttribute UnicodePwd(string password) =>
        new(ActiveDirectory.UnicodePwd, [ActiveDirectory.EncodeUnicodePwd(password)]);

    [Fact]
    public async Task Writes()
    {
        await using var server = Start();
        await using (var anonymous = await server.ConnectAsync(LdapAuthentication.Anonymous))
        {
            await anonymous.DeleteAsync(User(0)).AssertFailsAsync(ResultCode.InsufficientAccessRights);
        }

        await using var client = await server.ConnectAsync(Simple);
        const string Staff = $"OU=Staff,{Base}";
        const string Bob = $"CN=Bob,{Staff}";
        await client.AddAsync(Staff, Class("organizationalUnit"));
        await client.AddAsync(Bob, Class("user"), new("logonCount", "1"));
        await client.AddAsync(Bob, Class("user")).AssertFailsAsync(ResultCode.EntryAlreadyExists);
        await client.AddAsync($"CN=X,OU=Nowhere,{Base}", Class("user")).AssertFailsAsync(ResultCode.NoSuchObject);
        await client.ModifyAsync(
            Bob,
            Change.Add("mail", "bob@example.com"),
            new(ModifyOperation.Increment, new("logonCount", "2")));
        Assert.True(await HasAsync(client, Bob, "logonCount", "3"));
        Assert.False(await HasAsync(client, Bob, "mail", "x@example.com"));

        // A failed change leaves the entry as it was.
        await client.ModifyAsync(Bob, Change.Replace("mail", "new@example.com"), Change.Delete("title"))
            .AssertFailsAsync(ResultCode.NoSuchAttribute);
        Assert.True(await HasAsync(client, Bob, "mail", "bob@example.com"));
        await client.DeleteAsync(Staff).AssertFailsAsync(ResultCode.NotAllowedOnNonLeaf);

        // Renaming the OU moves Bob with it.
        await client.ModifyDnAsync(new ModifyDnRequest(Staff, "OU=People", true));
        const string People = $"OU=People,{Base}";
        Assert.Null(server.Entry(Bob));
        Assert.NotNull(server.Entry($"CN=Bob,{People}"));
        Assert.Equal(["People"u8.ToArray()], server.Entry(People)!.Values("ou"));
        await client.ModifyDnAsync(new ModifyDnRequest($"CN=Bob,{People}", "CN=Robert", false, Users));
        Assert.True(await HasAsync(client, $"CN=Robert,{Users}", "cn", "Bob"));
        await client.DeleteAsync($"CN=Robert,{Users}");
        await client.DeleteAsync(People);
        Assert.Equal(11, server.Server.Access(directory => directory.Count));

        var missing = await Assert.ThrowsAsync<LdapResultException>(() => client.DeleteAsync($"CN=X,CN=Y,{Users}"));
        Assert.Equal((ResultCode.NoSuchObject, Users), (missing.ResultCode, missing.Result.MatchedDn));
    }

    [Fact]
    public async Task Passwords()
    {
        await using var server = Start();
        await using (var plain = await server.ConnectAsync(Simple))
        {
            // The client refuses to send one in clear, and so does the server to take it.
            await plain.ModifyAsync(ModifyRequest.ResetPassword(Admin, "N3w-p@ss"))
                .AssertFailsAsync(ResultCode.UnwillingToPerform);
        }

        await using (var sealedClient = await server.ConnectAsync(Ntlm()))
        {
            await sealedClient.ChangePasswordAsync(Admin, "wrong", "N3w-p@ss")
                .AssertFailsAsync(ResultCode.ConstraintViolation);
            await sealedClient.ChangePasswordAsync(Admin, Password, "N3w-p@ss");
        }

        await server.ConnectAsync(Ntlm()).AssertFailsAsync(ResultCode.InvalidCredentials);
        await using (var client = await server.ConnectAsync(Ntlm("N3w-p@ss")))
        {
            await client.ResetPasswordAsync(Admin, Password);
        }

        await (await server.ConnectAsync(Simple)).DisposeAsync();
    }

    [Fact]
    public async Task PasswordHistory()
    {
        await using var server = Start(new LdapServerOptions { PasswordHistory = 2 });
        await using var client = await server.ConnectAsync(Ntlm());

        // The current password is in the history; an administrator's reset ignores it, without the policy hints.
        await client.ChangePasswordAsync(Admin, Password, Password).AssertFailsAsync(ResultCode.ConstraintViolation);
        await Hinted(Password).AssertFailsAsync(ResultCode.UnwillingToPerform);
        await client.ResetPasswordAsync(Admin, Password);

        // A history of 2: the previous password too, but not the one before.
        await client.ChangePasswordAsync(Admin, Password, "Second-1");
        await client.ChangePasswordAsync(Admin, "Second-1", "Third-1");
        await Hinted("Second-1").AssertFailsAsync(ResultCode.UnwillingToPerform);
        await client.ChangePasswordAsync(Admin, "Third-1", Password);

        Task Hinted(string password) => client.ModifyAsync(
            ModifyRequest.ResetPassword(Admin, password),
            [Control.Create(new PolicyHints(PolicyHints.Enforce), true)]);
    }

    /// <summary>
    /// <c>unicodePwd</c> with other changes, in an add, a batch and a restore: it always becomes the password, which no
    /// search returns.
    /// </summary>
    [Fact]
    public async Task PasswordsWithOtherChanges()
    {
        await using var server = Start(new LdapServerOptions { PasswordHistory = 2 });
        await using var client = await server.ConnectAsync(Ntlm());
        const string New = $"CN=New,{Users}";
        PartialAttribute[] attributes = [Class("user"), new("sAMAccountName", "new"), UnicodePwd("First-1")];
        await using (var plain = await server.ConnectAsync(Simple))
        {
            await plain.AddAsync(New, attributes).AssertFailsAsync(ResultCode.UnwillingToPerform);
        }

        await client.AddAsync(New, attributes);
        await CheckAsync("First-1");
        await client.ModifyAsync(
            New,
            SetPassword(ModifyOperation.Replace, "Second-1"),
            Change.Replace("description", "a"));
        await CheckAsync("Second-1");

        // The other change fails: the password stays, and so does the history: the current password and the one before.
        await client.ModifyAsync(New, SetPassword(ModifyOperation.Replace, "Third-1"), Change.Delete("title", "none"))
            .AssertFailsAsync(ResultCode.NoSuchAttribute);
        await CheckAsync("Second-1");
        await client.ChangePasswordAsync(New, "Second-1", "First-1").AssertFailsAsync(ResultCode.ConstraintViolation);

        // A batch on a sealed connection is encrypted too.
        var batch = await client.BatchAsync(
        [
            new ModifyRequest(
                New,
                [SetPassword(ModifyOperation.Replace, "Third-1"), Change.Replace("description", "b")]),
        ]);
        Assert.Null(batch.Failure);
        await CheckAsync("Third-1");
        Assert.Equal(["b"u8.ToArray()], server.Entry(New)!.Values("description"));

        await client.DeleteAsync(New);
        var show = Control.Create(new ShowDeleted(), true);
        var deleted = await client.FindAsync(Base, SearchScope.WholeSubtree, "(isDeleted=TRUE)", null, show);
        var restore = new ModifyRequest(
            Assert.Single(deleted.Entries).ObjectName,
            [
                Change.Delete("isDeleted"),
                Change.Replace("distinguishedName", New),
                SetPassword(ModifyOperation.Replace, "Fourth-1"),
            ]);
        await client.ModifyAsync(restore, [show]);
        await CheckAsync("Fourth-1");

        async Task CheckAsync(string password)
        {
            Assert.False((await client.ReadAsync(New)).Has(ActiveDirectory.UnicodePwd));
            await (await server.ConnectAsync(Ntlm(password, "new"))).DisposeAsync();
        }
    }

    /// <summary>Neither filters nor compares find a password, which searches do not return.</summary>
    [Fact]
    public async Task PasswordsCannotBeProbed()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        foreach (var filter in new[] { "(userPassword=*)", "(userPassword=P*)", "(userPassword>=A)" })
        {
            Assert.Empty((await client.FindAsync(Base, SearchScope.WholeSubtree, filter)).Entries);
        }

        await HasAsync(client, Admin, "userPassword", Password).AssertFailsAsync(ResultCode.NoSuchAttribute);
    }

    [Fact]
    public async Task TreeDelete()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        await client.DeleteAsync(Users).AssertFailsAsync(ResultCode.NotAllowedOnNonLeaf);
        await client.DeleteAsync(Users, [Control.Create(new TreeDelete(), true)]);
        var left = await client.FindAsync(Base, SearchScope.WholeSubtree, "(objectClass=*)", ["1.1"]);
        Assert.Equal([Group, Base], left.Names());
    }

    /// <summary>
    /// At most so many objects per delete, the deepest first and never the root before the end, with
    /// <c>adminLimitExceeded</c> until the subtree is gone.
    /// </summary>
    [Fact]
    public async Task TreeDeleteEx()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        Assert.Equal(9, Count());

        // 0 means 2.
        await Delete(0).AssertFailsAsync(ResultCode.AdminLimitExceeded);
        Assert.Equal(7, Count());
        await Delete(3).AssertFailsAsync(ResultCode.AdminLimitExceeded);
        Assert.Equal(4, Count());
        await Delete(4);
        Assert.Equal(0, Count());

        int Count() => server.Server.Access(directory => directory.CountSubtree(Users));
        Task Delete(uint limit) => client.DeleteAsync(Users, [Control.Create(new TreeDeleteEx(limit), true)]);
    }

    /// <summary>
    /// A deleted object keeps its attributes under <c>CN=Deleted Objects</c>, shown on request, and can be restored.
    /// </summary>
    [Fact]
    public async Task DeletedObjects()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var show = Control.Create(new ShowDeleted(), true);
        await client.DeleteAsync(User(2));
        Assert.Empty((await FindAsync()).Entries);
        var deleted = Assert.Single((await FindAsync(show)).Entries);

        // This server makes the GUID of an entry that has none from the USN of the deletion.
        var guid = deleted.Attribute("objectGUID")!.Values[0];
        Assert.Equal(
            $"CN=User2\\0ADEL:{ActiveDirectory.GuidString(guid)},CN=Deleted Objects,{Base}",
            deleted.ObjectName);
        Assert.Equal("TRUE", deleted.Text("isDeleted"));
        Assert.Equal(Users, deleted.Text("lastKnownParent"));

        // A restore needs the control, and a parent for the new DN.
        await client.ModifyAsync(Restore(User(2))).AssertFailsAsync(ResultCode.NoSuchObject);
        await client.ModifyAsync(Restore($"CN=User2,OU=Nowhere,{Base}"), [show])
            .AssertFailsAsync(ResultCode.NoSuchObject);
        await client.ModifyAsync(Restore(User(2)), [show]);
        var restored = Assert.Single((await FindAsync()).Entries);
        Assert.Equal(User(2), restored.ObjectName);
        Assert.False(restored.Has("isDeleted"));
        Assert.Equal([guid], restored.Attribute("objectGUID")!.Values);
        Assert.All((await FindAsync(show)).Entries, entry => Assert.False(entry.Has("isDeleted")));

        Task<LdapSearchResults> FindAsync(params Control[] controls) =>
            client.FindAsync(Base, SearchScope.WholeSubtree, "(cn=User2)", null, controls);
        ModifyRequest Restore(string dn) =>
            new(deleted.ObjectName, [Change.Delete("isDeleted"), Change.Replace("distinguishedName", dn)]);
    }

    [Fact]
    public async Task PermissiveModify()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var permissive = Control.Create(new PermissiveModify());
        var add = new ModifyRequest(Admin, [Change.Add("cn", "Admin")]);
        var delete = new ModifyRequest(Admin, [Change.Delete("cn", "Nobody")]);
        await client.ModifyAsync(add).AssertFailsAsync(ResultCode.AttributeOrValueExists);
        await client.ModifyAsync(delete).AssertFailsAsync(ResultCode.NoSuchAttribute);
        await client.ModifyAsync(add, [permissive]);
        await client.ModifyAsync(delete, [permissive]);
        Assert.Equal("Admin", (await client.ReadAsync(Admin, "cn")).Text("cn"));
    }

    /// <summary>
    /// <c>LDAP_SERVER_VERIFY_NAME_OID</c>: writes that name another global catalog fail with <c>unavailable</c>.
    /// </summary>
    [Fact]
    public async Task VerifyNames()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var unknown = Control.Create(new VerifyName("gc.elsewhere.invalid"), true);
        await client.ModifyAsync(
            new ModifyRequest(Admin, [Change.Replace("description", "known")]),
            [Control.Create(new VerifyName("DC.Example.com"), true)]);
        await client.ModifyAsync(new ModifyRequest(Admin, [Change.Replace("description", "unknown")]), [unknown])
            .AssertFailsAsync(ResultCode.Unavailable);
        await client.AddAsync(new AddRequest($"CN=Verified,{Base}", [Class("group")]), [unknown])
            .AssertFailsAsync(ResultCode.Unavailable);
        var found = await client.FindAsync(
            Admin,
            SearchScope.BaseObject,
            "(objectClass=*)",
            ["description"],
            Control.Create(new DnInput(Admin), true));
        Assert.Equal("known", Assert.Single(found.Entries).Text("description"));
    }

    /// <summary>
    /// Controls that change nothing here are accepted, critical, as on a domain controller; others are not.
    /// </summary>
    [Fact]
    public async Task AcceptedControls()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var found = await client.FindAsync(
            Group,
            SearchScope.BaseObject,
            "(objectClass=*)",
            null,
            Control.Create(new ShowDeactivatedLink(), true),
            Control.Create(new RangeRetrievalNoErr(), true),
            Control.Create(new ThreadTraceOverride(), true),
            new Control(AdControlOids.SearchHints, true));
        Assert.Single(found.Entries);
        await client.ModifyAsync(
            new ModifyRequest(Group, [Change.Replace("description", "forced")]),
            [
                Control.Create(new ForceUpdate(), true),
                Control.Create(new BypassQuota(), true),
                Control.Create(new LazyCommit(), true),
                Control.Create(new SetCorrelationId(Guid.NewGuid()), true),
            ]);
        Assert.Equal("forced", (await client.ReadAsync(Group, "description")).Text("description"));
        await client.DeleteAsync(Group, [new Control("1.2.3.4", true)])
            .AssertFailsAsync(ResultCode.UnavailableCriticalExtension);
        await client.DeleteAsync(Group, [new Control("1.2.3.4")]);

        // The value of a known control that is malformed is an error of the operation, not of the connection.
        await client.FindAsync(Base, SearchScope.BaseObject, "(cn=*)", null, new Control(AdControlOids.Asq, true, [1]))
            .AssertFailsAsync(ResultCode.ProtocolError);
    }

    /// <summary>
    /// Dynamic objects (RFC 2589): <c>entryTTL</c>, constructed, refreshed by its operation or a modify.
    /// </summary>
    [Fact]
    public async Task DynamicObjects()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        const string Dynamic = $"CN=Dynamic,{Base}";
        await client.AddAsync(Dynamic, Class("contact", "dynamicObject"), new("entryTTL", "1000"));
        await CheckAsync(1000);
        Assert.Equal(2000u, await client.RefreshTtlAsync(Dynamic, 2000));
        await CheckAsync(2000);
        Assert.Equal(900u, await client.RefreshTtlAsync(Dynamic, 10));
        await client.ModifyAsync(Dynamic, Change.Replace("entryTTL", "3000"));
        await CheckAsync(3000);
        await client.ModifyAsync(Dynamic, Change.Replace("entryTTL", "10"));
        await CheckAsync(900);
        await client.RefreshTtlAsync(Users, 1000).AssertFailsAsync(ResultCode.ObjectClassViolation);

        async Task CheckAsync(int granted)
        {
            var ttl = int.Parse(
                (await client.ReadAsync(Dynamic, "entryTTL")).Text("entryTTL"),
                CultureInfo.InvariantCulture);
            Assert.InRange(ttl, granted - 10, granted);

            // Not among all the attributes, and the expiry stays hidden.
            var all = await client.ReadAsync(Dynamic);
            Assert.False(all.Has("entryTTL") || all.Has("msDS-Entry-Time-To-Die"));
        }
    }

    [Fact]
    public async Task DynamicObjectsExpire()
    {
        var directory = Directory();
        directory.MinTimeToLive = 1;
        await using var server = Start(null, directory);
        await using var client = await server.ConnectAsync(Simple);
        const string Dynamic = $"CN=Dynamic,{Base}";
        await client.AddAsync(Dynamic, Class("container", "dynamicObject"), new("entryTTL", "1"));
        await client.AddAsync($"CN=Child,{Dynamic}", Class("contact"));
        await client.ReadAsync(Dynamic);
        await Task.Delay(2100);
        foreach (var dn in new[] { Dynamic, $"CN=Child,{Dynamic}" })
        {
            await client.ReadAsync(dn).AssertFailsAsync(ResultCode.NoSuchObject);
        }

        await client.ReadAsync(Users);
    }

    /// <summary>The control's owner goes into the new object's security descriptor, the rest of which stays.</summary>
    [Fact]
    public async Task SetOwner()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        await AddAsync("Alone", null, "S-1-5-32-544");
        Assert.Equal("O:BA", await DescriptorAsync("Alone"));

        // Owner and group SYSTEM, and an empty DACL.
        var system = ActiveDirectory.SidFromString("S-1-5-18")!;
        byte[] given =
        [
            1, 0, 0x04, 0x80, 20, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0,
            .. system,
            .. system,
            2, 0, 8, 0, 0, 0, 0, 0,
        ];
        await AddAsync("Given", given, "S-1-5-32-545");
        Assert.Equal("O:BUG:SYD:", await DescriptorAsync("Given"));
        await AddAsync("Bad", null, "not a SID").AssertFailsAsync(ResultCode.UnwillingToPerform);

        Task AddAsync(string name, byte[]? descriptor, string sid)
        {
            List<PartialAttribute> attributes = [Class("contact")];
            if (descriptor is not null)
            {
                attributes.Add(new("nTSecurityDescriptor", [descriptor]));
            }

            return client.AddAsync(
                new AddRequest($"CN={name},{Base}", attributes),
                [Control.Create(new SetOwner(sid), true)]);
        }

        async Task<string?> DescriptorAsync(string name) => Sddl.SecurityDescriptor(
            (await client.ReadAsync($"CN={name},{Base}", "nTSecurityDescriptor")).Attributes[0].Values[0]);
    }

    /// <summary>
    /// The quota usage of a user, whose deleted objects count too, or of the SID in the control.
    /// </summary>
    [Fact]
    public async Task Quotas()
    {
        const string AdminSid = "S-1-5-21-1-2-3-500";
        const string Container = $"CN=NTDS Quotas,{Base}";
        await using var server = Start();
        server.Server.Access(directory =>
        {
            var sid = new PartialAttribute("objectSid", [ActiveDirectory.SidFromString(AdminSid)!]);
            directory.Modify(Admin, [new(ModifyOperation.Add, sid)]);
            directory.Add(Container, [Class("msDS-QuotaContainer")]);
        });
        await using var client = await server.ConnectAsync(Simple);
        foreach (var (name, owner) in new[]
        {
            ("Mine0", AdminSid), ("Mine1", AdminSid), ("Mine2", AdminSid), ("Theirs", "S-1-5-32-544"),
        })
        {
            await client.AddAsync(
                new AddRequest($"CN={name},{Base}", [Class("contact")]),
                [Control.Create(new SetOwner(owner), true)]);
        }

        await client.DeleteAsync($"CN=Mine0,{Base}");
        Assert.Equal(("-1", "3"), await ReadAsync(null));
        Assert.Equal(("-1", "1"), await ReadAsync("S-1-5-32-544"));
        Assert.Equal(("-1", "0"), await ReadAsync("S-1-5-18"));

        async Task<(string, string)> ReadAsync(string? sid)
        {
            Control[] controls = sid is null
                ? []
                : [Control.Create(new Quota(ActiveDirectory.SidFromString(sid)!), true)];
            var found = await client.FindAsync(
                Container,
                SearchScope.BaseObject,
                "(objectClass=*)",
                ["msDS-QuotaEffective", "msDS-QuotaUsed"],
                controls);
            var entry = Assert.Single(found.Entries);
            return (entry.Text("msDS-QuotaEffective"), entry.Text("msDS-QuotaUsed"));
        }
    }

    [Fact]
    public async Task UpdateStatistics()
    {
        var invocation = Guid.NewGuid();
        await using var server = Start(new LdapServerOptions { InvocationId = invocation });
        await using var client = await server.ConnectAsync(Simple);
        var control = Control.Create(new UpdateStats(), true);
        var search = await client.FindAsync(Base, SearchScope.BaseObject, "(objectClass=*)", ["1.1"], control);
        Assert.Equal((invocation, 0ul), Read(search.Controls));
        var add = await client.AddAsync(new AddRequest($"CN=Stats,{Base}", [Class("contact")]), [control]);
        Assert.Equal((invocation, server.Server.Access(directory => directory.HighestUsn)), Read(add.Controls));

        static (Guid, ulong) Read(IReadOnlyList<Control> controls)
        {
            var stats = controls.Find<UpdateStatsResponse>()!.Stats;
            return (new Guid(Value("1.2.840.113556.1.4.2209")),
                BinaryPrimitives.ReadUInt64LittleEndian(Value("1.2.840.113556.1.4.2208")));

            byte[] Value(string id) => stats.Single(stat => stat.StatId == $"{id}\0").StatValue;
        }
    }

    /// <summary>A batch runs in order until a request fails, which undoes the ones before it.</summary>
    [Fact]
    public async Task Batches()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var search = new LdapMessage(
            3,
            new SearchRequest(Base, SearchScope.SingleLevel, Filter.Parse("(cn=Batch*)"), "cn"));
        var done = await client.BatchAsync([Add(1, "Batch1"), Add(2, "Batch2"), search]);
        Assert.Null(done.Failure);
        Assert.Equal(
            [
                (1, typeof(AddResponse)), (2, typeof(AddResponse)), (3, typeof(SearchResultEntry)),
                (3, typeof(SearchResultEntry)), (3, typeof(SearchResultDone)),
            ],
            done.Messages.Select(m => (m.MessageId, m.ProtocolOp.GetType())));

        // The duplicate add fails: Batch3 is undone, and the search after it never runs.
        var failed = await client.BatchAsync([Add(1, "Batch3"), Add(2, "Batch1"), search]);
        Assert.Equal([1, 2], failed.Messages.Select(m => m.MessageId));
        Assert.Equal(2, failed.Failure?.MessageId);
        Assert.Equal(ResultCode.EntryAlreadyExists, failed.Failure?.Result.ResultCode);
        Assert.Null(server.Entry($"CN=Batch3,{Base}"));

        // A request that a batch cannot hold: nothing runs.
        await client.BatchAsync(
        [
            new DelRequest($"CN=Batch1,{Base}"),
            new CompareRequest(Base, "objectClass", "domain"u8.ToArray()),
        ]).AssertFailsAsync(ResultCode.UnwillingToPerform);
        Assert.NotNull(server.Entry($"CN=Batch1,{Base}"));
        Assert.Empty((await client.BatchAsync(Array.Empty<LdapMessage>())).Messages);

        static LdapMessage Add(int id, string name) =>
            new(id, new AddRequest($"CN={name},{Base}", [Class("contact")]));
    }

    /// <summary>A batch that would return too many messages fails as a whole, and changes nothing.</summary>
    [Fact]
    public async Task BatchMessageLimit()
    {
        await using var server = Start(new LdapServerOptions { MaxBatchReturnMessages = 4 });
        await using var client = await server.ConnectAsync(Simple);
        var search = new SearchRequest(Admin, SearchScope.BaseObject, Filter.MatchAll, "1.1");
        Assert.Equal(4, (await client.BatchAsync([search, search])).Messages.Count);
        await client.BatchAsync([search, search, search]).AssertFailsAsync(ResultCode.SizeLimitExceeded);
        await client.BatchAsync(Enumerable.Range(1, 5).Select(
                i => new ModifyRequest(Admin, [Change.Replace("description", $"{i}")])))
            .AssertFailsAsync(ResultCode.SizeLimitExceeded);
        Assert.Null(server.Entry(Admin)!.Attribute("description"));
    }

    /// <summary>Undoing a batch does not undo what other connections changed meanwhile.</summary>
    [Fact]
    public async Task BatchRollbackKeepsOtherChanges()
    {
        await using var server = Start();
        await using var batches = await server.ConnectAsync(Simple);
        await using var adds = await server.ConnectAsync(Simple);

        // The last one exists already.
        var failing = Enumerable.Range(0, 21).Select(
            i => new AddRequest($"CN=Undone{i % 20},{Base}", [Class("contact")])).ToList();
        var batching = Task.Run(async () =>
        {
            for (var i = 0; i < 100; i++)
            {
                Assert.NotNull((await batches.BatchAsync(failing)).Failure);
            }
        });
        var added = 0;
        while (!batching.IsCompleted)
        {
            await adds.AddAsync($"CN=Kept{added++},{Base}", Class("contact"));
        }

        await batching;
        Assert.True(added > 0);
        Assert.Equal(added, await CountAsync("(cn=Kept*)"));
        Assert.Equal(0, await CountAsync("(cn=Undone*)"));

        async Task<int> CountAsync(string filter) => (await adds.SearchPaged(
            new SearchRequest(Base, SearchScope.SingleLevel, Filter.Parse(filter), "1.1"),
            500).ToResultsAsync()).Entries.Count;
    }

    [Fact]
    public async Task CrossDomainMoves()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var control = Control.Create(new CrossDomainMoveTarget("dc.other.example"), true);
        var move = new ModifyDnRequest(User(1), "CN=User1", true);
        await client.ModifyDnAsync(move, [control]).AssertFailsAsync(ResultCode.UnwillingToPerform);
        await client.ModifyDnAsync(move with { NewSuperior = "CN=Users,DC=other,DC=example" }, [control])
            .AssertFailsAsync(ResultCode.NoSuchObject);
    }
}
