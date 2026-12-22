using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Tests.Client;
using Sam = Devolutions.IronMsrpc.Interfaces.Accounts.SecurityAccountManager;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

public class AccountsTests
{
    private static readonly ContextHandle Handle = new(0, new Guid(1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4));
    private static readonly RpcSid Sid = new(5, 21, 1, 2, 3, 500);

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    private static UserInformation User => new()
    {
        LastLogon = DateTime.FromFileTimeUtc(0x01DA_0000_8000_0000),
        PasswordLastSet = DateTime.FromFileTimeUtc(0x01DA_0001_0000_0001),
        PasswordCanChange = DateTime.FromFileTimeUtc(0x01DA_0002_0000_0000),
        UserName = "alice",
        FullName = "Alice A",
        HomeDirectory = "h",
        HomeDirectoryDrive = "H:",
        ScriptPath = "s",
        ProfilePath = "p",
        Description = "comment",
        Workstations = "w",
        UserComment = "c",
        Parameters = "m",
        LmHash = "AB",
        PrivateData = "d",
        SecurityDescriptor = [1, 2, 3],
        Rid = 1104,
        PrimaryGroupRid = 513,
        AccountControl = UserAccountControl.NormalAccount | UserAccountControl.DoNotExpirePassword,
        WhichFields = 0x00FF_FFFF,
        LogonHours = new LogonHours { UnitsPerWeek = 168, Hours = [.. Enumerable.Repeat((byte)0xFF, 21)] },
        BadPasswordCount = 1,
        LogonCount = 42,
        CountryCode = 2,
        CodePage = 3,
        IsNtPasswordPresent = true,
        IsPasswordExpired = true,
    };

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        Check("Connect", Sam.Connect)((null, 0x31));
        Check("EnumerateUsers", Sam.EnumerateUsersInDomain)((Handle, 7, 0x10, 0x10000));
        Check("EnumerateGroups", Sam.EnumerateGroupsInDomain)((Handle, 7, 0x10000));
        Check("EnumerateGroups", Sam.EnumerateAliasesInDomain)((Handle, 7, 0x10000));
        Check("EnumerateGroups", Sam.EnumerateDomainsInSamServer)((Handle, 7, 0x10000));
        Check("LookupDomain", Sam.LookupDomainInSamServer)((Handle, "Builtin"));
        Check("OpenDomain", Sam.OpenDomain)((Handle, 0x300, Sid));
        Check("LookupNames", Sam.LookupNamesInDomain)((Handle, 2, new(["abc", "de"], Sam.MaxLookup)));
        Check("LookupIds", Sam.LookupIdsInDomain)((Handle, 3, new([500, 501, 502], Sam.MaxLookup)));
        Check("OpenUser", Sam.OpenUser)((Handle, 0x1B, 500));
        Check("OpenUser", Sam.OpenGroup)((Handle, 0x1B, 500));
        Check("OpenUser", Sam.OpenAlias)((Handle, 0x1B, 500));
        Check("GetAliasMembership", Sam.GetAliasMembership)((Handle, [Sid, new RpcSid(5, 11)]));
        Check("QueryUser", Sam.QueryInformationUser2)((Handle, UserInfoBuffer.AllClass));
        Check("QueryLockout", Sam.QueryInformationDomain2)((Handle, DomainInfoBuffer.LockoutClass));
        Check("QueryGroup", Sam.QueryInformationGroup)((Handle, GroupInfoBuffer.GeneralClass));
        Check("QueryGroup", Sam.QueryInformationAlias)((Handle, AliasInfoBuffer.GeneralClass));
        Check("CreateUser", Sam.CreateUser2InDomain)((Handle, "bob", 0x10, 0x1001B));
        Check("CreateAlias", Sam.CreateAliasInDomain)((Handle, "bob", 0x1001B));
        Check("CreateAlias", Sam.CreateGroupInDomain)((Handle, "bob", 0x1001B));
        Check("AddMemberToGroup", Sam.AddMemberToGroup)((Handle, 1105, 7));
        Check("RemoveMemberFromGroup", Sam.RemoveMemberFromGroup)((Handle, 1105));
        Check("AliasMember", Sam.AddMemberToAlias)((Handle, Sid));
        Check("AliasMember", Sam.RemoveMemberFromAlias)((Handle, Sid));
        Check("SetUserFullName", Sam.SetInformationUser2)((Handle, 8, new UserInfoBuffer.FullName("Bob")));
        Check("SetUserComment", Sam.SetInformationUser2)((Handle, 13, new UserInfoBuffer.AdminComment("x")));
        Check("SetUserControl", Sam.SetInformationUser2)(
            (Handle, 16, new UserInfoBuffer.Control((UserAccountControl)0x211)));
        Check("SetAliasName", Sam.SetInformationAlias)((Handle, 2, new AliasInfoBuffer.AliasName("x")));
        Check("SetAliasComment", Sam.SetInformationAlias)((Handle, 3, new AliasInfoBuffer.AdminComment("x")));

        // In two steps, for the type of the literals to come from the operation.
        Action<TRequest> Check<TRequest, TResponse>(
            string name, RpcOperation<TRequest, TResponse> operation) => request =>
        {
            var expected = AccountsVectors.Get(name, syntax);
            Assert.Equal(expected, operation.Request.Encode(syntax, request));
            Assert.Equal(expected, operation.Request.Encode(syntax, operation.Request.Decode(syntax, expected)));
            CheckHostile(operation.Request, syntax, expected);
        };
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Enumerations(NdrSyntax syntax)
    {
        SamEntry[] entries =
        [
            new() { Rid = WellKnownRid.Administrator, Name = "Administrator" },
            new() { Rid = 501, Name = "Guest" },
        ];
        var response = CheckResponse("Enumeration", Sam.EnumerateUsersInDomain, syntax)(
            (7, entries, 2, SamStatus.MoreEntries));
        Assert.Equal(entries, response.Entries);
        Assert.Equal((7u, 2u, SamStatus.MoreEntries), (response.Context, response.Count, response.Status));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void LookupsAndMembers(NdrSyntax syntax)
    {
        string?[] names = ["Administrator", null];
        var found = CheckResponse("LookupIdsResponse", Sam.LookupIdsInDomain, syntax)(
            (names, [1, 8], SamStatus.SomeNotMapped));
        Assert.Equal(names, found.Names);
        Assert.Equal([1, 8], found.Uses);
        Assert.Equal(SamStatus.SomeNotMapped, found.Status);

        GroupMembership[] groups = [new() { Rid = 513, Attributes = (GroupAttributes)7 }];
        Assert.Equal(groups, CheckResponse("Groups", Sam.GetGroupsForUser, syntax)((groups, 0)).Groups);

        var members = CheckResponse("GroupMembers", Sam.GetMembersInGroup, syntax)(
            (new GroupMembers { Rids = [500, 1104], Attributes = [7, 6] }, 0)).Members!;
        Assert.Equal([500, 1104], members.Rids);
        Assert.Equal([7, 6], members.Attributes);

        RpcSid[] sids = [Sid, new(5, 11)];
        var parameters = Sam.GetMembersInAlias.Response;
        Assert.Equal(sids, parameters.Decode(syntax, parameters.Encode(syntax, (sids, 0))).Members);
        var domain = Sam.LookupDomainInSamServer.Response;
        Assert.Equal((Sid, 0u), domain.Decode(syntax, domain.Encode(syntax, (Sid, 0))));
        Assert.Equal("S-1-5-21-1-2-3-500", Sid.ToString());

        // A server that found nothing sends null pointers.
        var nothing = new byte[64];
        Assert.Null(Sam.EnumerateUsersInDomain.Response.Decode(syntax, nothing).Entries);
        Assert.Empty(Sam.LookupNamesInDomain.Response.Decode(syntax, nothing).Rids);
        Assert.Empty(parameters.Decode(syntax, nothing).Members);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Informations(NdrSyntax syntax)
    {
        var group = new GroupInformation
        {
            Name = "Domain Users",
            Attributes = (GroupAttributes)7,
            MemberCount = 12,
            Description = "All domain users",
        };
        Check("Group", Sam.QueryInformationGroup, new GroupInfoBuffer.General(group));
        Check(
            "Alias",
            Sam.QueryInformationAlias,
            new AliasInfoBuffer.General(new AliasInformation { Name = "Administrators", MemberCount = 3 }));
        Check(
            "Password",
            Sam.QueryInformationDomain2,
            new DomainInfoBuffer.Password(new DomainPasswordPolicy
            {
                MinimumLength = 7,
                HistoryLength = 24,
                Properties = PasswordProperties.Complex,
                MaximumAge = TimeSpan.FromDays(42),
                MinimumAge = TimeSpan.FromDays(1),
            }));
        Check(
            "Lockout",
            Sam.QueryInformationDomain2,
            new DomainInfoBuffer.Lockout(new DomainLockoutPolicy
            {
                Duration = null,
                ObservationWindow = TimeSpan.FromMinutes(30),
                Threshold = 5,
            }));
        Check(
            "General",
            Sam.QueryInformationDomain2,
            new DomainInfoBuffer.General(new DomainInformation
            {
                DomainName = "CONTOSO",
                ReplicaSourceNodeName = "",
                ModifiedCount = 0x1_2345_6789,
                ServerState = 1,
                ServerRole = 3,
                IsUasCompatibilityRequired = true,
                UserCount = 10,
                GroupCount = 20,
                AliasCount = 30,
            }));

        void Check<TBuffer>(
            string name,
            RpcOperation<(ContextHandle, ushort), (TBuffer? Buffer, uint Status)> operation,
            TBuffer buffer)
            where TBuffer : class =>
            Assert.Equal((buffer, 0u), CheckResponse(name, operation, syntax)((buffer, 0)));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void UserInformations(NdrSyntax syntax)
    {
        var response = CheckResponse("User", Sam.QueryInformationUser2, syntax)((new UserInfoBuffer.All(User), 0));
        var user = Assert.IsType<UserInfoBuffer.All>(response.Buffer).Value;
        Assert.Equal(User.SecurityDescriptor, user.SecurityDescriptor);
        Assert.Equal(User.LogonHours.Hours, user.LogonHours.Hours);

        // Records compare arrays by reference.
        var hours = new LogonHours();
        Assert.Equal(
            User with { SecurityDescriptor = null, LogonHours = hours },
            user with { SecurityDescriptor = null, LogonHours = hours });
        Assert.DoesNotContain("Hash", user.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("PrivateData =", user.ToString(), StringComparison.Ordinal);
    }

    /// <summary>"Never" is 0 or the highest time, and the lowest duration.</summary>
    [Fact]
    public void TimesAndDurations()
    {
        Assert.Null(SamNdr.OldFileTime.Decode(NdrSyntax.Ndr20, new byte[8]));
        Assert.Null(SamNdr.OldFileTime.Decode(
            NdrSyntax.Ndr20, new byte[] { 255, 255, 255, 255, 255, 255, 255, 127 }));
        Assert.Null(SamNdr.OldFileTime.Decode(
            NdrSyntax.Ndr20, new byte[] { 255, 255, 255, 255, 255, 255, 255, 255 }));
        Assert.Null(SamNdr.OldDuration.Decode(NdrSyntax.Ndr20, new byte[] { 0, 0, 0, 0, 0, 0, 0, 128 }));
        Assert.Equal(
            TimeSpan.FromMinutes(20), SamNdr.Duration.Decode(NdrSyntax.Ndr20, BitConverter.GetBytes(-12_000_000_000)));
        Assert.Equal(4, SamNdr.OldFileTime.Alignment(NdrSyntax.Ndr64));
    }

    [Fact]
    public void ReadOnlyOpnums()
    {
        ushort[] reading =
        [
            Sam.Connect.Opnum,
            Sam.CloseHandle.Opnum,
            Sam.LookupDomainInSamServer.Opnum,
            Sam.EnumerateDomainsInSamServer.Opnum,
            Sam.OpenDomain.Opnum,
            Sam.EnumerateGroupsInDomain.Opnum,
            Sam.EnumerateUsersInDomain.Opnum,
            Sam.EnumerateAliasesInDomain.Opnum,
            Sam.LookupNamesInDomain.Opnum,
            Sam.LookupIdsInDomain.Opnum,
            Sam.OpenUser.Opnum,
            Sam.GetGroupsForUser.Opnum,
            Sam.GetAliasMembership.Opnum,
            Sam.OpenGroup.Opnum,
            Sam.GetMembersInGroup.Opnum,
            Sam.OpenAlias.Opnum,
            Sam.GetMembersInAlias.Opnum,
            Sam.QueryInformationUser2.Opnum,
            Sam.QueryInformationDomain2.Opnum,
            Sam.QueryInformationGroup.Opnum,
            Sam.QueryInformationAlias.Opnum,
        ];
        Assert.Equal(
            [0, 1, 5, 6, 7, 11, 13, 15, 17, 18, 34, 39, 16, 19, 25, 27, 33, 47, 46, 20, 28],
            reading.Select(o => (int)o));
        Assert.All(reading, o => Assert.Contains(o, Sam.ReadOnlyOpnums));

        ushort[] writing =
        [
            Sam.CreateUser2InDomain.Opnum,
            Sam.DeleteUser.Opnum,
            Sam.CreateAliasInDomain.Opnum,
            Sam.DeleteAlias.Opnum,
            Sam.AddMemberToAlias.Opnum,
            Sam.RemoveMemberFromAlias.Opnum,
            Sam.SetInformationUser2.Opnum,
            Sam.SetInformationAlias.Opnum,
            Sam.CreateGroupInDomain.Opnum,
            Sam.AddMemberToGroup.Opnum,
            Sam.DeleteGroup.Opnum,
            Sam.RemoveMemberFromGroup.Opnum,
        ];
        Assert.Equal([50, 35, 14, 30, 31, 32, 58, 29, 10, 22, 23, 24], writing.Select(o => (int)o));

        // The password changes, SamrSetSecurityObject and SamrValidatePassword.
        Assert.All(
            (ushort[])[.. writing, 38, 54, 55, 73, 66, 2, 67],
            o => Assert.DoesNotContain(o, Sam.ReadOnlyOpnums));
    }

    [Fact]
    public async Task ClientEnumerates()
    {
        var (rpc, server) = await ScriptedServer.ConnectAsync(new BindConfig(Sam.Interface));
        await using var a = rpc;
        await using var b = server;
        var sam = new SamClient(rpc);
        var domain = await OpenAsync(sam, server);

        var users = sam.GetUsersAsync(domain, UserAccountControl.NormalAccount);
        var request = await AnswerAsync(server, Sam.EnumerateUsersInDomain)(
            (9, [new SamEntry { Rid = 500, Name = "a" }], 1, SamStatus.MoreEntries));
        Assert.Equal((Handle, 0u, 0x10u, 0x10000u), request);
        request = await AnswerAsync(server, Sam.EnumerateUsersInDomain)(
            (10, [new SamEntry { Rid = 501, Name = "b" }], 1, 0));
        Assert.Equal(9u, request.Context);
        Assert.Equal(["a", "b"], (await users).Select(u => u.Name));

        // The same context again: no progress.
        var groups = sam.GetGroupsAsync(domain);
        await AnswerAsync(server, Sam.EnumerateGroupsInDomain)(
            (0, [new SamEntry { Name = "g" }], 1, SamStatus.MoreEntries));
        var error = await Assert.ThrowsAsync<RpcException>(() => groups);
        Assert.Equal((RpcError.Status, SamStatus.MoreEntries), (error.Error, error.Status));

        // No entry: no progress either.
        var aliases = sam.GetAliasesAsync(domain);
        await AnswerAsync(server, Sam.EnumerateAliasesInDomain)((5, null, 0, SamStatus.MoreEntries));
        await Assert.ThrowsAsync<RpcException>(() => aliases);
    }

    [Fact]
    public async Task ClientLookups()
    {
        var (rpc, server) = await ScriptedServer.ConnectAsync(new BindConfig(Sam.Interface));
        await using var a = rpc;
        await using var b = server;
        var sam = new SamClient(rpc);
        var domain = await OpenAsync(sam, server);

        // More than one call takes; nothing comes back for the second one.
        var names = Enumerable.Range(0, Sam.MaxLookup + 1).Select(i => $"n{i}").ToArray();
        var lookup = sam.LookupNamesAsync(domain, names);
        var rids = Enumerable.Range(1000, Sam.MaxLookup).Select(i => (uint)i).ToArray();
        var request = await AnswerAsync(server, Sam.LookupNamesInDomain)(
            (rids, [.. rids.Select(_ => (uint)SidNameUse.User)], 0));
        Assert.Equal((1000u, 1000), (request.Count, request.Names.Items.Length));
        request = await AnswerAsync(server, Sam.LookupNamesInDomain)(([], [], SamStatus.NoneMapped));
        Assert.Equal((1u, 1000L), (request.Count, request.Names.MaximumCount));
        Assert.Equal("n1000", Assert.Single(request.Names.Items));
        var found = await lookup;
        Assert.Equal(names, found.Select(f => f.Name));
        Assert.Equal(new SamLookup(1999, "n999", SidNameUse.User), found[999]);
        Assert.Equal(new SamLookup(0, "n1000", SidNameUse.Unknown), found[1000]);

        var byRid = sam.LookupRidsAsync(domain, [500, 12345]);
        await AnswerAsync(server, Sam.LookupIdsInDomain)((["Administrator", null], [1, 8], SamStatus.SomeNotMapped));
        Assert.Equal(
            [new(500, "Administrator", SidNameUse.User), new(12345, "", SidNameUse.Unknown)], await byRid);

        var failed = sam.LookupRidsAsync(domain, [500]);
        await AnswerAsync(server, Sam.LookupIdsInDomain)(([], [], SamStatus.AccessDenied));
        Assert.Equal(SamStatus.AccessDenied, (await Assert.ThrowsAsync<RpcException>(() => failed)).Status);

        // Success, without what was asked for or with something else.
        var policy = sam.GetPasswordPolicyAsync(domain);
        await AnswerAsync(server, Sam.QueryInformationDomain2)((null, 0));
        await Assert.ThrowsAsync<WireFormatException>(() => policy);
        policy = sam.GetPasswordPolicyAsync(domain);
        await AnswerAsync(server, Sam.QueryInformationDomain2)(
            (new DomainInfoBuffer.Lockout(new DomainLockoutPolicy()), 0));
        await Assert.ThrowsAsync<WireFormatException>(() => policy);
    }

    [Fact]
    public async Task ClientHandles()
    {
        var (rpc, server) = await ScriptedServer.ConnectAsync(new BindConfig(Sam.Interface));
        await using var a = rpc;
        await using var b = server;
        var sam = new SamClient(rpc);
        var user = await OpenAsync(sam, server);
        var set = sam.SetUserAccountControlAsync(user, UserAccountControl.NormalAccount);
        var request = await AnswerAsync(server, Sam.SetInformationUser2)(0u);
        Assert.Equal((Handle, (ushort)16, new UserInfoBuffer.Control(UserAccountControl.NormalAccount)), request);
        await set;

        // A deletion that fails leaves the handle open; one that succeeds closes it.
        var delete = sam.DeleteUserAsync(user);
        await AnswerAsync(server, Sam.DeleteUser)((Handle, SamStatus.AccessDenied));
        await Assert.ThrowsAsync<RpcException>(() => delete);
        Assert.Equal(Handle, user.Value);
        delete = sam.DeleteUserAsync(user);
        await AnswerAsync(server, Sam.DeleteUser)((default, 0));
        await delete;
        Assert.Throws<ObjectDisposedException>(() => user.Value);
        await user.DisposeAsync();

        var alias = await OpenAsync(sam, server);
        var close = alias.DisposeAsync();
        Assert.Equal(Handle, await AnswerAsync(server, Sam.CloseHandle)((default, 0)));
        await close;
        await alias.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => sam.GetAliasMembersAsync(alias));
    }

    private static async Task<SamHandle> OpenAsync(SamClient sam, ScriptedServer server)
    {
        var open = sam.OpenServerAsync();
        Assert.Equal((null, 0x31u), await AnswerAsync(server, Sam.Connect)((Handle, 0)));
        return await open;
    }

    /// <summary>Receives a call of <paramref name="operation"/> and answers it.</summary>
    private static Func<TResponse, Task<TRequest>> AnswerAsync<TRequest, TResponse>(
        ScriptedServer server, RpcOperation<TRequest, TResponse> operation) => async response =>
    {
        var stub = new List<byte>();
        RpcPdu pdu;
        do
        {
            pdu = await server.ReceiveAsync();
            Assert.Equal(operation.Opnum, Assert.IsType<Request>(pdu.Body).Opnum);
            stub.AddRange(pdu.StubData.ToArray());
        }
        while (!pdu.IsLastFragment);

        var encoded = operation.Response.Encode(NdrSyntax.Ndr64, response);
        const int FragmentSize = 4000;
        for (var i = 0; i < encoded.Length; i += FragmentSize)
        {
            var flags = (i == 0 ? PfcFlags.FirstFragment : 0)
                | (i + FragmentSize >= encoded.Length ? PfcFlags.LastFragment : 0);
            await server.RespondAsync(pdu.CallId, encoded[i..Math.Min(i + FragmentSize, encoded.Length)], flags);
        }

        return operation.Request.Decode(NdrSyntax.Ndr64, stub.ToArray());
    };

    private static Func<TResponse, TResponse> CheckResponse<TRequest, TResponse>(
        string name, RpcOperation<TRequest, TResponse> operation, NdrSyntax syntax) => response =>
    {
        var expected = AccountsVectors.Get(name, syntax);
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
}
