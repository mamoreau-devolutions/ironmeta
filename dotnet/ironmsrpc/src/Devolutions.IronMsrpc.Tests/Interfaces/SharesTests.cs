using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Shares;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Client;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

public class SharesTests
{
    private const uint Preferred = 0x1_0000;

    private static readonly ShareInformation Data = new()
    {
        Name = "data",
        Remark = "",
        Path = @"C:\data",
        CurrentUses = 3,
        MaxUses = ShareInformation.Unlimited,
    };

    /// <summary>A self-relative security descriptor with an empty DACL.</summary>
    private static readonly byte[] NoAccess =
    [
        1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0,
    ];

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        Check("ShareEnum1", ServerService.ShareEnum)((null, Ask<ShareInformation>(1), Preferred, 0));
        Check("ShareEnum2", ServerService.ShareEnum)((null, Ask<ShareInformation>(2), Preferred, null));
        Check("ShareGetInfo", ServerService.ShareGetInfo)((null, "data", 2));
        Check("ShareAdd", ServerService.ShareAdd)(
            (null, 2, Info(2, new ShareInformation { Name = "s", Path = @"C:\", Remark = "r" }), 0));
        Check("ShareSetRemark", ServerService.ShareSetInfo)(
            (null, "s", 1004, Info(1004, new ShareInformation { Remark = "r" }), 0));
        Check("ShareAdd502", ServerService.ShareAdd)(
            (null, 502, Info(502, new ShareInformation
            {
                Name = "s",
                Path = @"C:\",
                Remark = "r",
                MaxUses = 5,
                SecurityDescriptor = NoAccess,
            }), 0));
        Check("ShareSetMaxUses", ServerService.ShareSetInfo)(
            (null, "s", 1006, Info(1006, new ShareInformation { MaxUses = 10 }), 0));
        Check("ShareSetSecurity", ServerService.ShareSetInfo)(
            (null, "s", 1501, Info(1501, new ShareInformation { SecurityDescriptor = NoAccess }), 0));
        Check("ShareDel", ServerService.ShareDel)((null, "data", 0));
        Check("ServerGetInfo", ServerService.ServerGetInfo)((null, 101));
        Check("RemoteTod", ServerService.RemoteTod)(null);
        Check("SessionEnum10", ServerService.SessionEnum)(
            (null, null, null, Ask<SessionInformation>(10), Preferred, 0));
        Check("SessionEnum502", ServerService.SessionEnum)(
            (null, @"\\pc", "alice", Ask<SessionInformation>(502), Preferred, 7));
        Check("ConnectionEnum", ServerService.ConnectionEnum)((null, "IPC$", Ask<ShareConnection>(1), Preferred, 0));
        Check("FileEnum", ServerService.FileEnum)((null, @"C:\data", "bob", Ask<OpenFile>(3), Preferred, 0));
        Check("FileClose", ServerService.FileClose)((null, 7));
        Check("SessionDel", ServerService.SessionDel)((null, @"\\10.0.0.5", "alice"));
        Check("SessionDelUser", ServerService.SessionDel)((null, null, "alice"));

        // In two steps, for the type of the literals to come from the operation.
        Action<TRequest> Check<TRequest, TResponse>(
            string name, RpcOperation<TRequest, TResponse> operation) => request =>
        {
            var expected = SharesVectors.Get(name, syntax);
            Assert.Equal(expected, operation.Request.Encode(syntax, request));
            Assert.Equal(expected, operation.Request.Encode(syntax, operation.Request.Decode(syntax, expected)));
            CheckHostile(operation.Request, syntax, expected);
        };
    }

    [Fact]
    public void CloseRequests()
    {
        // MS-SRVS 3.1.4.4 and 3.1.4.6, by hand: the Rust crate does not have them.
        Assert.Equal((11, 13), (ServerService.FileClose.Opnum, ServerService.SessionDel.Opnum));
        Assert.Equal([0, 0, 0, 0, 7, 0, 0, 0], ServerService.FileClose.Request.Encode(NdrSyntax.Ndr20, (null, 7)));
        Assert.Equal(
            [
                0, 0, 0, 0, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0,
                (byte)'\\', 0, (byte)'\\', 0, (byte)'c', 0, 0, 0, 0, 0, 0, 0,
            ],
            ServerService.SessionDel.Request.Encode(NdrSyntax.Ndr20, (null, @"\\c", null)));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Responses(NdrSyntax syntax)
    {
        ShareInformation[] shares =
        [
            new() { Name = "IPC$", Type = ShareType.Ipc | ShareType.Special, Remark = "Remote IPC" },
            new() { Name = "data" },
        ];
        var page = CheckResponse("ShareEnum1Response", ServerService.ShareEnum, syntax)((Page(1, shares), 2, 0, 0));
        Assert.Equal(shares, page.Info.Value!.Entries!);
        Assert.True(shares[0].IsSpecial && !shares[1].IsSpecial);
        page = CheckResponse("ShareEnum2Response", ServerService.ShareEnum, syntax)((Page(2, Data), 5, 1, 234));
        Assert.Equal([Data], page.Info.Value!.Entries!);
        Assert.Equal((5u, 1u, ServerStatus.MoreData), (page.TotalEntries, page.ResumeHandle, page.Status));
        page = CheckResponse("ShareEnumDenied", ServerService.ShareEnum, syntax)(
            (Info<EntryContainer<ShareInformation>>(2, null), 0, null, 5));
        Assert.Null(page.Info.Value);

        var share = CheckResponse("ShareGetInfoResponse", ServerService.ShareGetInfo, syntax)((Info(2, Data), 0));
        Assert.Equal((2u, Data), (share.Info.Level, share.Info.Value));
        share = CheckResponse("ShareGetInfo502Response", ServerService.ShareGetInfo, syntax)(
            (Info(502, Data with { SecurityDescriptor = NoAccess }), 0));
        Assert.Equal(NoAccess, share.Info.Value!.SecurityDescriptor);
        Assert.Equal(Data, share.Info.Value with { SecurityDescriptor = null });
        share = CheckResponse("ShareGetInfoMissing", ServerService.ShareGetInfo, syntax)(
            (Info<ShareInformation>(1, null), ServerStatus.ShareNotFound));
        Assert.Null(share.Info.Value);

        Assert.Equal((7u, 87u), CheckResponse("ParameterResponse", ServerService.ShareAdd, syntax)((7, 87)));
        Assert.Equal((7u, 87u), CheckResponse("ParameterResponse", ServerService.ShareSetInfo, syntax)((7, 87)));
        Assert.Equal(5u, CheckResponse("Status", ServerService.ShareDel, syntax)(5));
        Assert.Equal(5u, CheckResponse("Status", ServerService.FileClose, syntax)(5));
        Assert.Equal(5u, CheckResponse("Status", ServerService.SessionDel, syntax)(5));

        var server = new ServerInformation
        {
            PlatformId = 500,
            Name = "SERVER",
            MajorVersion = 10,
            ServerType = 0x9003,
            Comment = "",
        };
        Assert.Equal(
            server,
            CheckResponse("ServerGetInfoResponse", ServerService.ServerGetInfo, syntax)((Info(101, server), 0))
                .Info.Value);

        var time = new ServerTime
        {
            Elapsed = 1_800_000_000,
            Milliseconds = 1,
            Hours = 8,
            Minutes = 2,
            Seconds = 3,
            Hundredths = 45,
            TimeZone = 300,
            TickInterval = 310,
            Day = 15,
            Month = 1,
            Year = 2027,
            DayOfWeek = 5,
        };
        Assert.Equal(
            (time, 0u), CheckResponse("RemoteTodResponse", ServerService.RemoteTod, syntax)((time, 0)));
        Assert.Equal(new DateTime(2027, 1, 15, 8, 0, 0, DateTimeKind.Utc), time.UtcTime);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void UseResponses(NdrSyntax syntax)
    {
        var bob = new SessionInformation { Client = "10.0.0.5", User = "bob", Seconds = 60, IdleSeconds = 7 };
        var sessions = CheckResponse("SessionEnum10Response", ServerService.SessionEnum, syntax)(
            (Page(10, bob), 1, null, 0));
        Assert.Equal([bob], sessions.Info.Value!.Entries!);
        var alice = new SessionInformation
        {
            Client = @"\\10.0.0.5",
            User = "alice",
            OpenFiles = 2,
            Seconds = 60,
            IdleSeconds = 7,
            UserFlags = 1,
            Transport = @"\Device\NetbiosSmb",
        };
        sessions = CheckResponse("SessionEnum502Response", ServerService.SessionEnum, syntax)(
            (Page(502, alice), 1, null, 0));
        Assert.Equal([alice], sessions.Info.Value!.Entries!);

        var connection = new ShareConnection
        {
            Id = 7,
            Type = ShareType.Ipc,
            OpenFiles = 1,
            Users = 2,
            Seconds = 9,
            User = "alice",
            Name = "10.0.0.5",
        };
        var connections = CheckResponse("ConnectionEnumResponse", ServerService.ConnectionEnum, syntax)(
            (Page(1, connection), 1, 0, 0));
        Assert.Equal([connection], connections.Info.Value!.Entries!);

        var file = new OpenFile
        {
            Id = 7,
            Access = OpenFileAccess.Read | OpenFileAccess.Write,
            Locks = 4,
            Path = @"\PIPE\srvsvc",
            User = "admin",
        };
        var files = CheckResponse("FileEnumResponse", ServerService.FileEnum, syntax)((Page(3, file), 1, 0, 0));
        Assert.Equal([file], files.Info.Value!.Entries!);
    }

    [Fact]
    public void Levels()
    {
        var response = ServerService.ShareEnum.Response;
        var stub = SharesVectors.Get("ShareEnum1Response", NdrSyntax.Ndr20);

        // The level, then the discriminant of the union: they agree, and are known.
        stub[0] = 2;
        Assert.Throws<WireFormatException>(() => response.Decode(NdrSyntax.Ndr20, stub));
        stub[0] = stub[4] = 3;
        Assert.Throws<WireFormatException>(() => response.Decode(NdrSyntax.Ndr20, stub));
        Assert.Throws<ArgumentException>(
            () => response.Encode(NdrSyntax.Ndr20, (Page(3, Data), 0, null, 0)));

        // The password of a share is not kept: nothing can show it.
        var add = ServerService.ShareAdd.Request;
        var request = add.Encode(NdrSyntax.Ndr20, (null, 2, Info(2, Data with { Path = null }), null));
        Assert.Equal(new byte[4], request[40..44]);
        request[46] = 2; // The referent of shi2_passwd.
        request = [.. request[..^4], 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, (byte)'p', 0, 0, 0, .. new byte[4]];
        Assert.Equal(Data with { Path = null }, add.Decode(NdrSyntax.Ndr20, request).Info.Value);
    }

    [Fact]
    public async Task ManagesShares()
    {
        var (client, server) = await ConnectAsync();
        await using var a = client.Rpc;
        await using var b = server;

        var listing = client.GetSharesAsync();
        var asked = await AnswerAsync(server, ServerService.ShareEnum)(
            (Page(1, new ShareInformation { Name = "a" }), 2, 7, ServerStatus.MoreData));
        Assert.Equal((1u, Preferred, 0u), (asked.Info.Level, asked.PreferredLength, asked.ResumeHandle));
        Assert.Null(asked.Info.Value!.Entries);
        asked = await AnswerAsync(server, ServerService.ShareEnum)(
            (Page(1, new ShareInformation { Name = "b" }), 1, 0, 0));
        Assert.Equal(7u, asked.ResumeHandle);
        Assert.Equal(["a", "b"], (await listing).Select(s => s.Name));

        listing = client.GetSharesAsync(withDetails: true);
        Assert.Equal(2u, (await AnswerAsync(server, ServerService.ShareEnum)((Page(2, Data), 1, 0, 0))).Info.Level);
        Assert.Equal([Data], await listing);

        var getting = client.GetShareAsync("data", withDetails: true);
        Assert.Equal((null, "data", 2u), await AnswerAsync(server, ServerService.ShareGetInfo)((Info(2, Data), 0)));
        Assert.Equal(Data, await getting);
        getting = client.GetShareAsync("missing");
        await AnswerAsync(server, ServerService.ShareGetInfo)((Info<ShareInformation>(1, null), 2310));
        await AssertFailsAsync(getting, ServerStatus.ShareNotFound);
        getting = client.GetShareAsync("data");
        await AnswerAsync(server, ServerService.ShareGetInfo)((Info<ShareInformation>(1, null), 0));
        await Assert.ThrowsAsync<WireFormatException>(() => getting);

        var adding = client.AddShareAsync("data", @"C:\data", "r", 5);
        var added = await AnswerAsync(server, ServerService.ShareAdd)((0, 0));
        Assert.Equal((2u, 0u), (added.Level, added.ParameterError));
        Assert.Equal(Data with { Remark = "r", CurrentUses = 0, MaxUses = 5 }, added.Info.Value);
        await adding;
        adding = client.AddShareAsync("data", @"C:\data");
        added = await AnswerAsync(server, ServerService.ShareAdd)((0, ServerStatus.DuplicateShare));
        Assert.Equal(Data with { CurrentUses = 0 }, added.Info.Value);
        await AssertFailsAsync(adding, ServerStatus.DuplicateShare);

        var setting = client.SetShareRemarkAsync("data", "new");
        var set = await AnswerAsync(server, ServerService.ShareSetInfo)((0, 0));
        Assert.Equal(("data", 1004u, "new"), (set.Name, set.Level, set.Info.Value!.Remark));
        await setting;

        var deleting = client.DeleteShareAsync("data");
        Assert.Equal((null, "data", 0u), await AnswerAsync(server, ServerService.ShareDel)(0));
        await deleting;
    }

    /// <summary>The limit of users and the permissions, on a server in memory.</summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task LimitsAndPermissions(NdrSyntax syntax)
    {
        var shares = new Dictionary<string, ShareInformation>(StringComparer.OrdinalIgnoreCase)
        {
            ["C$"] = new() { Name = "C$", Path = @"C:\", Type = ShareType.Disk | ShareType.Special },
            ["IPC$"] = new() { Name = "IPC$", Type = ShareType.Ipc | ShareType.Special },
            ["Printer"] = new() { Name = "Printer", Type = ShareType.PrintQueue },
        };
        var levels = new List<uint>();
        var isAdministrator = true;
        var service = new RpcService(ServerService.Interface)
            .Serve(ServerService.ShareEnum, (_, r) => isAdministrator || r.Info.Level < 2
                ? (Page(r.Info.Level, [.. shares.Values]), (uint)shares.Count, r.ResumeHandle, 0u)
                : (Info<EntryContainer<ShareInformation>>(r.Info.Level, null), 0u, r.ResumeHandle, 5u))
            .Serve(ServerService.ShareAdd, (_, r) =>
            {
                levels.Add(r.Level);
                shares.Add(r.Info.Value!.Name, r.Info.Value);
                return (r.ParameterError, 0u);
            })
            .Serve(ServerService.ShareGetInfo, (_, r) => isAdministrator
                ? (Info(r.Level, shares[r.Name]), 0u)
                : (Info<ShareInformation>(r.Level, null), 5u))
            .Serve(ServerService.ShareSetInfo, (_, r) =>
            {
                levels.Add(r.Level);
                var (old, value) = (shares[r.Name], r.Info.Value!);
                shares[r.Name] = r.Level switch
                {
                    1006 => old with { MaxUses = value.MaxUses },
                    1501 => old with { SecurityDescriptor = value.SecurityDescriptor },
                    _ => old,
                };
                return (r.ParameterError, isAdministrator ? 0u : 5u);
            });
        var config = new BindConfig(service.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 };
        await using var rpc = await TestServer.ConnectAsync(new RpcServer([service]), new Binder(config));
        var client = new ServerServiceClient(rpc);
        await client.AddShareAsync("Data", @"C:\data", "r", 5, NoAccess);
        var share = await client.GetShareWithSecurityAsync("data");
        Assert.Equal((5u, @"C:\data", "r"), (share.MaxUses, share.Path, share.Remark));
        Assert.Equal(NoAccess, share.SecurityDescriptor);
        await client.SetShareMaxUsesAsync("Data", ShareInformation.Unlimited);
        byte[] everyone = [.. NoAccess[..16], 0, 0, 0, 0];
        await client.SetShareSecurityAsync("Data", everyone);
        share = await client.GetShareWithSecurityAsync("Data");
        Assert.Equal(ShareInformation.Unlimited, share.MaxUses);
        Assert.Equal(everyone, share.SecurityDescriptor);

        // An empty descriptor could be taken for one that allows everybody: nothing is sent.
        await Assert.ThrowsAsync<ArgumentException>(() => client.SetShareSecurityAsync("Data", []));
        await Assert.ThrowsAsync<ArgumentException>(
            () => client.AddShareAsync("Other", @"C:\other", securityDescriptor: []));
        Assert.Equal([502, 1006, 1501], levels);

        // The administrative shares are there, and say so.
        var disks = await client.GetDiskSharesAsync(withDetails: true);
        Assert.Equal([("C$", true), ("Data", false)], disks.Select(s => (s.Name, s.IsSpecial)));

        isAdministrator = false;
        Assert.Equal(["C$", "Data"], (await client.GetDiskSharesAsync()).Select(s => s.Name));
        await AssertFailsAsync(client.GetSharesAsync(withDetails: true), ServerStatus.AccessDenied);
        await AssertFailsAsync(client.GetDiskSharesAsync(withDetails: true), ServerStatus.AccessDenied);
        await AssertFailsAsync(client.GetShareWithSecurityAsync("Data"), ServerStatus.AccessDenied);
        await AssertFailsAsync(client.SetShareMaxUsesAsync("Data", 1), ServerStatus.AccessDenied);
    }

    [Fact]
    public async Task ClosesFilesAndSessions()
    {
        var (client, server) = await ConnectAsync();
        await using var a = client.Rpc;
        await using var b = server;

        var listing = client.GetOpenFilesAsync(user: "bob");
        var asked = await AnswerAsync(server, ServerService.FileEnum)(
            (Page(3, new OpenFile { Id = 7, Path = @"C:\data\a.txt" }), 1, 0, 0));
        Assert.Equal((null, "bob", 3u), (asked.BasePath, asked.UserName, asked.Info.Level));
        var file = Assert.Single(await listing);
        var closing = client.CloseFileAsync(file.Id);
        Assert.Equal((null, 7u), await AnswerAsync(server, ServerService.FileClose)(0));
        await closing;
        closing = client.CloseFileAsync(file.Id);
        await AnswerAsync(server, ServerService.FileClose)(ServerStatus.FileNotFound);
        await AssertFailsAsync(closing, ServerStatus.FileNotFound);

        // Clients are listed with a bare address, but must be named with two backslashes.
        var sessions = client.GetSessionsAsync(client: "10.0.0.5", withDetails: true);
        var filter = await AnswerAsync(server, ServerService.SessionEnum)(
            (Page(502, new SessionInformation { Client = "10.0.0.5", User = "bob" }), 1, null, 0));
        Assert.Equal((@"\\10.0.0.5", null, 502u), (filter.ClientName, filter.UserName, filter.Info.Level));
        var session = Assert.Single(await sessions);
        closing = client.CloseSessionsAsync(session.Client, session.User);
        Assert.Equal((null, @"\\10.0.0.5", "bob"), await AnswerAsync(server, ServerService.SessionDel)(0));
        await closing;
        closing = client.CloseSessionsAsync(@"\\pc", null);
        Assert.Equal((null, @"\\pc", null), await AnswerAsync(server, ServerService.SessionDel)(2312));
        await AssertFailsAsync(closing, ServerStatus.SessionNotFound);

        // Everyone's sessions are not closed by mistake.
        await Assert.ThrowsAsync<ArgumentException>(() => client.CloseSessionsAsync(null, ""));

        var connections = client.GetConnectionsAsync("data");
        var qualifier = await AnswerAsync(server, ServerService.ConnectionEnum)(
            (Page(1, new ShareConnection { Id = 1 }), 1, 0, 0));
        Assert.Equal("data", qualifier.Qualifier);
        Assert.Equal(1u, Assert.Single(await connections).Id);
    }

    [Fact]
    public async Task ServerInformationAndTime()
    {
        var (client, server) = await ConnectAsync();
        await using var a = client.Rpc;
        await using var b = server;

        var getting = client.GetServerInformationAsync();
        var information = new ServerInformation { Name = "SERVER" };
        Assert.Equal(
            (null, 101u), await AnswerAsync(server, ServerService.ServerGetInfo)((Info(101, information), 0)));
        Assert.Equal(information, await getting);
        var timing = client.GetTimeAsync();
        await AnswerAsync(server, ServerService.RemoteTod)((new ServerTime { Elapsed = 1 }, 0));
        Assert.Equal(DateTime.UnixEpoch.AddSeconds(1), (await timing).UtcTime);
    }

    [Fact]
    public async Task EnumerationsThatDoNotEnd()
    {
        var (client, server) = await ConnectAsync();
        await using var a = client.Rpc;
        await using var b = server;

        // The same resume handle, none, or no entries: the next page would be the same.
        foreach (var (resume, entries) in ((uint?, ShareInformation[])[])[(0, [Data]), (null, [Data]), (7, [])])
        {
            var listing = client.GetSharesAsync();
            await AnswerAsync(server, ServerService.ShareEnum)((Page(1, entries), 9, resume, ServerStatus.MoreData));
            await AssertFailsAsync(listing, ServerStatus.MoreData);
        }
    }

    private static LeveledInfo<T> Info<T>(uint level, T? value)
        where T : class => new() { Level = level, Value = value };

    private static LeveledInfo<EntryContainer<T>> Ask<T>(uint level) => Info(level, new EntryContainer<T>());

    private static LeveledInfo<EntryContainer<T>> Page<T>(uint level, params T[] entries) =>
        Info(level, new EntryContainer<T> { Entries = entries });

    private static async Task<(ServerServiceClient Client, ScriptedServer Server)> ConnectAsync()
    {
        var (rpc, server) = await ScriptedServer.ConnectAsync(new BindConfig(ServerService.Interface));
        return (new ServerServiceClient(rpc), server);
    }

    private static Func<TResponse, Task<TRequest>> AnswerAsync<TRequest, TResponse>(
        ScriptedServer server, RpcOperation<TRequest, TResponse> operation) => async response =>
    {
        var pdu = await server.ReceiveAsync();
        Assert.Equal(operation.Opnum, Assert.IsType<Request>(pdu.Body).Opnum);
        await server.RespondAsync(pdu.CallId, operation.Response.Encode(NdrSyntax.Ndr64, response));
        return operation.Request.Decode(NdrSyntax.Ndr64, pdu.StubData);
    };

    private static async Task AssertFailsAsync(Task call, uint status)
    {
        var error = await Assert.ThrowsAsync<RpcException>(() => call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    /// <summary>Checks what the response encodes to, and returns it decoded.</summary>
    private static Func<TResponse, TResponse> CheckResponse<TRequest, TResponse>(
        string name, RpcOperation<TRequest, TResponse> operation, NdrSyntax syntax) => response =>
    {
        var expected = SharesVectors.Get(name, syntax);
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
