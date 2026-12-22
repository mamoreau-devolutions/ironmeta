using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Shares;
using Devolutions.IronMsrpc.Interfaces.Workstation;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

public class WorkstationTests
{
    private const uint Preferred = 0x1_0000;

    private static readonly WorkstationInformation Information = new()
    {
        PlatformId = 500,
        ComputerName = "SERVER",
        DomainName = "CONTOSO",
        MajorVersion = 10,
    };

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        Check("GetInfo", WorkstationService.GetInfo)((null, 100));
        Check("UserEnum", WorkstationService.UserEnum)((null, Ask<LoggedOnUser>(1), Preferred, 0));
        Check("TransportEnum", WorkstationService.TransportEnum)((null, Ask<WorkstationTransport>(0), Preferred, 7));
        Check("JoinInformation", WorkstationService.GetJoinInformation)((null, null));
        Check("ComputerNames", WorkstationService.EnumerateComputerNames)((null, 2, 0));

        // In two steps, for the type of the literals to come from the operation.
        Action<TRequest> Check<TRequest, TResponse>(
            string name, RpcOperation<TRequest, TResponse> operation) => request =>
        {
            var expected = WorkstationVectors.Get(name, syntax);
            Assert.Equal(expected, operation.Request.Encode(syntax, request));
            Assert.Equal(expected, operation.Request.Encode(syntax, operation.Request.Decode(syntax, expected)));
            CheckHostile(operation.Request, syntax, expected);
        };
    }

    [Fact]
    public void RequestBytes()
    {
        Assert.Equal(
            [
                0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 4, 0, 2, 0, 0, 0,
                0, 0,
            ],
            WorkstationService.UserEnum.Request.Encode(
                NdrSyntax.Ndr20, (null, Ask<LoggedOnUser>(1), Preferred, 0)));
        Assert.Equal(
            [0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0],
            WorkstationService.EnumerateComputerNames.Request.Encode(
                NdrSyntax.Ndr20, (null, (ushort)ComputerNameType.All, 0)));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Responses(NdrSyntax syntax)
    {
        Assert.Equal(
            Information,
            CheckResponse("GetInfoResponse", WorkstationService.GetInfo, syntax)((Info(100, Information), 0))
                .Info.Value);
        Assert.Null(
            CheckResponse("GetInfoDenied", WorkstationService.GetInfo, syntax)(
                (Info<WorkstationInformation>(100, null), 5)).Info.Value);

        var alice = new LoggedOnUser { UserName = "alice", LogonDomain = "CONTOSO", LogonServer = "DC1" };
        var users = CheckResponse("UserEnumResponse", WorkstationService.UserEnum, syntax)(
            (Page(1, alice), 1, null, 0));
        Assert.Equal([alice], users.Info.Value!.Entries!);

        var transport = new WorkstationTransport
        {
            QualityOfService = 1,
            VirtualCircuits = 2,
            Name = @"\Device\NetBT_Tcpip_{0}",
            Address = "00155D000001",
            IsRoutable = true,
        };
        var transports = CheckResponse("TransportEnumResponse", WorkstationService.TransportEnum, syntax)(
            (Page(0, transport), 1, 1, WorkstationStatus.MoreData));
        Assert.Equal([transport], transports.Info.Value!.Entries!);
        Assert.Equal((1u, WorkstationStatus.MoreData), (transports.ResumeHandle, transports.Status));

        Assert.Equal(
            ("CONTOSO", (ushort)JoinStatus.Domain, 0u),
            CheckResponse("JoinInformationResponse", WorkstationService.GetJoinInformation, syntax)(
                ("CONTOSO", 3, 0)));
        var names = CheckResponse("ComputerNamesResponse", WorkstationService.EnumerateComputerNames, syntax)(
            (["pc.example.test"], 0));
        Assert.Equal("pc.example.test", Assert.Single(names.Names!));
        Assert.Null(
            CheckResponse("ComputerNamesDenied", WorkstationService.EnumerateComputerNames, syntax)((null, 5)).Names);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task AgainstTheTestServer(NdrSyntax syntax)
    {
        string[] users = ["alice", "bob", "carol", "dave", "erin"];
        const int PageSize = 2;
        var calls = 0;
        var service = new RpcService(WorkstationService.Interface)
            .Serve(WorkstationService.GetInfo, (_, request) =>
            {
                Assert.Equal((null, 100u), request);
                return (Info(100, Information), 0u);
            })
            .Serve(WorkstationService.UserEnum, (_, request) =>
            {
                calls++;
                Assert.Equal((1u, Preferred), (request.Info.Level, request.PreferredLength));
                Assert.Null(request.Info.Value!.Entries);
                var start = (int)request.ResumeHandle!.Value;
                LoggedOnUser[] page =
                [
                    .. users.Skip(start).Take(PageSize)
                        .Select(u => new LoggedOnUser { UserName = u, LogonDomain = "EXAMPLE", LogonServer = "DC" }),
                ];
                var end = start + page.Length;
                return (
                    Page(1, page),
                    (uint)users.Length,
                    (uint)end,
                    end < users.Length ? WorkstationStatus.MoreData : WorkstationStatus.Success);
            })
            .Serve(WorkstationService.GetJoinInformation, (_, _) => ("EXAMPLE", (ushort)JoinStatus.Domain, 0u))
            .Serve(WorkstationService.EnumerateComputerNames, (_, request) =>
                request.NameType == (ushort)ComputerNameType.All
                    ? (["pc.example.test", null], 0u)
                    : (null, WorkstationStatus.AccessDenied));
        var options = new RpcServerOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MinimumAuthLevel = AuthLevel.PacketPrivacy,
        };
        var config = new BindConfig(service.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 };
        await using var rpc = await TestServer.ConnectAsync(
            new RpcServer([service], options), TestServer.Authenticated(config));
        Assert.Equal(syntax, rpc.Context(service.Interface).Syntax);
        var client = new WorkstationServiceClient(rpc);

        Assert.Equal(Information, await client.GetInformationAsync());
        var found = await client.GetLoggedOnUsersAsync();
        Assert.Equal(users, found.Select(u => u.UserName));
        Assert.All(found, u => Assert.Equal(("EXAMPLE", "DC"), (u.LogonDomain, u.LogonServer)));
        Assert.Equal(3, calls);
        Assert.Equal(new JoinInformation("EXAMPLE", JoinStatus.Domain), await client.GetJoinInformationAsync());
        Assert.Equal(["pc.example.test"], await client.GetComputerNamesAsync());
        await FailsAsync(WorkstationStatus.AccessDenied, () => client.GetComputerNamesAsync(ComputerNameType.Primary));

        // An operation that the server lacks.
        var fault = await Assert.ThrowsAsync<RpcException>(() => client.GetTransportsAsync());
        Assert.Equal((RpcError.Fault, RpcStatus.NcaSOpRngError), (fault.Error, fault.Status));
    }

    [Fact]
    public async Task HostileServers()
    {
        var user = new LoggedOnUser { UserName = "alice" };
        (LeveledInfo<EntryContainer<LoggedOnUser>> Info, uint, uint? Resume, uint) page = default;
        LoggedOnUser[]? endless = null;
        var service = new RpcService(WorkstationService.Interface)
            .Serve(WorkstationService.UserEnum, (_, request) =>
                endless is null ? page : (Page(1, endless), 0, request.ResumeHandle + 1, WorkstationStatus.MoreData))
            .Serve(WorkstationService.TransportEnum, (_, _) =>
                (Page(0, new WorkstationTransport { Name = "t" }), 1, null, WorkstationStatus.MoreData))
            .Serve(WorkstationService.GetInfo, (_, _) => (Info<WorkstationInformation>(100, null), 0u));
        await using var rpc = await TestServer.ConnectAsync(service);
        var client = new WorkstationServiceClient(rpc);

        // The same resume handle, none, or no entries: the next page would be the same.
        foreach (var (resume, entries) in ((uint?, LoggedOnUser[])[])[(0, [user]), (null, [user]), (7, [])])
        {
            page = (Page(1, entries), 9, resume, WorkstationStatus.MoreData);
            await FailsAsync(WorkstationStatus.MoreData, () => client.GetLoggedOnUsersAsync());
        }

        await FailsAsync(WorkstationStatus.MoreData, () => client.GetTransportsAsync());

        // The number of entries that the server claims does not matter; a null container has none.
        page = (Page(1, user), uint.MaxValue, null, 0);
        Assert.Equal([user], await client.GetLoggedOnUsersAsync());
        page = (Info<EntryContainer<LoggedOnUser>>(1, null), 1, null, 0);
        Assert.Empty(await client.GetLoggedOnUsersAsync());

        // Always a new resume handle: the client stops at its limit.
        endless = [.. Enumerable.Repeat(new LoggedOnUser(), 20_000)];
        await Assert.ThrowsAsync<WireFormatException>(() => client.GetLoggedOnUsersAsync());

        await Assert.ThrowsAsync<WireFormatException>(() => client.GetInformationAsync());
    }

    private static LeveledInfo<T> Info<T>(uint level, T? value)
        where T : class => new() { Level = level, Value = value };

    private static LeveledInfo<EntryContainer<T>> Ask<T>(uint level) => Info(level, new EntryContainer<T>());

    private static LeveledInfo<EntryContainer<T>> Page<T>(uint level, params T[] entries) =>
        Info(level, new EntryContainer<T> { Entries = entries });

    private static async Task FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    /// <summary>Checks what the response encodes to, and returns it decoded.</summary>
    private static Func<TResponse, TResponse> CheckResponse<TRequest, TResponse>(
        string name, RpcOperation<TRequest, TResponse> operation, NdrSyntax syntax) => response =>
    {
        var expected = WorkstationVectors.Get(name, syntax);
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
