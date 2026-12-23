using System.Diagnostics;
using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>The sessions of a server in one call, with a server that lets the caller read all or a part.</summary>
public class ServerSessionsTests
{
    private readonly TerminalServicesServer _server = new();
    private readonly HashSet<string> _closedPipes = [];
    private readonly List<string> _openedPipes = [];

    [Fact]
    public async Task ReadsEverything()
    {
        var (sessions, failures) = await ServerSessions.ReadAsync(ConnectAsync);
        Assert.Empty(failures);
        Assert.Equal([0, 1, 2], sessions.Select(s => s.Id));

        var services = sessions[0];
        Assert.Equal((null, null, null), (services.UserName, services.LastInputTime, services.Client));
        Assert.Equal(0u, Assert.Single(services.Processes!).Information.ProcessId);

        Assert.Equal(("alice", "EXAMPLE", "Console"), (sessions[1].UserName, sessions[1].Domain, sessions[1].Name));
        Assert.Equal(TerminalServicesServer.Now.AddMinutes(-3), sessions[1].LastInputTime);
        Assert.Equal(TerminalServicesServer.Now.AddHours(-1), sessions[1].LogonTime);
        Assert.Equal((false, true), (sessions[1].IsDesktopLocked, sessions[2].IsDesktopLocked));
        var process = Assert.Single(sessions[1].Processes!);
        Assert.Equal("notepad.exe", process.Information.ImageName);
        Assert.Equal((new RpcSid(5, 32, 544), @"BUILTIN\Administrators"), (process.OwnerSid, process.Owner));

        Assert.Equal("LAPTOP", sessions[2].Client?.ComputerName);
        Assert.Equal(_server.Session(2).RemoteAddress, sessions[2].RemoteAddress);
        Assert.Empty(sessions[2].Processes!);
        Assert.Equal(0, _server.OpenHandles);
    }

    [Fact]
    public async Task ReadsNoProcessesUnlessAsked()
    {
        var (sessions, failures) = await ServerSessions.ReadAsync(ConnectAsync, includeProcesses: false);
        Assert.Empty(failures);
        Assert.All(sessions, s => Assert.Null(s.Processes));
        Assert.Equal([LocalSessionManager.Pipe, RemoteConnectionManager.Pipe], _openedPipes);
    }

    /// <summary>A disconnected session has no client; what is known of it stays.</summary>
    [Fact]
    public async Task ReadsDisconnectedSessions()
    {
        _server.Session(2).State = SessionState.Disconnected;
        var (sessions, failures) = await ServerSessions.ReadAsync(ConnectAsync);
        Assert.Empty(failures);
        Assert.Equal(("bob", SessionState.Disconnected), (sessions[2].UserName, sessions[2].State));
        Assert.Null(sessions[2].LastInputTime);
        Assert.Null(sessions[2].Client);
        Assert.Null(sessions[2].RemoteAddress);
    }

    /// <summary>A client that shows the logon screen is known, though nobody is logged on.</summary>
    [Fact]
    public async Task ReadsTheClientBeforeTheLogon()
    {
        _server.Session(2).State = SessionState.Connected;
        _server.Session(2).UserName = "";
        var (sessions, failures) = await ServerSessions.ReadAsync(ConnectAsync);
        Assert.Empty(failures);
        Assert.Equal((null, SessionState.Connected), (sessions[2].UserName, sessions[2].State));
        Assert.Null(sessions[2].LastInputTime);
        Assert.Equal("LAPTOP", sessions[2].Client?.ComputerName);
        Assert.Equal(_server.Session(2).RemoteAddress, sessions[2].RemoteAddress);
    }

    /// <summary>An account that may only list sees the list, and why there is not more.</summary>
    [Theory]
    [InlineData(RemoteConnectionManager.Pipe, "connections")]
    [InlineData(WinStation.Pipe, "processes")]
    [InlineData(LocalSecurityAuthority.Pipe, "owners")]
    public async Task ToleratesClosedPipes(string pipe, string operation)
    {
        _closedPipes.Add(pipe);
        var (sessions, failures) = await ServerSessions.ReadAsync(ConnectAsync);
        var failure = Assert.Single(failures);
        Assert.Equal((null, operation), (failure.SessionId, failure.Operation));
        Assert.IsType<UnauthorizedAccessException>(failure.Error);
        Assert.Equal([null, "alice", "bob"], sessions.Select(s => s.UserName));

        Assert.Equal(operation == "connections", sessions[2].Client is null);
        Assert.Equal(operation == "processes", sessions[1].Processes is null);
        if (operation == "owners")
        {
            var process = Assert.Single(sessions[1].Processes!);
            Assert.Equal((new RpcSid(5, 32, 544), null), (process.OwnerSid, process.Owner));
        }
    }

    /// <summary>The server refuses one session, and another ends while it is read.</summary>
    [Fact]
    public async Task ToleratesRefusedAndEndedSessions()
    {
        var sessions = new RpcService(LocalSessionManager.SessionInterface)
            .Serve(LocalSessionManager.GetSessionInformation, (_, id) => (new SessionInformation(), id switch
            {
                1 => TerminalServicesServer.HAccessDenied,
                2 => TerminalServicesServer.NoSuchSession,
                _ => 0u,
            }));
        var result = await ServerSessions.ReadAsync((pipe, interfaces, token) => pipe == LocalSessionManager.Pipe
            ? TestServer.ConnectAsync(_server.EnumerationService, sessions)
            : ConnectAsync(pipe, interfaces, token));
        Assert.Equal([0, 1], result.Sessions.Select(s => s.Id));
        Assert.Equal(("Console", null), (result.Sessions[1].Name, result.Sessions[1].UserName));
        var failure = Assert.Single(result.Failures);
        Assert.Equal((1, "information"), (failure.SessionId, failure.Operation));
        Assert.Equal(TerminalServicesServer.HAccessDenied, Assert.IsType<RpcException>(failure.Error).Status);
    }

    [Fact]
    public async Task FailsWithoutTheList()
    {
        _closedPipes.Add(LocalSessionManager.Pipe);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => ServerSessions.ReadAsync(ConnectAsync));

        // To give up is no failure of the server.
        _closedPipes.Clear();
        using var canceled = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ServerSessions.ReadAsync(
            (pipe, interfaces, token) =>
            {
                if (pipe == WinStation.Pipe)
                {
                    canceled.Cancel();
                    token.ThrowIfCancellationRequested();
                }

                return ConnectAsync(pipe, interfaces, token);
            },
            cancellationToken: canceled.Token));
    }

    /// <summary>
    /// The Rust client <c>cargo build -p ironmsrpc-tsts --example sessions</c>, whose program is in
    /// <c>IRONMSRPC_TEST_RUST_SESSIONS</c>: the test is skipped without it. Over TCP, since it is another process.
    /// </summary>
    [SkippableFact]
    public async Task TheRustClient()
    {
        var program = Environment.GetEnvironmentVariable("IRONMSRPC_TEST_RUST_SESSIONS");
        Skip.If(string.IsNullOrEmpty(program), "IRONMSRPC_TEST_RUST_SESSIONS is not set");
        var account = new NetworkCredential("carol", "Passw0rd!", "EXAMPLE");
        var server = new RpcServer(
            [
                _server.EnumerationService, _server.SessionService, _server.ConnectionService, _server.ListenerService,
                _server.WinStationService, Names(),
            ],
            new RpcServerOptions { Accounts = [account], SecurityContextFactory = SspiSecurityContextFactory.Instance });
        using var stop = new CancellationTokenSource();
        var port = TestServer.Listen(listener => server.ListenAsync(listener, stop.Token));
        var start = new ProcessStartInfo(program!, ["127.0.0.1", $"{port}"])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["IRONMSRPC_USER"] = $@"{account.Domain}\{account.UserName}";
        start.Environment["IRONMSRPC_PASSWORD"] = account.Password;
        using var process = Process.Start(start)!;
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(limit.Token);
            var error = process.StandardError.ReadToEndAsync(limit.Token);
            await process.WaitForExitAsync(limit.Token);
            Assert.True(process.ExitCode == 0, await error);
            var now = new DateTimeOffset(TerminalServicesServer.Now).ToUnixTimeSeconds();
            Assert.Equal(
                [
                    "session 0 4 Services - - - logon - input -",
                    "  process 0 - -",
                    $"session 1 0 Console alice  - logon {now - 3600} input {now - 180}",
                    @"  process 1234 notepad.exe BUILTIN\Administrators",
                    $"session 2 0 RDP-Tcp#0 bob LAPTOP 192.0.2.7:50000 logon {now - 3600} input {now}",
                    "counters 0 in 20 out 1000",
                    "counters 1 in 20 out 1000",
                    "counters 2 in 20 out 1000",
                    "listener 1 RDP-Tcp",
                    "listener 0 Other",
                ],
                (await output).Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => line.TrimEnd('\r')));
            Assert.Equal(0, _server.OpenHandles);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill();
            }

            await stop.CancelAsync();
        }
    }

    private static RpcService Names() => new RpcService(LocalSecurityAuthority.Interface)
        .Serve(LocalSecurityAuthority.OpenPolicy2, (_, _) => (new ContextHandle(0, Guid.NewGuid()), 0u))
        .Serve(LocalSecurityAuthority.Close, (_, _) => (default, 0u))
        .Serve(LocalSecurityAuthority.LookupSids2, (_, r) => (
            new ReferencedDomains { Domains = [new PolicyDomain { Name = "BUILTIN", Sid = new RpcSid(5, 32) }] },
            [.. r.Sids.Select(_ => new TranslatedName { Use = SidNameUse.Alias, Name = "Administrators" })],
            (uint)r.Sids.Length,
            0u));

    private async Task<RpcClient> ConnectAsync(
        string pipe, IReadOnlyList<SyntaxId> interfaces, CancellationToken cancellationToken)
    {
        _openedPipes.Add(pipe);
        if (_closedPipes.Contains(pipe))
        {
            throw new UnauthorizedAccessException(pipe);
        }

        IRpcService[] services = pipe switch
        {
            LocalSessionManager.Pipe => [_server.EnumerationService, _server.SessionService],
            RemoteConnectionManager.Pipe => [_server.ConnectionService],
            WinStation.Pipe => [_server.WinStationService],
            _ => [Names()],
        };
        var rpc = await TestServer.ConnectAsync(services);
        Assert.Equal(services.Select(s => s.Interface), interfaces);
        return rpc;
    }
}
