using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>The C# client against the C# server.</summary>
public class WinRmServerTests
{
    private const string Ns = TestRepository.Namespace;

    private static readonly TimeSpan Short = TimeSpan.FromMilliseconds(100);

    private static TestServer Start(Repository? repository = null, WinRmServerOptions? options = null) =>
        new(new WmiService(repository ?? TestRepository.Create()), options);

    private static Instance Created(string name) => Instance.New("__InstanceCreationEvent", "")
        .With("TargetInstance", new Value.InstanceValue(TestRepository.Process(name, "77")));

    private static async Task<Fault> FaultAsync(Func<Task> call) =>
        (await Assert.ThrowsAsync<WsManFaultException>(call)).Fault;

    [Fact]
    public async Task AWrongPasswordIsRefused()
    {
        await using var server = Start();
        await using var client = new WinRmClient(server.Client(password: "wrong"));
        Assert.Equal(401, (await Assert.ThrowsAsync<WinRmException>(() => client.ConnectAsync())).StatusCode);
    }

    [Fact]
    public async Task QueriesAndGet()
    {
        await using var server = Start();
        await using var client = new WinRmClient(server.Client()) { BatchSize = 7 };
        var os = Assert.Single(await client.QueryAsync("SELECT * FROM Win32_OperatingSystem").ToListAsync());
        Assert.Equal("ironwmi test OS", os.Text("Caption"));
        Assert.Equal("2026-12-20T08:45:29.557429-05:00", os.Text("LastBootUpTime"));
        Assert.Equal(250, await client.QueryAsync("SELECT * FROM Win32_Process").CountAsync());
        var name = Assert.Single(await client.QueryAsync("SELECT Name FROM Win32_Process WHERE Handle = '1042'").ToListAsync());
        Assert.Null(name.ClassName);
        Assert.Equal("p42.exe", name.Text("Name"));
        foreach (var (condition, count) in new[]
        {
            ("ProcessId >= 1240", 10),
            ("Name LIKE 'p1_.exe'", 10),
            ("Name LIKE 'p2[0-4]%' AND NOT Name LIKE 'p2_.exe'", 50),
            ("(Handle = 1000 OR Handle = 1001) AND Name <> 'p1.exe'", 1),
            ("ExecutablePath IS NULL AND ProcessId < 1003", 3),
        })
        {
            Assert.Equal(count, await client.QueryAsync($"SELECT Name FROM Win32_Process WHERE {condition}").CountAsync());
        }

        var fault = await FaultAsync(async () => await client.QueryAsync("SELECT * FROM X WHERE (Name = 'x'").CountAsync());
        Assert.Equal(0x8004_1017u, fault.WsManCode);
        Assert.Equal("p100.exe", (await client.GetAsync("Win32_Process", [("Handle", "1100")])).Text("Name"));
        fault = await FaultAsync(() => client.GetAsync("Win32_Process", [("Handle", "1")]));
        Assert.Equal(0x8004_1002u, fault.WsManCode);
    }

    [Fact]
    public async Task Methods()
    {
        await using var server = Start();
        await using var client = new WinRmClient(server.Client());
        var owner = await client.InvokeAsync("Win32_Process", [("Handle", "1007")], "GetOwner");
        Assert.Equal("owner-of-p7.exe", owner.Text("User"));
        var startup = Instance.New("Win32_ProcessStartup", WmiRequest.WmiResourceUri(Ns, "Win32_ProcessStartup"))
            .With("PriorityClass", Value.Text("16384"));
        var created = await client.InvokeAsync(
            "Win32_Process",
            null,
            "Create",
            [("CommandLine", Value.Text("cmd.exe")), ("ProcessStartupInformation", new Value.InstanceValue(startup))]);
        Assert.Equal("16384", created.Text("ProcessId"));
    }

    [Fact]
    public async Task CreatePutDelete()
    {
        await using var server = Start();
        await using var client = new WinRmClient(server.Client());
        var reference = await client.CreateAsync(
            "Win32_Environment",
            [("Name", Value.Text("A\r\n\u00e9\ud83d\ude00")), ("UserName", Value.Text("<SYSTEM>")), ("VariableValue", Value.Text("1"))]);
        Assert.Equal(2, reference.Selectors.Count);
        var changed = await client.PutAsync("Win32_Environment", reference.Selectors, [("VariableValue", Value.Text("2"))]);
        Assert.Equal("2", changed.Text("VariableValue"));
        Assert.Equal("2", (await client.GetAsync("Win32_Environment", reference.Selectors)).Text("VariableValue"));
        await client.DeleteAsync("Win32_Environment", reference.Selectors);
        await FaultAsync(() => client.GetAsync("Win32_Environment", reference.Selectors));
    }

    [Fact]
    public async Task Events()
    {
        var repository = TestRepository.Create();
        await using var server = Start(repository);
        await using var client = new WinRmClient(server.Client());
        var events = await client.SubscribeAsync(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'cmd.exe'");
        Assert.Empty(await events.NextAsync(Short));
        repository.RaiseEvent(Ns, Created("notepad.exe"));
        repository.RaiseEvent(Ns, Created("cmd.exe"));
        var target = Assert.IsType<Value.InstanceValue>(Assert.Single(await events.NextAsync(Short)).Get("TargetInstance"));
        Assert.Equal("cmd.exe", target.Instance.Text("Name"));
        await events.UnsubscribeAsync();
        await FaultAsync(() => events.NextAsync(Short));
    }

    [Fact]
    public async Task SubscriptionLifetime()
    {
        await using var server = Start();
        await using var client = new WinRmClient(server.Client());
        const string Query = "SELECT * FROM __InstanceCreationEvent WITHIN 1";
        await using var events = await client.SubscribeAsync(Query, TimeSpan.FromMinutes(5));
        Assert.Equal(TimeSpan.FromMinutes(5), events.Lifetime);
        Assert.Equal("e:UnableToRenew", (await FaultAsync(() => events.RenewAsync(TimeSpan.FromMinutes(6)))).Subcode);
        await using var brief = await client.SubscribeAsync(Query, TimeSpan.FromMilliseconds(200));
        await using var usual = await client.SubscribeAsync(Query);
        Assert.Equal(TimeSpan.FromMinutes(10), usual.Lifetime);
        await Task.Delay(400);
        Assert.Empty(await events.NextAsync(Short));
        Assert.Equal("n:InvalidEnumerationContext", (await FaultAsync(() => brief.NextAsync(Short))).Subcode);
    }

    [Fact]
    public async Task EnumerationOptions()
    {
        await using var server = Start();
        await using var client = new WinRmClient(server.Client());

        // A context first, then three pulls.
        var options = new EnumerateOptions { MaxElements = 100, Optimize = false, Mode = EnumerationMode.References };
        var references = await client.EnumerateAsync("Win32_Process", options).ToListAsync();
        Assert.Equal(250, references.Count);
        Assert.All(references, i => Assert.Equal((0, "Win32_Process"), (i.Properties.Count, i.ClassName)));
        Assert.Equal("Win32_Process.Handle=\"1000\"", references[0].Reference!.ToPath());

        options = new EnumerateOptions
        {
            Mode = EnumerationMode.ObjectsAndReferences,
            Wql = "SELECT * FROM Win32_Process WHERE Name = 'p7.exe'",
        };
        var both = Assert.Single(await client.EnumerateAsync("ignored", options).ToListAsync());
        Assert.Equal("1007", both.Text("ProcessId"));
        Assert.NotNull(both.Reference);
        var fault = await FaultAsync(async () =>
            await client.EnumerateAsync("Win32_Process", new EnumerateOptions { ExpiresMs = 100 }).CountAsync());
        Assert.Equal("w:UnsupportedFeature", fault.Subcode);
    }

    [Theory]
    [InlineData("", WinRmAuthentication.Negotiate, true)]
    [InlineData("TEST", WinRmAuthentication.Ntlm, true)]
    [InlineData("test", WinRmAuthentication.Negotiate, true)]
    [InlineData("OTHER", WinRmAuthentication.Ntlm, false)]
    public async Task SpnegoAndDomains(string domain, WinRmAuthentication authentication, bool isAccepted)
    {
        await using var server = Start();
        await using var client = new WinRmClient(server.Client(domain: domain) with { Authentication = authentication });
        if (!isAccepted)
        {
            await Assert.ThrowsAsync<WinRmException>(() => client.ConnectAsync());
            return;
        }

        var os = Assert.Single(await client.QueryAsync("SELECT Caption FROM Win32_OperatingSystem").ToListAsync());
        Assert.Equal("ironwmi test OS", os.Text("Caption"));
    }

    [Fact]
    public async Task TypedValues()
    {
        await using var server = Start();
        await using var client = new WinRmClient(server.Client());
        Assert.Equal(["Handle"], (await client.GetClassAsync("win32_process")).Keys());
        var os = Assert.Single(await client.QueryTypedAsync("SELECT * FROM Win32_OperatingSystem").ToListAsync());
        Assert.Equal(new CimValue.Uint32(3), os.Get("NumberOfUsers"));
        Assert.Equal(new CimValue.DateTime("20261220084529.557429-300"), os.Get("LastBootUpTime"));
        Assert.Equal(new CimValue.Array([new CimValue.String("en-US")]), os.Get("MUILanguages"));
        var output = await client.InvokeTypedAsync("Win32_Process", [("Handle", "1003")], "GetOwner");
        Assert.Equal(("ReturnValue", (CimValue?)new CimValue.Uint32(0)), output[0]);
        Assert.Equal(("User", (CimValue?)new CimValue.String("owner-of-p3.exe")), output[1]);
        await FaultAsync(() => client.GetClassAsync("Win32_Nothing"));
    }

    [Fact]
    public async Task Associations()
    {
        Value Service(string name, string className = "Win32_Service") =>
            new Value.ReferenceValue(Reference.New(Ns, className, [("Name", name)]));
        var repository = new Repository();
        foreach (var name in new[] { "Winmgmt", "RpcSs", "RpcEptMapper", "Other" })
        {
            repository.Add(Ns, Instance.New("Win32_Service", "").With("Name", Value.Text(name)));
        }

        repository.Add(Ns, Instance.New("Win32_ComputerSystem", "").With("Name", Value.Text("HOST")));
        repository.SetKeys(Ns, "Win32_Service", "Name");
        foreach (var (antecedent, dependent) in new[] { ("RpcSs", "Winmgmt"), ("RpcEptMapper", "RpcSs"), ("Winmgmt", "Other") })
        {
            repository.Add(Ns, Instance.New("Win32_DependentService", "")
                .With("Antecedent", Service(antecedent))
                .With("Dependent", Service(dependent)));
        }

        repository.Add(Ns, Instance.New("Win32_SystemServices", "")
            .With("GroupComponent", Service("HOST", "Win32_ComputerSystem"))
            .With("PartComponent", Service("Winmgmt")));
        await using var server = Start(repository);
        await using var client = new WinRmClient(server.Client());

        async Task<string> Names(IAsyncEnumerable<Instance> instances) =>
            string.Join(' ', (await instances.ToListAsync()).Select(i => i.Text("Name")).Order(StringComparer.Ordinal));
        IAsyncEnumerable<Instance> Associators(AssociationFilter? filter = null, string name = "winmgmt") =>
            client.AssociatorsAsync("Win32_Service", [("Name", name)], filter ?? new AssociationFilter());

        Assert.Equal("HOST Other RpcSs", await Names(Associators()));
        Assert.Equal("RpcSs", await Names(Associators(new() { AssociationClass = "Win32_DependentService", Role = "Dependent" })));
        Assert.Equal("Other", await Names(Associators(new() { ResultRole = "Dependent" })));
        Assert.Equal("HOST", await Names(Associators(new() { ResultClass = "Win32_ComputerSystem" })));
        Assert.Equal("", await Names(Associators(name: "NoSuchService")));

        IAsyncEnumerable<Instance> References(AssociationFilter filter) =>
            client.ReferencesAsync("Win32_Service", [("Name", "winmgmt")], filter);
        Assert.Equal(2, await References(new() { ResultClass = "Win32_DependentService" }).CountAsync());
        var reference = Assert.Single(await References(new() { Role = "Dependent" }).ToListAsync());
        var value = Assert.IsType<Value.ReferenceValue>(reference.Get("Antecedent"));
        Assert.Equal("Win32_Service.Name=\"RpcSs\"", value.Reference.ToPath());

        // The same with WQL.
        Assert.Equal("RpcSs", await Names(client.QueryAsync(
            "ASSOCIATORS OF {Win32_Service.Name=\"Winmgmt\"} WHERE AssocClass = Win32_DependentService Role = Dependent")));
        Assert.Equal("HOST Other RpcSs", await Names(client.QueryAsync(
            "ASSOCIATORS OF {\\\\.\\root\\cimv2:Win32_Service=\"winmgmt\"}")));
        Assert.Equal(1, await client.QueryAsync(
            "REFERENCES OF {Win32_Service.Name=\"Winmgmt\"} WHERE ResultClass = Win32_SystemServices").CountAsync());
        await FaultAsync(async () => await client.QueryAsync("ASSOCIATORS OF Win32_Service").CountAsync());
    }

    /// <summary>The server closes connections that are idle, or after two requests; the client opens others.</summary>
    [Fact]
    public async Task LostConnectionsAreReplaced()
    {
        var repository = new Repository();
        repository.Add(Ns, TestRepository.Process("one.exe", "1"));
        repository.OnMethod(Ns, "Win32_Process", "Slow", async (_, token) =>
        {
            await Task.Delay(Timeout.Infinite, token);
            return [];
        });
        var options = TestServer.Options();
        await using var server = Start(repository, new WinRmServerOptions
        {
            Accounts = options.Accounts,
            SecurityContextFactory = options.SecurityContextFactory,
            IdleTimeout = TimeSpan.FromSeconds(3),
            RequestsPerConnection = 2,
        });
        await using var transport = new WinRmTransport(server.Client());
        await using var client = new WinRmClient(transport, Ns);
        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(1, await client.QueryAsync("SELECT * FROM Win32_Process").CountAsync());
            if (i == 2)
            {
                await Task.Delay(4000);
            }
        }

        var slow = WmiRequest.Invoke(WmiRequest.WmiResourceUri(Ns, "Win32_Process"), [("Handle", "1")], "Slow", [])
            .Envelope(new Settings(transport.Endpoint), "uuid:1");
        await Assert.ThrowsAsync<TimeoutException>(() => transport.SendAsync(slow, TimeSpan.FromMilliseconds(400)));
        Assert.Equal(1, await client.QueryAsync("SELECT * FROM Win32_Process").CountAsync());
    }

    [Fact]
    public async Task IdentifyWithAndWithoutAuthentication()
    {
        await using var server = Start();
        var identity = await WinRmTransport.IdentifyAsync(server.Client());
        Assert.Equal("ironwmi", identity.ProductVendor);
        Assert.Empty(identity.SecurityProfiles);
        await using var client = new WinRmClient(server.Client());
        identity = await client.IdentifyAsync();
        Assert.Equal(2, identity.SecurityProfiles.Count);
        Assert.Equal([Devolutions.IronWmi.WsMan.Ns.WsMan], identity.ProtocolVersions);
        Assert.Equal(1, await client.QueryAsync("SELECT * FROM Win32_OperatingSystem").CountAsync());
    }

    [Fact]
    public async Task QueriesWithReferences()
    {
        await using var server = Start();
        await using var client = new WinRmClient(server.Client());
        async Task<Instance> One(string wql) => Assert.Single(await client.QueryWithReferencesAsync(wql).ToListAsync());
        var process = await One("SELECT * FROM Win32_Process WHERE Handle = '1004'");
        Assert.Equal(("p4.exe", "Win32_Process.Handle=\"1004\""), (process.Text("Name"), process.Reference!.ToPath()));
        process = await One("SELECT Name FROM Win32_Process WHERE Handle = '1005'");
        Assert.Null(process.ClassName);
        Assert.Equal("Win32_Process.Handle=\"1005\"", process.Reference!.ToPath());
        Assert.Equal("Win32_OperatingSystem=@", (await One("SELECT * FROM Win32_OperatingSystem")).Reference!.ToPath());
        var all = await client.QueryWithReferencesAsync("SELECT * FROM Win32_Process").ToListAsync();
        Assert.Equal(250, all.Count);
        Assert.All(all, p => Assert.NotNull(p.Reference));
        Assert.Null((await client.QueryAsync("SELECT * FROM Win32_OperatingSystem").FirstAsync()).Reference);
    }

    /// <summary>Over streams that hold what is written until it is flushed, as a WebSocket may.</summary>
    [Fact]
    public async Task MessagesAreFlushed()
    {
        var server = new WinRmServer(TestServer.Options(), new WmiService(TestRepository.CreateSmall()));
        var (near, far) = Duplex.Create();
        var serving = server.ServeAsync(new HoldingStream(far));
        await using (var client = new WinRmClient(new WinRmOptions
        {
            ServerName = "winrm.test",
            Connector = new GivenStream(new ConnectedStream(new HoldingStream(near))),
            Credential = new("alice", TestServer.Password),
            Authentication = WinRmAuthentication.Ntlm,
        }))
        {
            var count = client.QueryAsync("SELECT * FROM Win32_Process").CountAsync().AsTask();
            Assert.Equal(2, await count.WaitAsync(TimeSpan.FromSeconds(60)));
        }

        await serving.WaitAsync(TimeSpan.FromSeconds(60));
    }

    [Fact]
    public async Task ACanceledCallDoesNotAnswerTheNextOne()
    {
        var repository = new Repository();
        var called = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        repository.OnMethod(Ns, "Timing", "Slow", async (_, _) =>
        {
            called.SetResult();
            await release.Task;
            return [("ReturnValue", Value.Text("slow"))];
        });
        repository.OnMethod(Ns, "Timing", "Fast", _ => [("ReturnValue", Value.Text("fast"))]);
        await using var server = Start(repository);
        await using var client = new WinRmClient(server.Client());
        await client.ConnectAsync();
        using var cancellation = new CancellationTokenSource();
        var slow = client.InvokeAsync("Timing", null, "Slow", cancellationToken: cancellation.Token);
        await called.Task.WaitAsync(TimeSpan.FromSeconds(60));
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => slow);
        release.SetResult();
        Assert.Equal("fast", (await client.InvokeAsync("Timing", null, "Fast")).Text("ReturnValue"));
    }

    [Fact]
    public async Task EverySubscriptionGetsEachEventOnce()
    {
        const string Query = "SELECT * FROM __InstanceCreationEvent WITHIN 1";
        var repository = TestRepository.Create();
        await using var server = Start(repository);
        await using var first = new WinRmClient(server.Client());
        await using var second = new WinRmClient(server.Client());
        await using var a = await first.SubscribeAsync(Query);
        await using var b = await second.SubscribeAsync(Query);
        repository.RaiseEvent(Ns, Created("one.exe"));
        Assert.Single(await a.NextAsync(Short));
        Assert.Single(await b.NextAsync(Short));
        Assert.Empty(await a.NextAsync(Short));
        await using var late = await first.SubscribeAsync(Query);
        Assert.Empty(await late.NextAsync(Short));
        repository.RaiseEvent(Ns, Created("two.exe"));
        Assert.Single(await late.NextAsync(Short));
        Assert.Single(await b.NextAsync(Short));
    }
}
