using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Tests.Interop;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>The client against the Rust test server.</summary>
public class WmiClientInteropTests
{
    private const string EventQuery =
        "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'";

    private static WmiClientOptions Options(RustServer server) => new()
    {
        ServerName = "testserver",
        Host = "127.0.0.1",
        ResolverPort = server.DcomPort,
        Authentication = SecurityPackage.Ntlm,
        Credential = RustServer.Account,
    };

    private static async Task FailsAsync(WbemStatus status, Func<Task> action) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<WmiException>(action)).Status);

    private static CimValue Text(string value) => new CimValue.String(value);

    private static string Name(InstanceType instance) => Assert.IsType<CimValue.String>(instance.Get("Name")).Value;

    private static InstanceType Set(InstanceType instance, params (string Name, CimValue Value)[] properties)
    {
        foreach (var (name, value) in properties)
        {
            instance.Set(name, value);
        }

        return instance;
    }

    /// <summary>A class with a key, <c>Name</c>, and a number, <c>Value</c>.</summary>
    internal static ClassType NewClass(string name, params string[] derivation)
    {
        var key = new Property("Name", CimBaseType.String, 0, 0);
        key.Qualifiers.Add(Qualifier.Flag("key", default));
        var part = new ClassPart
        {
            Name = name,
            Derivation = [.. derivation],
            Properties = [key, new Property("Value", CimBaseType.Uint64, 1, 0)],
        };
        part.SortProperties();
        return new ClassType { Current = new ClassAndMethods { Class = part } };
    }

    [SkippableFact]
    public async Task QueriesObjectsAndClasses()
    {
        using var server = await RustServer.StartAsync();
        await using var client = await WmiClient.ConnectAsync(Options(server));
        Assert.Equal("root\\cimv2", client.Namespace);

        var os = Assert.Single(await client.QueryAsync("SELECT * FROM Win32_OperatingSystem").ToListAsync());
        Assert.Equal("Win32_OperatingSystem", os.ClassName);
        Assert.Equal(Text("ironwmi test OS"), os.Get("Caption"));
        Assert.Equal(new CimValue.Uint32(3), os.Get("NumberOfUsers"));
        Assert.Equal(new CimValue.DateTime("20261220084529.557429-300"), os.Get("LastBootUpTime"));

        // 250 instances, in pages of 100.
        var processes = await client.QueryAsync("SELECT Name, ProcessId FROM Win32_Process").ToListAsync();
        Assert.Equal(250, processes.Count);
        Assert.Equal(new CimValue.Uint32(1249), processes[^1].Get("ProcessId"));
        Assert.Equal(250, (await client.EnumerateAsync("Win32_Process").ToListAsync()).Count);

        var some = await client.QueryAsync("SELECT Name FROM Win32_Process WHERE Handle = '1007'").ToListAsync();
        Assert.Equal("p7.exe", Name(Assert.Single(some)));
        Assert.Empty(await client.QueryAsync("SELECT * FROM Win32_Process WHERE Handle = '9'").ToListAsync());
        await FailsAsync(WbemStatus.InvalidQuery, async () => await client.QueryAsync("SELEKT").ToListAsync());

        var process = await client.GetAsync("Win32_Process.Handle=\"1008\"");
        Assert.Equal("p8.exe", Name(process));
        Assert.Equal("p8.exe", Name(await client.GetAsync("Win32_Process=\"1008\"")));
        await FailsAsync(WbemStatus.NotFound, () => client.GetAsync("Win32_Process.Handle=\"9\""));

        var processClass = await client.GetClassAsync("Win32_Process");
        Assert.NotNull(processClass.Method("Create"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.GetAsync("Win32_Process"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.GetClassAsync("Win32_Process.Handle=\"1008\""));
    }

    /// <summary>A caller that stops early releases the enumeration, and the client goes on.</summary>
    [SkippableFact]
    public async Task EarlyStopAndCancellation()
    {
        using var server = await RustServer.StartAsync();
        await using var client = await WmiClient.ConnectAsync(Options(server) with { BatchSize = 5 });
        Assert.Equal("p0.exe", Name(await client.QueryAsync("SELECT * FROM Win32_Process").FirstAsync()));
        using var source = new CancellationTokenSource();
        var count = 0;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var _ in client.QueryAsync("SELECT * FROM Win32_Process", source.Token))
            {
                if (++count == 7)
                {
                    await source.CancelAsync();
                }
            }
        });
        Assert.InRange(count, 7, 10);
        var all = await Task.WhenAll(Enumerable.Range(0, 4).Select(
            async _ => (await client.QueryAsync("SELECT * FROM Win32_Process").ToListAsync()).Count));
        Assert.All(all, c => Assert.Equal(250, c));
    }

    [SkippableFact]
    public async Task MethodsAndInstances()
    {
        using var server = await RustServer.StartAsync();
        await using var client = await WmiClient.ConnectAsync(Options(server));
        var output = await client.InvokeAsync("Win32_Process", "Create", [("CommandLine", Text("notepad.exe"))]);
        Assert.Equal(new CimValue.Uint32(0), output!.Get("ReturnValue"));
        Assert.Equal(new CimValue.Uint32(4242), output.Get("ProcessId"));
        output = await client.InvokeAsync("Win32_Process.Handle=\"1003\"", "GetOwner");
        Assert.Equal(Text("owner-of-p3.exe"), output!.Get("User"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.InvokeAsync("Win32_Process", "NoSuchMethod"));
        await Assert.ThrowsAnyAsync<ArgumentException>(
            () => client.InvokeAsync("Win32_Process", "Create", [("CommandLine", new CimValue.Uint32(1))]));
        await Assert.ThrowsAnyAsync<ArgumentException>(
            () => client.InvokeAsync("Win32_Process", "Create", [("Other", Text("x"))]));

        const string path = "Win32_Environment.Name=\"X\",UserName=\"<SYSTEM>\"";
        var environment = await client.GetClassAsync("Win32_Environment");
        InstanceType Variable(string value) => Set(
            environment.SpawnInstance(),
            ("Name", Text("X")), ("UserName", Text("<SYSTEM>")), ("VariableValue", Text(value)));
        await FailsAsync(WbemStatus.NotFound, () => client.PutAsync(Variable("0"), PutMode.UpdateOnly));
        await client.PutAsync(Variable("1"), PutMode.CreateOnly);
        await FailsAsync(WbemStatus.AlreadyExists, () => client.PutAsync(Variable("2"), PutMode.CreateOnly));
        await client.PutAsync(Variable("3"));
        Assert.Equal(Text("3"), (await client.GetAsync(path)).Get("VariableValue"));
        await client.DeleteAsync(path);
        await FailsAsync(WbemStatus.NotFound, () => client.DeleteAsync(path));
    }

    [SkippableFact]
    public async Task Namespaces()
    {
        using var server = await RustServer.StartAsync();
        await FailsAsync(
            WbemStatus.InvalidNamespace, () => WmiClient.ConnectAsync(Options(server) with { Namespace = "root\\none" }));

        await using var root = await WmiClient.ConnectAsync(Options(server) with { Namespace = "root" });
        await using (var cimv2 = await root.OpenNamespaceAsync("cimv2"))
        {
            Assert.Equal("root\\cimv2", cimv2.Namespace);
            Assert.Single(await cimv2.EnumerateAsync("Win32_OperatingSystem").ToListAsync());
        }

        await FailsAsync(WbemStatus.InvalidNamespace, () => root.OpenNamespaceAsync("none"));
        await using (var pending = await root.StartOpenNamespaceAsync("cimv2"))
        {
            await using var cimv2 = await pending.GetResultAsync();
            Assert.Single(await cimv2!.EnumerateAsync("Win32_OperatingSystem").ToListAsync());
        }

        await using var missing = await root.StartOpenNamespaceAsync("none");
        await FailsAsync(WbemStatus.InvalidNamespace, () => missing.GetResultAsync());
    }

    [SkippableFact]
    public async Task SemisynchronousCalls()
    {
        const string path = "Win32_Process.Handle=\"2000\"";
        using var server = await RustServer.StartAsync();
        await using var client = await WmiClient.ConnectAsync(Options(server));
        var process = Set((await client.GetClassAsync("Win32_Process")).SpawnInstance(), ("Handle", Text("2000")));
        await using (var put = await client.StartPutAsync(process))
        {
            Assert.Equal(path, await put.GetResultAsync());
        }

        await using (var get = await client.StartGetAsync(path))
        {
            Assert.Equal(Text("2000"), (await get.GetResultAsync())!.Object.AsInstance()!.Get("Handle"));
        }

        await using (var invoke = await client.StartInvokeAsync(
            "Win32_Process", "Create", [("CommandLine", Text("notepad.exe"))]))
        {
            var poll = await invoke.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(poll.IsReady);
            Assert.Equal(new CimValue.Uint32(4242), poll.Value!.Get("ProcessId"));
        }

        await using (var delete = await client.StartDeleteAsync(path))
        {
            Assert.Equal(WbemStatus.NoError, await delete.GetResultAsync());
        }

        await using var missing = await client.StartGetAsync(path);
        await FailsAsync(WbemStatus.NotFound, () => missing.GetResultAsync());
    }

    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ResetSkipAndClone(bool isSmart)
    {
        using var server = await RustServer.StartAsync();
        await using var client = await WmiClient.ConnectAsync(
            Options(server) with { BatchSize = 5, UseSmartEnumerator = isSmart });
        static async Task<string[]> NamesAsync(WmiQueryResults results) =>
            [.. (await results.NextPageAsync()).Select(u => Name(u.Object.AsInstance()!))];

        const string query = "SELECT Name FROM Win32_Process";
        await using (var results = await client.OpenQueryAsync(query, isForwardOnly: false))
        {
            Assert.Equal(isSmart, results.IsSmart);
            Assert.Equal(["p0.exe", "p1.exe", "p2.exe", "p3.exe", "p4.exe"], await NamesAsync(results));
            Assert.True(await results.SkipAsync(3));
            await using (var copy = await results.CloneAsync())
            {
                Assert.Equal(isSmart, copy.IsSmart);
                Assert.Equal("p8.exe", (await NamesAsync(results))[0]);
                Assert.Equal("p8.exe", (await NamesAsync(copy))[0]);
            }

            await results.ResetAsync();
            Assert.Equal("p0.exe", (await NamesAsync(results))[0]);
            Assert.False(await results.SkipAsync(1000));
            Assert.Empty(await NamesAsync(results));
            Assert.True(results.IsDone);
            await results.ResetAsync();
            Assert.Equal(250, await results.ReadAllAsync().CountAsync());
        }

        await using var forward = await client.OpenQueryAsync(query);
        await FailsAsync(WbemStatus.InvalidOperation, () => forward.ResetAsync());
        await FailsAsync(WbemStatus.InvalidOperation, () => forward.CloneAsync());
        Assert.True(await forward.SkipAsync(2));
        Assert.Equal("p2.exe", (await NamesAsync(forward))[0]);
    }

    /// <summary><c>PutClass</c> stores a class that reads back the same; <c>DeleteClass</c> takes its subclasses too.</summary>
    [SkippableFact]
    public async Task Classes()
    {
        using var server = await RustServer.StartAsync();
        await using var client = await WmiClient.ConnectAsync(Options(server));
        await client.PutClassAsync(NewClass("Test_Base"), PutMode.CreateOnly);
        await FailsAsync(
            WbemStatus.AlreadyExists, () => client.PutClassAsync(NewClass("Test_Base"), PutMode.CreateOnly));
        await FailsAsync(WbemStatus.NotFound, () => client.PutClassAsync(NewClass("Test_None"), PutMode.UpdateOnly));
        await client.PutClassAsync(NewClass("Test_Mid", "Test_Base"));
        await client.PutClassAsync(NewClass("Test_Leaf", "Test_Mid"));
        foreach (var name in new[] { "Test_Base", "Test_Mid", "Test_Leaf" })
        {
            await client.PutAsync(Set((await client.GetClassAsync(name)).SpawnInstance(), ("Name", Text(name))));
        }

        var leaf = await client.GetClassAsync("Test_Leaf");
        Assert.Equal(["Test_Mid", "Test_Base"], leaf.Current.Class.Derivation);
        Assert.Equal(
            [("Name", (CimType)CimBaseType.String), ("Value", CimBaseType.Uint64)],
            leaf.Current.Class.Properties.Select(p => (p.Name, p.CimType)));

        async Task<string[]> ClassNamesAsync(string superclass, bool includeIndirect) =>
            [.. (await client.EnumerateClassesAsync(superclass, includeIndirect).ToListAsync()).Select(c => c.Name!).Order()];
        Assert.Equal(["Test_Leaf", "Test_Mid"], await ClassNamesAsync("Test_Base", true));
        Assert.Equal(["Test_Mid"], await ClassNamesAsync("Test_Base", false));
        Assert.Contains("Test_Leaf", await ClassNamesAsync("", true));
        Assert.DoesNotContain("Test_Leaf", await ClassNamesAsync("", false));
        await FailsAsync(WbemStatus.InvalidClass, () => ClassNamesAsync("Test_None", true));

        Assert.Equal(3, (await client.EnumerateAsync("Test_Base").ToListAsync()).Count);
        Assert.Single(await client.EnumerateAsync("Test_Base", includeSubclasses: false).ToListAsync());
        var found = await client.QueryAsync("SELECT * FROM Test_Mid").ToListAsync();
        Assert.Equal(["Test_Leaf", "Test_Mid"], found.Select(i => i.ClassName).Order());

        await client.DeleteClassAsync("Test_Mid");
        await FailsAsync(WbemStatus.NotFound, () => client.GetClassAsync("Test_Leaf"));
        await FailsAsync(WbemStatus.NotFound, () => client.DeleteClassAsync("Test_Mid"));
        Assert.Single(await client.EnumerateAsync("Test_Base").ToListAsync());
    }

    /// <summary>
    /// The classes that the server defines are refreshed by it; the client reads the others.
    /// </summary>
    [SkippableFact]
    public async Task Refresher()
    {
        using var server = await RustServer.StartAsync();
        await using var client = await WmiClient.ConnectAsync(Options(server));
        await client.PutClassAsync(NewClass("Test_Counter"));
        var counter = await client.GetClassAsync("Test_Counter");
        Task PutCounterAsync(string name, ulong value) => client.PutAsync(
            Set(counter.SpawnInstance(), ("Name", Text(name)), ("Value", new CimValue.Uint64(value))));
        await PutCounterAsync("a", 1);
        await PutCounterAsync("b", 2);

        await using var refresher = await client.CreateRefresherAsync();
        var all = await refresher.AddEnumerationAsync("Test_Counter");
        var one = await refresher.AddAsync("Test_Counter.Name=\"a\"");
        var template = await refresher.AddAsync(
            new RefreshItem.Template(await client.GetAsync("Test_Counter.Name=\"b\"")));
        var os = await refresher.AddEnumerationAsync("Win32_OperatingSystem");
        Assert.True(all.IsRemote && one.IsRemote && template.IsRemote);
        await FailsAsync(WbemStatus.InvalidClass, () => refresher.AddEnumerationAsync("Test_None"));

        static (string, ulong)[] Values(IReadOnlyList<Refreshed> refreshed, RefreshEntry entry) =>
        [
            .. refreshed.Single(r => r.Id == entry.Id).Instances
                .Select(i => (Name(i), ((CimValue.Uint64)i.Get("Value")!).Value)).Order(),
        ];
        var refreshed = await refresher.RefreshAsync();
        Assert.Equal(4, refreshed.Count);
        Assert.Equal([("a", 1UL), ("b", 2UL)], Values(refreshed, all));
        Assert.Equal([("a", 1UL)], Values(refreshed, one));
        Assert.Equal([("b", 2UL)], Values(refreshed, template));
        Assert.Equal(
            Text("ironwmi test OS"), Assert.Single(refreshed.Single(r => r.Id == os.Id).Instances).Get("Caption"));

        await PutCounterAsync("a", 10);
        await PutCounterAsync("c", 3);
        refreshed = await refresher.RefreshAsync();
        Assert.Equal([("a", 10UL), ("b", 2UL), ("c", 3UL)], Values(refreshed, all));
        Assert.Equal([("a", 10UL)], Values(refreshed, one));

        await refresher.RemoveAsync(all.Id);
        await refresher.RemoveAsync(os.Id);
        Assert.Equal([one.Id, template.Id], (await refresher.RefreshAsync()).Select(r => r.Id));

        // The same remote refresher is found again: there is nothing to add back.
        Assert.Empty(await refresher.ReconnectAsync());
        Assert.Equal(2, (await refresher.RefreshAsync()).Count);
    }

    /// <summary>The events that a client gives to the sink of the server reach the subscribers.</summary>
    [SkippableFact]
    public async Task Events()
    {
        using var server = await RustServer.StartAsync();
        await using var client = await WmiClient.ConnectAsync(Options(server));
        await FailsAsync(WbemStatus.InvalidQuery, async () => await client.SubscribeAsync("SELEKT"));

        await using (var processes = await client.SubscribeAsync(EventQuery))
        {
            Assert.Empty(await processes.NextAsync(TimeSpan.FromMilliseconds(50)));
            Assert.False(processes.IsEnded);
        }

        await client.PutClassAsync(NewClass("Test_Event", "__ExtrinsicEvent"));
        var eventClass = await client.GetClassAsync("Test_Event");
        await using var subscription = await client.SubscribeAsync("SELECT * FROM Test_Event");
        await using var sink = await client.OpenObjectSinkAsync();
        await sink.IndicateAsync([.. new[] { "one", "two" }.Select(n => Set(eventClass.SpawnInstance(), ("Name", Text(n))))]);
        await sink.SetStatusAsync(WbemStatus.NoError);
        var names = new List<string>();
        await foreach (var instance in subscription.ReadAllAsync())
        {
            names.Add(Name(instance));
            if (names.Count == 2)
            {
                break;
            }
        }

        Assert.Equal(["one", "two"], names);
    }

    /// <summary>A wait for events longer than the time of one call takes several calls.</summary>
    [SkippableFact]
    public async Task LongWaitForEvents()
    {
        using var server = await RustServer.StartAsync();
        await using var client = await WmiClient.ConnectAsync(
            Options(server) with { RequestTimeout = TimeSpan.FromSeconds(10) });
        await using var subscription = await client.SubscribeAsync(EventQuery);
        var start = Environment.TickCount64;
        Assert.Empty(await subscription.NextAsync(TimeSpan.FromSeconds(12)));
        Assert.InRange(Environment.TickCount64 - start, 11_900, 120_000);
        using var source = new CancellationTokenSource(200);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => subscription.NextAsync(TimeSpan.FromSeconds(60), cancellationToken: source.Token));
        Assert.NotNull(await client.GetClassAsync("Win32_Process"));
    }

    [SkippableFact]
    public async Task RefusedCredentials()
    {
        using var server = await RustServer.StartAsync();
        var options = Options(server) with { Credential = new("alice", "wrong", "TEST") };
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => WmiClient.ConnectAsync(options));
        Assert.Equal(SecurityError.LogonDenied, error.Error);
        Assert.DoesNotContain("wrong", error.ToString());
    }

    /// <summary>The credential of each stream wins; every connection goes through the connector.</summary>
    [SkippableFact]
    public async Task ConnectorCredential()
    {
        using var server = await RustServer.StartAsync();
        var connector = new CredentialConnector();
        var options = Options(server) with { Credential = new("nobody", "wrong"), Connector = connector };
        await using var client = await WmiClient.ConnectAsync(options);
        Assert.Single(await client.EnumerateAsync("Win32_OperatingSystem").ToListAsync());
        Assert.True(connector.Ports.Count > 1);
        Assert.Contains(server.DcomPort, connector.Ports);

        await using var other = await WmiClient.ConnectAsync(options with { Credential = null });
        Assert.Single(await other.EnumerateAsync("Win32_OperatingSystem").ToListAsync());
    }

    private sealed class CredentialConnector : IStreamConnector
    {
        public List<int> Ports { get; } = [];

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            lock (Ports)
            {
                Ports.Add(port);
            }

            var connected = await TcpStreamConnector.Instance.ConnectAsync(host, port, cancellationToken);
            return new ConnectedStream(connected.Stream) { Credential = RustServer.Account };
        }
    }

    /// <summary>A server that stops answering: the call fails after its time, and the results after it are lost.</summary>
    [SkippableFact]
    public async Task RequestTimeout()
    {
        using var server = await RustServer.StartAsync();
        var connector = new StallingConnector();
        await using var client = await WmiClient.ConnectAsync(Options(server) with
        {
            Connector = connector,
            BatchSize = 5,
            RequestTimeout = TimeSpan.FromSeconds(5),
        });
        await using var results = await client.OpenQueryAsync("SELECT Name FROM Win32_Process");
        Assert.Equal(5, (await results.NextPageAsync()).Count);
        connector.Stall();
        await Assert.ThrowsAsync<TimeoutException>(() => results.NextPageAsync());
        connector.Resume();
        await Assert.ThrowsAsync<InvalidOperationException>(() => results.NextPageAsync());
        Assert.NotNull(await client.GetClassAsync("Win32_Process"));
    }

    private sealed class StallingConnector : IStreamConnector
    {
        private volatile TaskCompletionSource _open = Opened();

        private static TaskCompletionSource Opened()
        {
            var source = new TaskCompletionSource();
            source.SetResult();
            return source;
        }

        public void Stall() => _open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public void Resume() => _open.TrySetResult();

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var connected = await TcpStreamConnector.Instance.ConnectAsync(host, port, cancellationToken);
            return new ConnectedStream(new StallingStream(connected.Stream, () => _open.Task));
        }
    }

    /// <summary>Keeps what it reads until it may go on.</summary>
    private sealed class StallingStream(Stream inner, Func<Task> open) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var count = await inner.ReadAsync(buffer, cancellationToken);
            await open().WaitAsync(cancellationToken);
            return count;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.WriteAsync(buffer, cancellationToken);

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override void Flush() => inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    /// <summary>A restore brings the saved repository back, and ends the connections of the earlier logins.</summary>
    [SkippableFact]
    public async Task ClientInfoBackupAndRestore()
    {
        using var server = await RustServer.StartAsync();
        var options = Options(server) with { ClientName = "WORKSTATION" };
        await using var client = await WmiClient.ConnectAsync(options);
        await using var admin = await WmiBackupRestore.ConnectAsync(options);
        Assert.True(admin.CanPause);
        await admin.BackupAsync("C:\\Windows\\Temp\\wmi.rec");
        await client.DeleteAsync("Win32_Process.Handle=\"1000\"");
        Assert.Equal(249, (await client.EnumerateAsync("Win32_Process").ToListAsync()).Count);

        await FailsAsync(WbemStatus.NotFound, () => admin.RestoreAsync("C:\\nothing.rec"));
        await admin.RestoreAsync("C:\\Windows\\Temp\\wmi.rec");
        var error = await Record.ExceptionAsync(async () => await client.EnumerateAsync("Win32_Process").ToListAsync());
        Assert.True(error is IOException or RpcException, $"{error}");
        await using (var again = await WmiClient.ConnectAsync(options))
        {
            Assert.Equal(250, (await again.EnumerateAsync("Win32_Process").ToListAsync()).Count);
        }

        await admin.PauseAsync();
        await FailsAsync(WbemStatus.InvalidOperation, () => admin.PauseAsync());
        await admin.ResumeAsync();
        await FailsAsync(WbemStatus.InvalidOperation, () => admin.ResumeAsync());
    }

    /// <summary>A context goes with the calls of a client, and not with those of its copy without one.</summary>
    [SkippableFact]
    public async Task Contexts()
    {
        using var server = await RustServer.StartAsync();
        var context = WbemContext.ForArchitecture(32)
            .Set("Tags", new ContextValue.Array([new ContextValue.Bstr("a"), new ContextValue.Bstr("b")]));
        await using var client = await WmiClient.ConnectAsync(Options(server) with { Context = context, Locale = "MS_409" });
        Assert.Same(context, client.Context);
        Assert.Single(await client.EnumerateAsync("Win32_OperatingSystem").ToListAsync());
        await using var plain = client.WithContext(null);
        Assert.Null(plain.Context);
        Assert.Single(await plain.EnumerateAsync("Win32_OperatingSystem").ToListAsync());
        await plain.DisposeAsync();
        var output = await client.InvokeAsync("Win32_Process", "Create", [("CommandLine", Text("notepad.exe"))]);
        Assert.Equal(new CimValue.Uint32(4242), output!.Get("ProcessId"));
    }

    /// <summary>The methods of <c>IWbemLevel1Login</c> that do nothing ([MS-WMI] 3.1.4.1.1 to 3.1.4.1.3).</summary>
    [SkippableFact]
    public async Task Level1LoginReservedMethods()
    {
        using var server = await RustServer.StartAsync();
        var options = new RpcConnectionOptions
        {
            Credential = RustServer.Account,
            Package = SecurityPackage.Ntlm,
            TargetName = "host/testserver",
        };
        await using var dcom = new DcomClient("127.0.0.1", options, server.DcomPort);
        await using var login = await dcom.ActivateAsync(WmiId.ClsidWbemLevel1Login, WmiId.IidWbemLevel1Login);
        async Task<uint[]> CallAsync(ushort opnum, int zeros)
        {
            var stub = Orpc.EncodeRequest(new OrpcThis(), e =>
            {
                for (var i = 0; i < zeros; i++)
                {
                    e.WriteUInt32(0);
                }
            });
            Orpc.DecodeResponse(await login.CallAsync(opnum, stub), out NdrDecoder d);
            var values = new List<uint>();
            while (d.Remaining > 0)
            {
                values.Add(d.ReadUInt32());
            }

            return [.. values];
        }

        var position = await CallAsync(3, 2);
        Assert.Equal([1u, 0u], position);
        Assert.Equal(WbemStatus.NotSupported.Value, (await CallAsync(4, 2))[^1]);
        Assert.Equal(WbemStatus.NotSupported.Value, (await CallAsync(5, 4))[^1]);
    }
}
