using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Dcom;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>The DCOM server, with the client.</summary>
public class WmiDcomServerTests
{
    private const string EventQuery =
        "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'";

    [Fact]
    public async Task QueriesObjectsAndClasses()
    {
        await using var host = new DcomHost();
        await using var client = await WmiClient.ConnectAsync(host.Client);
        var all = await client.QueryAsync("SELECT * FROM Win32_Process").ToListAsync();
        Assert.Equal(25, all.Count);
        Assert.Equal("Win32_Process", all[0].ClassName);
        Assert.Equal(Text("p0.exe"), all[0].Get("Name"));
        Assert.Equal(new CimValue.Uint32(1000), all[0].Get("ProcessId"));
        Assert.Equal(new CimValue.DateTime("20261220084529.557429-300"), all[0].Get("CreationDate"));

        var some = await client.QueryAsync(
            "SELECT Name FROM Win32_Process WHERE ProcessId >= 1020 AND Name LIKE 'p2%'").ToListAsync();
        Assert.Equal(["p20.exe", "p21.exe", "p22.exe", "p23.exe", "p24.exe"], some.Select(Name));
        Assert.Null(some[0].Get("ProcessId"));
        await FailsAsync(WbemStatus.InvalidQuery, async () => await client.QueryAsync("SELECT FROM").ToListAsync());
        Assert.Equal(25, (await client.EnumerateAsync("Win32_Process").ToListAsync()).Count);

        Assert.Equal("p7.exe", Name(await client.GetAsync("Win32_Process.Handle=\"1007\"")));
        Assert.Equal("p8.exe", Name(await client.GetAsync("Win32_Process=\"1008\"")));
        Assert.Equal("p9.exe", Name(await client.GetAsync("\\\\IRONWMI\\root\\cimv2:Win32_Process.Handle=\"1009\"")));
        await FailsAsync(WbemStatus.NotFound, () => client.GetAsync("Win32_Process.Handle=\"1\""));
        await FailsAsync(WbemStatus.InvalidObjectPath, () => client.GetAsync("Win32_Process.Handle=\"1"));

        var definition = await client.GetClassAsync("Win32_Process");
        Assert.Equal("Win32_Process", definition.Name);
        Assert.NotNull(definition.Method("GetOwner"));
        await FailsAsync(WbemStatus.NotFound, () => client.GetClassAsync("Test_None"));
        Assert.Contains("Win32_Process", (await client.EnumerateClassesAsync().ToListAsync()).Select(c => c.Name));
    }

    /// <summary>The properties that <c>Decorate</c> adds: the server, the namespace.</summary>
    [Fact]
    public async Task ObjectsAreDecorated()
    {
        await using var host = new DcomHost();
        await using var client = await WmiClient.ConnectAsync(host.Client);
        await using var pending = await client.StartGetAsync("Win32_Process.Handle=\"1000\"");
        var decoration = (await pending.GetResultAsync())!.Object.Decoration;
        Assert.Equal(new Decoration { Server = "IRONWMI", Namespace = "ROOT\\CIMV2" }, decoration);
    }

    [Fact]
    public async Task Associations()
    {
        await using var host = new DcomHost();
        host.Repository.Add(DcomHost.Namespace, Instance.New("Test_Link", "")
            .With("Id", Value.Text("1"))
            .With("Target", new Value.ReferenceValue(Reference.New(DcomHost.Namespace, "Win32_Process", [("Handle", "1003")])))
            .With("Snapshot", new Value.InstanceValue(DcomHost.Process("then.exe", 1003)))
            .With("Tags", new Value.ArrayValue([Value.Text("a"), Value.Text("b")])));
        await using var client = await WmiClient.ConnectAsync(host.Client);
        var link = Assert.Single(
            await client.QueryAsync("REFERENCES OF {Win32_Process.Handle=\"1003\"}").ToListAsync());
        Assert.Equal("Test_Link", link.ClassName);
        Assert.Contains("Win32_Process.Handle=\"1003\"", Assert.IsType<CimValue.Reference>(link.Get("Target")).Value);
        var snapshot = Assert.IsType<CimValue.Object>(link.Get("Snapshot")).Value.AsInstance()!;
        Assert.Equal((Text("then.exe"), (CimValue)new CimValue.Uint32(1003)), (snapshot.Get("Name"), snapshot.Get("ProcessId")));
        Assert.Equal(new CimValue.Array([Text("a"), Text("b")]), link.Get("Tags"));
    }

    /// <summary>From the objects that a query gave, without writing their paths.</summary>
    [Fact]
    public async Task AssociationsOfObjects()
    {
        await using var host = new DcomHost();
        host.Repository.Add(DcomHost.Namespace, Link("1", "Test_Child", "1004"));
        host.Repository.Add(DcomHost.Namespace, Link("2", "Test_Friend", "1005"));
        await using var client = await WmiClient.ConnectAsync(host.Client);
        var process = await client.GetAsync("Win32_Process.Handle=\"1003\"");
        Assert.Equal(["p4.exe", "p5.exe"], (await client.AssociatorsAsync(process).ToListAsync()).Select(Name).Order());
        var ofChild = new AssociationFilter { AssociationClass = "Test_Child", ResultClass = "Win32_Process" };
        var child = Assert.Single(await client.AssociatorsAsync(process, ofChild).ToListAsync());
        Assert.Equal("p4.exe", Name(child));

        // Back from the child.
        Assert.Equal("p3.exe", Name(Assert.Single(await client.AssociatorsAsync(child, ofChild).ToListAsync())));
        var conditions = new AssociationFilter { Role = "Parent", ResultRole = "Child", ResultClass = "Win32_Process" };
        Assert.Equal(2, await client.AssociatorsAsync(process, conditions).CountAsync());
        Assert.Empty(await client.AssociatorsAsync(process, conditions with { Role = "Child" }).ToListAsync());

        // The conditions that only ASSOCIATORS OF has are left out.
        Assert.Equal(2, await client.ReferencesAsync(process).CountAsync());
        var ofFriend = new AssociationFilter { AssociationClass = "None", ResultClass = "Test_Friend", ResultRole = "None" };
        Assert.Equal(Text("2"), Assert.Single(await client.ReferencesAsync(process, ofFriend).ToListAsync()).Get("Id"));

        // It could change the query.
        Assert.Throws<ArgumentException>(
            () => { _ = client.AssociatorsAsync(process, new AssociationFilter { ResultClass = "A Role=B" }); });

        // Without its key, the object has no path.
        var partial = (await client.QueryAsync("SELECT Name FROM Win32_Process").ToListAsync())[0];
        Assert.Throws<ArgumentException>(() => { _ = client.ReferencesAsync(partial); });

        static Instance Link(string id, string className, string child) => Instance.New(className, "")
            .With("Id", Value.Text(id))
            .With("Parent", Process("1003"))
            .With("Child", Process(child));

        static Value.ReferenceValue Process(string handle) =>
            new(Reference.New(DcomHost.Namespace, "Win32_Process", [("Handle", handle)]));
    }

    [Fact]
    public async Task MethodsInstancesAndNamespaces()
    {
        await using var host = new DcomHost();
        await using var client = await WmiClient.ConnectAsync(host.Client);
        var output = await client.InvokeAsync("Win32_Process.Handle=\"1003\"", "GetOwner");
        Assert.Equal(new CimValue.Uint32(0), output!.Get("ReturnValue"));
        Assert.Equal(Text("owner-of-p3.exe"), output.Get("User"));
        output = await client.InvokeAsync("Win32_Process", "Create", [("CommandLine", Text("notepad.exe"))]);
        Assert.Equal(new CimValue.Uint32(4242), output!.Get("ProcessId"));

        var process = Set(
            (await client.GetClassAsync("Win32_Process")).SpawnInstance(), ("Handle", Text("77")), ("Name", Text("new.exe")));
        await client.PutAsync(process, PutMode.CreateOnly);
        await FailsAsync(WbemStatus.AlreadyExists, () => client.PutAsync(process, PutMode.CreateOnly));
        await client.PutAsync(Set(process, ("Name", Text("renamed.exe"))), PutMode.UpdateOnly);
        Assert.Equal("renamed.exe", Name(await client.GetAsync("Win32_Process.Handle=\"77\"")));
        await client.DeleteAsync("Win32_Process.Handle=\"77\"");
        await FailsAsync(WbemStatus.NotFound, () => client.PutAsync(process, PutMode.UpdateOnly));
        await FailsAsync(WbemStatus.NotFound, () => client.DeleteAsync("Win32_Process.Handle=\"77\""));

        var children = await client.QueryAsync("SELECT Name FROM __NAMESPACE").ToListAsync();
        Assert.Equal(["security"], children.Select(Name));
        await using (var security = await client.OpenNamespaceAsync("security"))
        {
            Assert.Single(await security.EnumerateAsync("Win32_Tpm").ToListAsync());
        }

        await FailsAsync(WbemStatus.InvalidClass, () => client.QueryAsync("SELECT * FROM Win32_Nope").ToListAsync().AsTask());
        await FailsAsync(
            WbemStatus.InvalidClass, () => client.QueryAsync("ASSOCIATORS OF {Win32_Nope.Handle='4'}").ToListAsync().AsTask());
        await FailsAsync(WbemStatus.InvalidNamespace, () => client.OpenNamespaceAsync("nowhere"));
        await using (var pending = await client.StartOpenNamespaceAsync("security"))
        {
            await using var security = await pending.GetResultAsync();
            Assert.Equal("root\\cimv2\\security", security!.Namespace);
            Assert.Single(await security.EnumerateAsync("Win32_Tpm").ToListAsync());
        }

        await using (var pending = await client.StartOpenNamespaceAsync("nowhere"))
        {
            await FailsAsync(WbemStatus.InvalidNamespace, () => pending.GetResultAsync());
        }

        await FailsAsync(
            WbemStatus.InvalidNamespace,
            () => WmiClient.ConnectAsync(host.Client with { Namespace = "root\\nowhere" }));
    }

    /// <summary>The faults of a method, and a method that the class does not declare.</summary>
    [Fact]
    public async Task MethodFailures()
    {
        await using var host = new DcomHost();
        host.Repository.OnMethod(DcomHost.Namespace, "Win32_Process", "GetOwner", _ =>
            throw new WsManFaultException(new IronWmi.WsMan.Fault { WsManCode = WbemStatus.AccessDenied.Value }));
        host.Repository.OnMethod(DcomHost.Namespace, "Win32_Process", "Create", _ =>
            throw new WsManFaultException(new IronWmi.WsMan.Fault { Reason = "no code" }));
        await using var client = await WmiClient.ConnectAsync(host.Client);
        await FailsAsync(
            WbemStatus.AccessDenied, () => client.InvokeAsync("Win32_Process.Handle=\"1003\"", "GetOwner"));
        await FailsAsync(WbemStatus.NotFound, () => client.InvokeAsync("Win32_Process.Handle=\"3\"", "GetOwner"));
        await FailsAsync(WbemStatus.Failed, () => client.InvokeAsync("Win32_Process", "Create"));

        await using var services = await LoginAsync(host);
        Assert.Equal(
            WbemStatus.InvalidMethod,
            ObjectResponse.Decode(await services.CallAsync(
                ServicesOpnum.ExecMethod, new ExecMethodRequest("Win32_Process", "Terminate").Encode(new()))).Status);
    }

    [Fact]
    public async Task SemisynchronousCalls()
    {
        await using var host = new DcomHost();
        await using var client = await WmiClient.ConnectAsync(host.Client);
        await using (var get = await client.StartGetAsync("Win32_Process.Handle=\"1004\""))
        {
            Assert.Equal("p4.exe", Name((await get.GetResultAsync())!.Object.AsInstance()!));
        }

        await using (var missing = await client.StartGetAsync("Win32_Process.Handle=\"5\""))
        {
            await FailsAsync(WbemStatus.NotFound, () => missing.GetResultAsync());
        }

        await using (var delete = await client.StartDeleteAsync("Win32_Process.Handle=\"1024\""))
        {
            Assert.Equal(WbemStatus.NoError, await delete.GetResultAsync());
        }

        Assert.Equal(24, (await client.EnumerateAsync("Win32_Process").ToListAsync()).Count);

        // The path of the instance written, whose key has characters to escape.
        var process = Set((await client.GetClassAsync("Win32_Process")).SpawnInstance(), ("Handle", Text("a\"b\\c")));
        string path;
        await using (var put = await client.StartPutAsync(process, PutMode.CreateOnly))
        {
            path = (await put.GetResultAsync())!;
            Assert.Equal("Win32_Process.Handle=\"a\\\"b\\\\c\"", path);
        }

        Assert.Equal(Text("a\"b\\c"), (await client.GetAsync(path)).Get("Handle"));
        await using var again = await client.StartPutAsync(process, PutMode.CreateOnly);
        await FailsAsync(WbemStatus.AlreadyExists, () => again.GetResultAsync());
    }

    [Fact]
    public async Task Events()
    {
        await using var host = new DcomHost();
        await using (var client = await WmiClient.ConnectAsync(host.Client))
        {
            await FailsAsync(WbemStatus.InvalidQuery, async () => await client.SubscribeAsync("SELEKT"));
            await using var subscription = await client.SubscribeAsync(EventQuery);
            Assert.Empty(await subscription.NextAsync(TimeSpan.FromMilliseconds(50)));
            host.Repository.RaiseEvent(DcomHost.Namespace, Created("started.exe", 5000));
            host.Repository.RaiseEvent("root\\cimv2\\security", Created("elsewhere.exe", 5001));
            var created = Assert.Single(await subscription.NextAsync(TimeSpan.FromSeconds(10)));
            Assert.Equal("__InstanceCreationEvent", created.ClassName);
            var target = Assert.IsType<CimValue.Object>(created.Get("TargetInstance")).Value.AsInstance()!;
            Assert.Equal("started.exe", Name(target));
            Assert.Equal(new CimValue.Uint32(5000), target.Get("ProcessId"));
        }

        Assert.Equal(0, host.Server.LiveObjects);

        static Instance Created(string name, int id) => Instance.New("__InstanceCreationEvent", "")
            .With("TargetInstance", new Value.InstanceValue(DcomHost.Process(name, id)));
    }

    [Fact]
    public async Task RefusedClients()
    {
        await using var host = new DcomHost();
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            () => WmiClient.ConnectAsync(host.Client with { Credential = new("alice", "wrong", "TEST") }));
        Assert.Equal(SecurityError.LogonDenied, error.Error);

        // Without authentication.
        await using var dcom = new DcomClient(
            "127.0.0.1", new() { Bind = new() { AuthLevel = AuthLevel.None } }, host.Port);
        var denied = await Assert.ThrowsAsync<RpcException>(
            () => dcom.ActivateAsync(WmiId.ClsidWbemLevel1Login, WmiId.IidWbemLevel1Login).WaitAsync(TimeSpan.FromSeconds(60)));
        Assert.Equal(RpcStatus.ErrorAccessDenied, denied.Status);
        Assert.Equal(0, host.Server.Statistics.Activations);
    }

    [Fact]
    public async Task SmartAndStandardEnumerators()
    {
        await using var host = new DcomHost();
        var names = new List<string[]>();
        foreach (var isSmart in new[] { true, false })
        {
            await using var client = await WmiClient.ConnectAsync(
                host.Client with { BatchSize = 10, UseSmartEnumerator = isSmart });
            await using var results = await client.OpenQueryAsync("SELECT Name FROM Win32_Process");
            Assert.Equal(isSmart, results.IsSmart);
            names.Add([.. (await results.ReadAllAsync().ToListAsync()).Select(u => Name(u.Object.AsInstance()!))]);
        }

        Assert.Equal(25, names[0].Length);
        Assert.Equal(names[0], names[1]);
        Assert.Equal(0, host.Server.LiveObjects);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ResetSkipAndClone(bool isSmart)
    {
        static async Task<string[]> NamesAsync(WmiQueryResults results) =>
            [.. (await results.NextPageAsync()).Select(u => Name(u.Object.AsInstance()!))];

        const string query = "SELECT Name FROM Win32_Process";
        await using var host = new DcomHost();
        await using (var client = await WmiClient.ConnectAsync(
            host.Client with { BatchSize = 5, UseSmartEnumerator = isSmart }))
        {
            await using (var results = await client.OpenQueryAsync(query, isForwardOnly: false))
            {
                var first = await NamesAsync(results);
                Assert.Equal(["p0.exe", "p1.exe", "p2.exe", "p3.exe", "p4.exe"], first);
                Assert.True(await results.SkipAsync(3));
                await using (var copy = await results.CloneAsync())
                {
                    Assert.Equal("p8.exe", (await NamesAsync(results))[0]);
                    Assert.Equal("p8.exe", (await NamesAsync(copy))[0]);
                }

                await results.ResetAsync();
                Assert.Equal(first, await NamesAsync(results));
                Assert.False(await results.SkipAsync(100));
                Assert.Empty(await NamesAsync(results));
            }

            await using var forward = await client.OpenQueryAsync(query);
            await FailsAsync(WbemStatus.InvalidOperation, () => forward.ResetAsync());
            await FailsAsync(WbemStatus.InvalidOperation, () => forward.CloneAsync());
            Assert.True(await forward.SkipAsync(2));
            Assert.Equal("p2.exe", (await NamesAsync(forward))[0]);
        }

        Assert.Equal(0, host.Server.LiveObjects);
    }

    [Fact]
    public async Task PutAndDeleteClasses()
    {
        await using var host = new DcomHost();
        await using var client = await WmiClient.ConnectAsync(host.Client);
        var link = await client.GetClassAsync("Test_Link");
        Assert.Contains(("Target", CimBaseType.Reference, Text("ref:Win32_Process")), Properties(link));
        Assert.Contains(("Snapshot", CimBaseType.Object, Text("object:Win32_Process")), Properties(link));
        var run = Assert.Single(link.Current.Methods);
        Assert.Equal(["Argument", "Count"], Parameters(run.Input));
        Assert.Equal(["Count", "Result", "ReturnValue"], Parameters(run.Output));

        await client.PutClassAsync(Renamed(link, "Test_Copy"), PutMode.CreateOnly);
        var stored = await client.GetClassAsync("Test_Copy");
        Assert.Equal(Properties(link), Properties(stored));
        run = Assert.Single(stored.Current.Methods);
        Assert.Equal(["Argument", "Count"], Parameters(run.Input));
        Assert.Equal(["Count", "Result", "ReturnValue"], Parameters(run.Output));
        await FailsAsync(
            WbemStatus.AlreadyExists, () => client.PutClassAsync(Renamed(link, "Test_Copy"), PutMode.CreateOnly));
        await FailsAsync(
            WbemStatus.NotFound, () => client.PutClassAsync(Renamed(link, "Test_Missing"), PutMode.UpdateOnly));

        await client.PutClassAsync(Renamed(link, "Test_Child", "Test_Copy"));
        await client.PutAsync(Set((await client.GetClassAsync("Test_Child")).SpawnInstance(), ("Id", Text("c1"))));
        Assert.Single(await client.EnumerateAsync("Test_Child").ToListAsync());
        await client.DeleteClassAsync("Test_Copy");
        await FailsAsync(WbemStatus.NotFound, () => client.GetClassAsync("Test_Copy"));
        await FailsAsync(WbemStatus.NotFound, () => client.GetClassAsync("Test_Child"));
        Assert.Empty(await client.EnumerateAsync("Test_Child").ToListAsync());
        await FailsAsync(WbemStatus.NotFound, () => client.DeleteClassAsync("Test_Copy"));
        Assert.NotNull(await client.GetClassAsync("Test_Link"));

        static (string, CimBaseType, CimValue?)[] Properties(ClassType definition) =>
        [
            .. definition.Current.Class.Properties
                .Select(p => (p.Name, p.CimType.Base, Qualifier.Find(p.Qualifiers, "CIMTYPE")?.Value))
                .OrderBy(p => p.Name),
        ];

        static string[] Parameters(ObjectBlock? signature) =>
            [.. signature!.AsClass()!.Current.Class.Properties.Select(p => p.Name).Order()];

        static ClassType Renamed(ClassType definition, string name, string? superclass = null)
        {
            var block = ObjectBlock.Class(definition.Clone());
            block.ClearEncodings();
            var renamed = block.AsClass()!;
            renamed.Current.Class.Name = name;
            renamed.Current.Class.Derivation = superclass is null ? [] : [superclass];
            return renamed;
        }
    }

    [Fact]
    public async Task ClassHierarchy()
    {
        var repository = new Repository();
        foreach (var (name, superclass) in new[]
        {
            ("Test_Base", ""), ("Test_Mid", " SUPERCLASS=\"Test_Base\""), ("Test_Leaf", " SUPERCLASS=\"Test_Mid\""),
        })
        {
            repository.AddClass(DcomHost.Namespace, $"""
                <CLASS NAME="{name}"{superclass}><PROPERTY NAME="Name" TYPE="string"></PROPERTY>
                <PROPERTY NAME="A_{name}" TYPE="string"></PROPERTY>
                <METHOD NAME="Run" TYPE="uint32"></METHOD><METHOD NAME="Run{name}" TYPE="uint32"></METHOD></CLASS>
                """);
            repository.Add(DcomHost.Namespace, Instance.New(name, "").With("Name", Value.Text(name)));
        }

        await using var host = new DcomHost(repository);
        await using var client = await WmiClient.ConnectAsync(host.Client);
        async Task<string[]> NamesAsync(string superclass, bool includeIndirect) =>
            [.. (await client.EnumerateClassesAsync(superclass, includeIndirect).ToListAsync()).Select(c => c.Name!).Order()];
        Assert.Equal(["Test_Base", "Test_Leaf", "Test_Mid"], await NamesAsync("", true));
        Assert.Equal(["Test_Base"], await NamesAsync("", false));
        Assert.Equal(["Test_Leaf", "Test_Mid"], await NamesAsync("Test_Base", true));
        Assert.Equal(["Test_Mid"], await NamesAsync("test_base", false));
        await FailsAsync(WbemStatus.InvalidClass, () => NamesAsync("Test_None", true));

        var leaf = await client.GetClassAsync("Test_Leaf");
        Assert.Equal(["Test_Mid", "Test_Base"], leaf.Current.Class.Derivation);
        Assert.Equal(["Test_Base"], leaf.Parent.Class.Derivation);
        Assert.Equal(
            [("Name", 0u, true), ("A_Test_Base", 0u, true), ("A_Test_Mid", 1u, true), ("A_Test_Leaf", 2u, false)],
            leaf.Current.Class.Properties.OrderBy(p => p.DeclarationOrder)
                .Select(p => (p.Name, p.ClassOfOrigin, p.Inherited)));
        Assert.Equal(
            [("Run", 0u), ("RunTest_Base", 0u), ("RunTest_Mid", 1u), ("RunTest_Leaf", 2u)],
            leaf.Current.Methods.Select(m => (m.Name, m.Origin)));

        Assert.Equal(3, (await client.EnumerateAsync("Test_Base").ToListAsync()).Count);
        Assert.Single(await client.EnumerateAsync("Test_Base", includeSubclasses: false).ToListAsync());
        var mid = await client.QueryAsync("SELECT * FROM Test_Mid").ToListAsync();
        Assert.Equal(["Test_Leaf", "Test_Mid"], mid.Select(i => i.ClassName).Order());
    }

    /// <summary>Clients can store classes that derive from each other, or from themselves.</summary>
    [Fact]
    public async Task ClassesThatDeriveFromEachOther()
    {
        await using var host = new DcomHost(new Repository());
        host.Repository.Add(DcomHost.Namespace, DcomHost.Process("p", 1));
        await using var client = await WmiClient.ConnectAsync(host.Client);
        await client.PutClassAsync(WmiClientInteropTests.NewClass("Test_A", "Test_B"));
        await client.PutClassAsync(WmiClientInteropTests.NewClass("Test_B", "Test_A"));
        await client.PutClassAsync(WmiClientInteropTests.NewClass("Test_C", "Test_C"));
        Assert.Equal(["Test_B"], (await client.GetClassAsync("Test_A")).Current.Class.Derivation);
        Assert.Equal("Test_C", (await client.GetClassAsync("Test_C")).Name);
        Assert.Equal(3, (await client.EnumerateClassesAsync().ToListAsync()).Count);
        Assert.Empty(await client.EnumerateAsync("Test_A").ToListAsync());
    }

    [Fact]
    public async Task Refresher()
    {
        var repository = new Repository();
        repository.AddClass(DcomHost.Namespace, """
            <CLASS NAME="Test_Counter">
            <PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
            <PROPERTY NAME="Value" TYPE="uint64"></PROPERTY>
            </CLASS>
            """);
        repository.Add(DcomHost.Namespace, Counter("a", 1));
        repository.Add(DcomHost.Namespace, Counter("b", 2));
        repository.Add(DcomHost.Namespace, Instance.New("Test_Loose", "").With("Name", Value.Text("x")));
        await using var host = new DcomHost(repository);
        await using var client = await WmiClient.ConnectAsync(host.Client);
        await using (var refresher = await client.CreateRefresherAsync())
        {
            var all = await refresher.AddEnumerationAsync("Test_Counter");
            var one = await refresher.AddAsync("Test_Counter.Name=\"a\"");
            var template = await refresher.AddAsync(
                new RefreshItem.Template(await client.GetAsync("Test_Counter.Name=\"b\"")));
            var loose = await refresher.AddEnumerationAsync("Test_Loose");
            Assert.True(all.IsRemote && one.IsRemote && template.IsRemote);
            Assert.False(loose.IsRemote);
            await FailsAsync(WbemStatus.InvalidClass, () => refresher.AddEnumerationAsync("Test_None"));
            await FailsAsync(WbemStatus.NotFound, () => refresher.AddAsync("Test_Counter.Name=\"z\""));

            var refreshed = await refresher.RefreshAsync();
            Assert.Equal(4, refreshed.Count);
            Assert.Equal([("a", 1UL), ("b", 2UL)], Values(refreshed, all));
            Assert.Equal([("a", 1UL)], Values(refreshed, one));
            Assert.Equal([("b", 2UL)], Values(refreshed, template));
            Assert.Equal([("x", 0UL)], Values(refreshed, loose));

            await client.PutAsync(
                Set(await client.GetAsync("Test_Counter.Name=\"a\""), ("Value", new CimValue.Uint64(10))),
                PutMode.UpdateOnly);
            repository.Add(DcomHost.Namespace, Counter("c", 3));
            refreshed = await refresher.RefreshAsync();
            Assert.Equal([("a", 10UL), ("b", 2UL), ("c", 3UL)], Values(refreshed, all));
            Assert.Equal([("a", 10UL)], Values(refreshed, one));

            await refresher.RemoveAsync(all.Id);
            await refresher.RemoveAsync(loose.Id);
            await client.DeleteAsync("Test_Counter.Name=\"b\"");
            refreshed = await refresher.RefreshAsync();
            Assert.Equal([one.Id, template.Id], refreshed.Select(r => r.Id));
            Assert.Empty(Values(refreshed, template));
            Assert.Empty(await refresher.ReconnectAsync());
        }

        static Instance Counter(string name, ulong value) => Instance.New("Test_Counter", "")
            .With("Name", Value.Text(name))
            .With("Value", Value.Text($"{value}"));

        static (string, ulong)[] Values(IReadOnlyList<Refreshed> refreshed, RefreshEntry entry) =>
        [
            .. refreshed.Single(r => r.Id == entry.Id).Instances
                .Select(i => (Name(i), i.Get("Value") is CimValue.Uint64 { Value: var value } ? value : 0)).Order(),
        ];
    }

    [Fact]
    public async Task ClientInfoBackupAndRestore()
    {
        await using var host = new DcomHost();
        var options = host.Client with { ClientName = "WORKSTATION" };
        await using var client = await WmiClient.ConnectAsync(options);
        Assert.Equal("WORKSTATION", Assert.Single(host.Server.Clients).Machine);
        await using var admin = await WmiBackupRestore.ConnectAsync(options);
        Assert.True(admin.CanPause);
        await admin.BackupAsync("C:\\Windows\\Temp\\wmi.rec");
        Assert.Equal(["c:\\windows\\temp\\wmi.rec"], host.Server.Backups);
        await client.DeleteAsync("Win32_Process.Handle=\"1000\"");
        Assert.Equal(24, (await client.EnumerateAsync("Win32_Process").ToListAsync()).Count);
        await FailsAsync(WbemStatus.NotFound, () => admin.RestoreAsync("C:\\nothing.rec"));
        await admin.RestoreAsync("C:\\Windows\\Temp\\wmi.rec");
        await Assert.ThrowsAnyAsync<Exception>(async () => await client.EnumerateAsync("Win32_Process").ToListAsync());
        await using var again = await WmiClient.ConnectAsync(options);
        Assert.Equal(25, (await again.EnumerateAsync("Win32_Process").ToListAsync()).Count);

        await admin.PauseAsync();
        Assert.True(host.Server.IsPaused);
        await FailsAsync(WbemStatus.InvalidOperation, () => admin.PauseAsync());
        await admin.ResumeAsync();
        Assert.False(host.Server.IsPaused);
        await FailsAsync(WbemStatus.InvalidOperation, () => admin.ResumeAsync());
    }

    [Fact]
    public async Task RecordsAreBounded()
    {
        await using var host = new DcomHost();
        await using var admin = await WmiBackupRestore.ConnectAsync(host.Client);
        for (var i = 0; i < WmiDcomServer.MaxRecords; i++)
        {
            await admin.BackupAsync($"C:\\{i}.rec");
        }

        await FailsAsync(WbemStatus.QuotaViolation, () => admin.BackupAsync("C:\\more.rec"));
        await admin.BackupAsync("C:\\0.REC");
        Assert.Equal(WmiDcomServer.MaxRecords, host.Server.Backups.Count);

        await using var dcom = host.CreateDcom();
        await using var login = await dcom.ActivateAsync(WmiId.ClsidWbemLevel1Login, WmiId.IidWbemLoginClientId);
        async Task<WbemStatus> SetAsync(string? machine, int id) => StatusResponse.Decode(await login.CallAsync(
            LoginOpnum.SetClientInfo, new SetClientInfoRequest(machine, id).Encode(new()))).Status;
        Assert.Equal(WbemStatus.InvalidParameter, await SetAsync(null, 0));
        Assert.Equal(WbemStatus.InvalidParameter, await SetAsync(new string('x', 5000), 0));
        for (var i = 0; i <= WmiDcomServer.MaxRecords; i++)
        {
            Assert.Equal(WbemStatus.NoError, await SetAsync("M", i));
        }

        Assert.Equal(WmiDcomServer.MaxRecords, host.Server.Clients.Count);
        Assert.Equal(("M", 1), host.Server.Clients[0]);
    }

    [Fact]
    public async Task ObjectsAreBounded()
    {
        await using var host = new DcomHost(maxObjects: 4);
        await using var services = await LoginAsync(host);
        var query = new ExecQueryRequest("SELECT * FROM Win32_Process").Encode(new());
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(
                WbemStatus.NoError,
                InterfaceResponse.Decode(await services.CallAsync(ServicesOpnum.ExecQuery, query)).Status);
        }

        var error = await Assert.ThrowsAsync<RpcException>(() => services.CallAsync(ServicesOpnum.ExecQuery, query));
        Assert.Equal(WbemStatus.QuotaViolation.Value, error.Status);
        await using var dcom = host.CreateDcom();
        await Assert.ThrowsAsync<RpcException>(
            () => dcom.ActivateAsync(WmiId.ClsidWbemLevel1Login, WmiId.IidWbemLevel1Login));
        Assert.Equal(4, host.Server.LiveObjects);
    }

    /// <summary>Clients choose the identifiers of refreshers, and what they add stays when they leave.</summary>
    [Fact]
    public async Task RefreshersAreBounded()
    {
        await using var host = new DcomHost();
        await using var services = await LoginAsync(host);
        await using var refreshing = await services.QueryInterfaceAsync(WmiId.IidWbemRefreshingServices);
        async Task<Guid> OpenAsync(int id) => RemoteRefresherResponse.Decode(await refreshing.CallAsync(
            RefreshingServicesOpnum.GetRemoteRefresher,
            new GetRemoteRefresherRequest(Refresher(id)).Encode(new()))).Id;
        var first = await OpenAsync(0);
        Assert.Equal(first, await OpenAsync(0));
        for (var i = 1; i <= WmiDcomServer.MaxRefreshers; i++)
        {
            Assert.NotEqual(first, await OpenAsync(i));
        }

        Assert.NotEqual(first, await OpenAsync(0));

        var objects = Enumerable.Repeat(new ReconnectInfo(true, "Win32_Process"), WmiDcomServer.MaxRefresherEntries + 1);
        var results = ReconnectResponse.Decode(await refreshing.CallAsync(
            RefreshingServicesOpnum.ReconnectRemoteRefresher,
            new ReconnectRequest(Refresher(0), [.. objects, new ReconnectInfo(false, "x")]).Encode(new()))).Results;
        Assert.Equal(WmiDcomServer.MaxRefresherEntries, results.Count(r => r.Status == WbemStatus.NoError));
        Assert.Equal(WbemStatus.QuotaViolation, results[^2].Status);
        Assert.True(results[^1].Status.IsError);

        static RefresherId Refresher(int id) => new("CLIENT", 1, new Guid(id, 0, 0, new byte[8]));
    }

    [Fact]
    public async Task ObjectSink()
    {
        await using var host = new DcomHost();
        host.Repository.AddClass(DcomHost.Namespace, """
            <CLASS NAME="Test_Event" SUPERCLASS="__ExtrinsicEvent"><PROPERTY NAME="Message" TYPE="string"></PROPERTY></CLASS>
            """);
        await using var client = await WmiClient.ConnectAsync(host.Client);
        await using var subscription = await client.SubscribeAsync("SELECT * FROM Test_Event");
        await using var sink = await client.OpenObjectSinkAsync();
        await sink.IndicateAsync(
            [Set((await client.GetClassAsync("Test_Event")).SpawnInstance(), ("Message", Text("from the client")))]);
        await sink.SetStatusAsync(WbemStatus.NoError);
        var received = Assert.Single(await subscription.NextAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal(("Test_Event", Text("from the client")), (received.ClassName, received.Get("Message")));
    }

    [Fact]
    public async Task Level1LoginReservedMethods()
    {
        await using var host = new DcomHost();
        await using var dcom = host.CreateDcom();
        await using var login = await dcom.ActivateAsync(WmiId.ClsidWbemLevel1Login, WmiId.IidWbemLevel1Login);
        async Task<uint[]> CallAsync(ushort opnum)
        {
            Orpc.DecodeResponse(await login.CallAsync(opnum, EmptyRequest.Encode(new())), out NdrDecoder d);
            var values = new List<uint>();
            while (d.Remaining > 0)
            {
                values.Add(d.ReadUInt32());
            }

            return [.. values];
        }

        Assert.Equal([1, 0], await CallAsync(Level1LoginOpnum.EstablishPosition));
        Assert.Equal(
            [16, 0, 16, 0, 0, 0, 0, WbemStatus.NotSupported.Value], await CallAsync(Level1LoginOpnum.RequestChallenge));
        Assert.Equal([0, WbemStatus.NotSupported.Value], await CallAsync(Level1LoginOpnum.WbemLogin));
        await using var helper = await login.QueryInterfaceAsync(WmiId.IidWbemLoginHelper);
        Assert.Equal(
            WbemStatus.NoError,
            StatusResponse.Decode(await helper.CallAsync(LoginOpnum.SetEvent, EmptyRequest.Encode(new()))).Status);
    }

    [Fact]
    public async Task ClassSchemas()
    {
        await using var host = new DcomHost();
        await using var client = await WmiClient.ConnectAsync(host.Client);
        foreach (var (name, xml) in new[] { ("Test_Link", DcomHost.LinkClass), ("Win32_Process", DcomHost.ProcessClass) })
        {
            var received = ClassSchema.FromClass(await client.GetClassAsync(name));
            var declared = ClassSchema.FromElement(Xml.Parse(xml));
            Assert.Equal((declared.Name, declared.Superclass), (received.Name, received.Superclass));
            Assert.Equal(
                declared.Properties.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase), received.Properties);
            Assert.Equal(declared.Methods.Count, received.Methods.Count);
            foreach (var (expected, actual) in declared.Methods.Zip(received.Methods))
            {
                Assert.Equal(
                    (expected.Name, expected.ReturnType, expected.IsStatic), (actual.Name, actual.ReturnType, actual.IsStatic));
                Assert.Equal(expected.Parameters, actual.Parameters);
            }
        }
    }

    [Fact]
    public async Task ContextReachesMethods()
    {
        await using var host = new DcomHost();
        host.Repository.OnMethod(DcomHost.Namespace, "Win32_Process", "Create", call =>
        [
            ("ReturnValue", Value.Text($"{call.Context.Count}")),
            ("ProcessId", Value.Text(call.Context.FirstOrDefault(c => c.Name == "__ProviderArchitecture").Value ?? "0")),
        ]);
        await using var client = await WmiClient.ConnectAsync(host.Client);
        await using var with = client.WithContext(WbemContext.ForArchitecture(32)
            .Set("Tags", new ContextValue.Array([new ContextValue.Bstr("a"), new ContextValue.Bstr("b")])));
        Assert.Equal((3u, 32u), await CreateAsync(with));
        Assert.Equal((0u, 0u), await CreateAsync(client));

        static async Task<(uint, uint)> CreateAsync(WmiClient client)
        {
            var output = await client.InvokeAsync("Win32_Process", "Create", [("CommandLine", Text("x"))]);
            return (((CimValue.Uint32)output!.Get("ReturnValue")!).Value, ((CimValue.Uint32)output.Get("ProcessId")!).Value);
        }
    }

    /// <summary>The server does not call sinks of its clients.</summary>
    [Fact]
    public async Task AsynchronousCallsAreNotSupported()
    {
        await using var host = new DcomHost();
        await using var services = await LoginAsync(host);
        var sink = InterfaceResponse.Decode(await services.CallAsync(
            ServicesOpnum.QueryObjectSink, new QueryObjectSinkRequest().Encode(new()))).Interface!;
        var call = new AsyncCall.ExecQuery("SELECT * FROM Win32_Process");
        Assert.Equal(WbemStatus.NotSupported, await CallAsync(call.Opnum, new AsyncCallRequest(call, sink).Encode(new())));
        Assert.Equal(
            WbemStatus.InvalidParameter,
            await CallAsync(ServicesOpnum.CancelAsyncCall, new CancelAsyncCallRequest(sink).Encode(new())));

        async Task<WbemStatus> CallAsync(ushort opnum, byte[] stub) =>
            StatusResponse.Decode(await services.CallAsync(opnum, stub)).Status;
    }

    /// <summary>What is cut short, or is no message at all, fails the call only.</summary>
    [Fact]
    public async Task MalformedCalls()
    {
        await using var host = new DcomHost();
        await using var services = await LoginAsync(host);
        var context = WbemContext.ForArchitecture(64);
        var process = (await GetProcessAsync()).Object!;
        (ushort Opnum, byte[] Stub)[] calls =
        [
            (ServicesOpnum.OpenNamespace, new OpenNamespaceRequest("security", 0, context).Encode(new())),
            (ServicesOpnum.GetObject, new GetObjectRequest("Win32_Process.Handle=\"1000\"", 0, context).Encode(new())),
            (ServicesOpnum.PutInstance, new PutObjectRequest(process, 0, context).Encode(new())),
            (ServicesOpnum.PutClass, new PutObjectRequest(process, 0, context).Encode(new())),
            (ServicesOpnum.DeleteInstance, new DeleteObjectRequest("Win32_Process.Handle=\"0\"", 0, context).Encode(new())),
            (ServicesOpnum.CreateInstanceEnum, new CreateEnumRequest("Win32_Process", 0, context).Encode(new())),
            (ServicesOpnum.ExecQuery, new ExecQueryRequest("SELECT * FROM Win32_Process", 0, context).Encode(new())),
            (ServicesOpnum.ExecMethod, new ExecMethodRequest("Win32_Process", "Create", process, 0, context).Encode(new())),
        ];
        var random = new Random(1);
        foreach (var (opnum, stub) in calls)
        {
            for (var length = 32; length < stub.Length; length += 1 + (stub.Length / 40))
            {
                await TryAsync(opnum, stub[..length]);
            }

            for (var i = 0; i < 40; i++)
            {
                var changed = stub.ToArray();
                changed[random.Next(32, changed.Length)] ^= (byte)random.Next(1, 256);
                await TryAsync(opnum, changed);
            }
        }

        foreach (var opnum in new ushort[] { 26, 100, ushort.MaxValue })
        {
            var error = await Assert.ThrowsAsync<RpcException>(() => services.CallAsync(opnum, EmptyRequest.Encode(new())));
            Assert.Equal(RpcStatus.NcaSOpRngError, error.Status);
        }

        Assert.NotNull((await GetProcessAsync()).Object);

        async Task TryAsync(ushort opnum, byte[] stub)
        {
            try
            {
                await services.CallAsync(opnum, stub);
            }
            catch (RpcException e)
            {
                Assert.NotEqual(RpcStatus.NcaSFaultUnspec, e.Status);
            }
        }

        async Task<ObjectResponse> GetProcessAsync() => ObjectResponse.Decode(await services.CallAsync(
            ServicesOpnum.GetObject, new GetObjectRequest("Win32_Process.Handle=\"1001\"").Encode(new())));
    }

    /// <summary>A client may ask for any number of objects.</summary>
    [Fact]
    public async Task HugePages()
    {
        await using var host = new DcomHost();
        await using var services = await LoginAsync(host);
        var results = InterfaceResponse.Decode(await services.CallAsync(
            ServicesOpnum.ExecQuery, new ExecQueryRequest("SELECT * FROM Win32_Process").Encode(new()))).Interface!;
        await using var enumerator = await services.UnmarshalAsync(results);
        var page = EnumNextResponse.Decode(await enumerator.CallAsync(
            EnumOpnum.Next, new EnumNextRequest(0, uint.MaxValue).Encode(new())));
        Assert.Equal((25, WbemStatus.False), (page.Objects.Count, page.Status));
        Assert.Equal(
            WbemStatus.False,
            StatusResponse.Decode(await enumerator.CallAsync(
                EnumOpnum.Skip, new EnumNextRequest(0, uint.MaxValue).Encode(new()))).Status);
    }

    [Theory]
    [InlineData("//./root/cimv2", "root/cimv2")]
    [InlineData("\\\\SERVER\\ROOT\\CIMV2", "root/cimv2")]
    [InlineData("root\\cimv2", "root/cimv2")]
    [InlineData("//server", "")]
    public void LoginNamespaces(string sent, string expected) => Assert.Equal(expected, LoginObject.LoginNamespace(sent));

    /// <summary>The <c>IWbemServices</c> of a login, with a client that outlives it.</summary>
    private static async Task<OwnedObject> LoginAsync(DcomHost host)
    {
        var dcom = host.CreateDcom();
        await using var login = await dcom.ActivateAsync(WmiId.ClsidWbemLevel1Login, WmiId.IidWbemLevel1Login);
        var response = InterfaceResponse.Decode(await login.CallAsync(
            Level1LoginOpnum.NtlmLogin, new NtlmLoginRequest("root\\cimv2").Encode(new())));
        return new OwnedObject(dcom, await login.UnmarshalAsync(response.Interface!));
    }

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

    private sealed class OwnedObject(DcomClient dcom, ComObject target) : IAsyncDisposable
    {
        public Task<byte[]> CallAsync(ushort opnum, byte[] stub) => target.CallAsync(opnum, stub);

        public Task<ComObject> QueryInterfaceAsync(Guid iid) => target.QueryInterfaceAsync(iid);

        public Task<ComObject> UnmarshalAsync(ObjRef reference) => target.UnmarshalAsync(reference);

        public async ValueTask DisposeAsync()
        {
            await target.DisposeAsync();
            await dcom.DisposeAsync();
        }
    }
}
