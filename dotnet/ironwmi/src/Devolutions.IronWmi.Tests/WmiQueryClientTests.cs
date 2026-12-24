using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests;

public partial class WmiQueryClientTests
{
    private const string Namespace = "root\\cimv2";

    private static readonly string[] Queries =
    [
        "SELECT * FROM Win32_Process",
        "SELECT Name, ProcessId FROM Win32_Process WHERE Handle = '1003'",
        "SELECT * FROM Test_Link",
        "SELECT Tags,Snapshot FROM Test_Link",
        "REFERENCES OF {Win32_Process.Handle='1001'}",
        "ASSOCIATORS OF {Win32_Process.Handle='1001'} WHERE AssocClass = Test_Member",
        "SELECT Note FROM Test_Member",
        "SELECT Size FROM Test_Only",
    ];

    private const string MemberClass = """
        <CLASS NAME="Test_Member">
        <PROPERTY.REFERENCE NAME="Whole" REFERENCECLASS="Win32_Process"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY.REFERENCE>
        <PROPERTY.REFERENCE NAME="Part" REFERENCECLASS="Win32_Process"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY.REFERENCE>
        <PROPERTY NAME="Note" TYPE="string"></PROPERTY>
        </CLASS>
        """;

    private const string OnlyClass = """
        <CLASS NAME="Test_Only">
        <QUALIFIER NAME="Singleton" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
        <PROPERTY NAME="Note" TYPE="string"></PROPERTY>
        <PROPERTY NAME="Size" TYPE="uint32"></PROPERTY>
        </CLASS>
        """;

    private static Repository CreateRepository()
    {
        var repository = DcomHost.CreateRepository();
        repository.AddClass(DcomHost.Namespace, MemberClass);
        repository.AddClass(DcomHost.Namespace, OnlyClass);
        repository.Add(DcomHost.Namespace, Instance.New("Test_Member", "")
            .With("Whole", ReferenceTo("1001"))
            .With("Part", ReferenceTo("1002"))
            .With("Note", Value.Text("first")));
        repository.Add(DcomHost.Namespace, Instance.New("Test_Only", "")
            .With("Note", Value.Text("one"))
            .With("Size", Value.Text("3")));
        repository.Add(DcomHost.Namespace, Instance.New("Test_Link", "")
            .With("Id", Value.Text("full"))
            .With("Target", new Value.ReferenceValue(Reference.New(DcomHost.Namespace, "Win32_Process", [("Handle", "1001")])))
            .With("Snapshot", new Value.InstanceValue(DcomHost.Process("then.exe", 7)))
            .With("Tags", Value.Text("alone")));
        repository.Add(DcomHost.Namespace, Instance.New("Test_Link", "").With("Id", Value.Text("empty")));
        repository.Add(DcomHost.Namespace, Instance.New("Test_Link", "")
            .With("Id", Value.Text("holes"))
            .With("Tags", new Value.ArrayValue([Value.Null, Value.Text("key"), Value.Null])));
        return repository;

        static Value ReferenceTo(string handle) =>
            new Value.ReferenceValue(Reference.New(DcomHost.Namespace, "Win32_Process", [("Handle", handle)]));
    }

    private static void AssertSame(IReadOnlyList<WmiRow> expected, IReadOnlyList<WmiRow> actual, params string[] except)
    {
        Assert.Equal(expected.Count, actual.Count);
        Assert.All(expected.Zip(actual), rows => AssertSame(rows.First, rows.Second, except));
    }

    private static void AssertSame(WmiRow expected, WmiRow actual, params string[] except)
    {
        Assert.Equal((expected.Namespace, expected.ClassName), (actual.Namespace, actual.ClassName));
        Assert.Equal(expected.Path, actual.Path);
        Assert.Equal(expected.Keys.Order(StringComparer.Ordinal), actual.Keys.Order(StringComparer.Ordinal));
        foreach (var (name, value) in expected.Where(p => !except.Contains(p.Key)))
        {
            switch (value, actual[name])
            {
                case (WmiRow one, WmiRow other):
                    AssertSame(one, other);
                    break;
                case (WmiRow[] one, WmiRow[] other):
                    AssertSame(one, other);
                    break;
                case var (one, other):
                    Assert.True(
                        one is Array a && other is Array b ? a.Cast<object?>().SequenceEqual(b.Cast<object?>()) : Equals(one, other),
                        $"{expected.ClassName}.{name}: {one} ({one?.GetType()}) is not {other} ({other?.GetType()})");
                    break;
            }
        }
    }

    [Fact]
    public async Task BothTransportsGiveTheSameRows()
    {
        var repository = CreateRepository();
        repository.AddClass(
            "root\\cimv2\\security",
            """<CLASS NAME="Win32_Tpm"><PROPERTY NAME="IsEnabled_InitialValue" TYPE="boolean"/></CLASS>""");
        await using var winRm = new TestServer(new WmiService(repository));
        await using var dcom = new DcomHost(repository);
        var unreachable = winRm.Client() with { Connector = new Failing(new SocketException((int)SocketError.ConnectionRefused)) };
        await using var first = await WmiQueryClient.ConnectAsync(winRm.Client(), dcom.Client);
        await using var second = await WmiQueryClient.ConnectAsync(unreachable, dcom.Client);
        Assert.Equal((WmiTransport.WinRm, WmiTransport.Dcom), (first.Transport, second.Transport));
        foreach (var query in Queries)
        {
            var rows = await first.QueryAsync(query).ToListAsync();
            Assert.NotEmpty(rows);
            AssertSame(await second.QueryAsync(query).ToListAsync(), rows);
        }

        var links = await first.QueryAsync("SELECT * FROM Test_Link").ToListAsync();
        Assert.Equal("then.exe", links[0].GetObject("Snapshot")!["Name"]);
        Assert.Equal(["alone"], links[0].GetArray<string>("Tags"));
        Assert.Null(links[1]["Tags"]);
        Assert.Equal([null, "key", null], links[2].GetArray<string?>("Tags"));
        foreach (var client in new[] { first, second })
        {
            var tpm = await client.QueryAsync("SELECT * FROM Win32_Tpm", "root/cimv2/security").ToListAsync();
            Assert.Equal("Win32_Tpm", Assert.Single(tpm).ClassName);
        }
    }

    [Fact]
    public async Task BothTransportsGiveTheSameText()
    {
        var repository = CreateRepository();
        await using var winRm = new TestServer(new WmiService(repository));
        await using var dcom = new DcomHost(repository);
        var unreachable = winRm.Client() with { Connector = new Failing(new SocketException((int)SocketError.ConnectionRefused)) };
        await using var first = await WmiQueryClient.ConnectAsync(winRm.Client(), dcom.Client);
        await using var second = await WmiQueryClient.ConnectAsync(unreachable, dcom.Client);
        foreach (var client in new[] { first, second })
        {
            var member = Assert.Single(await client.QueryAsync("SELECT * FROM Test_Member").ToListAsync());
            var text = await client.ToCimXmlAsync(member, [("Note", "a & b")]);
            foreach (var part in new[] { TextOf("Whole", "1001"), TextOf("Part", "1002") })
            {
                Assert.Contains(part, text, StringComparison.Ordinal);
            }

            Assert.StartsWith("<INSTANCE CLASSNAME=\"Test_Member\"><PROPERTY.REFERENCE NAME=", text, StringComparison.Ordinal);
            Assert.EndsWith(
                "<PROPERTY NAME=\"Note\" TYPE=\"string\"><VALUE>a &amp; b</VALUE></PROPERTY></INSTANCE>",
                text,
                StringComparison.Ordinal);

            var since = new DateTimeOffset(2026, 12, 20, 8, 45, 29, 500, TimeSpan.FromHours(-5));
            Assert.Equal(
                "<INSTANCE CLASSNAME=\"Win32_Process\"><PROPERTY NAME=\"ProcessId\" TYPE=\"uint32\"><VALUE>5</VALUE></PROPERTY>"
                    + "<PROPERTY NAME=\"CreationDate\" TYPE=\"datetime\"><VALUE>20261220084529.500000-300</VALUE></PROPERTY>"
                    + "<PROPERTY NAME=\"Name\" TYPE=\"string\"></PROPERTY></INSTANCE>",
                await client.ToCimXmlAsync("Win32_Process", [("ProcessId", 5), ("CreationDate", since), ("Name", null)]));
            await Assert.ThrowsAsync<UnknownPropertyException>(() => client.ToCimXmlAsync("Win32_Process", [("Nope", 1)]));
            var links = await client.QueryAsync("SELECT * FROM Test_Link").ToListAsync();
            var error = await Assert.ThrowsAsync<ArgumentException>(() => client.ToCimXmlAsync(links[0]));
            Assert.Contains("Snapshot", error.Message, StringComparison.Ordinal);
        }

        static string TextOf(string name, string handle) =>
            $"<PROPERTY.REFERENCE NAME=\"{name}\"><VALUE.REFERENCE><INSTANCEPATH><NAMESPACEPATH><HOST>.</HOST>"
            + "<LOCALNAMESPACEPATH><NAMESPACE NAME=\"root\"></NAMESPACE><NAMESPACE NAME=\"cimv2\"></NAMESPACE></LOCALNAMESPACEPATH>"
            + "</NAMESPACEPATH><INSTANCENAME CLASSNAME=\"Win32_Process\"><KEYBINDING NAME=\"Handle\">"
            + $"<KEYVALUE VALUETYPE=\"string\">{handle}</KEYVALUE></KEYBINDING></INSTANCENAME></INSTANCEPATH></VALUE.REFERENCE>"
            + "</PROPERTY.REFERENCE>";
    }

    /// <summary>Methods, associations, one object, create, change and delete, with the same results by both transports.</summary>
    [Fact]
    public async Task BothTransportsDoTheSame()
    {
        const string PriorityClass = """
            <CLASS NAME="Test_Priority">
            <PROPERTY NAME="Id" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
            <PROPERTY NAME="Since" TYPE="datetime"></PROPERTY>
            <METHOD NAME="Set" TYPE="uint32">
            <PARAMETER NAME="Priority" TYPE="uint32"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
            <PARAMETER NAME="When" TYPE="datetime"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
            <PARAMETER.ARRAY NAME="Names" TYPE="string"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER.ARRAY>
            <PARAMETER NAME="Factor" TYPE="real64"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
            <PARAMETER NAME="Result" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
            <PARAMETER NAME="Nothing" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
            </METHOD>
            </CLASS>
            """;
        var since = new DateTimeOffset(2026, 12, 20, 8, 45, 29, 500, TimeSpan.FromHours(-5));
        var results = new List<List<WmiRow>>();
        foreach (var transport in new[] { WmiTransport.WinRm, WmiTransport.Dcom })
        {
            var repository = CreateRepository();
            repository.AddClass(DcomHost.Namespace, PriorityClass);
            repository.AddClass("root\\other", PriorityClass);
            repository.Add("root\\other", Instance.New("Test_Priority", "").With("Id", Value.Text("there")));
            repository.OnMethod(DcomHost.Namespace, "Test_Priority", "Set", call =>
            {
                var names = call.Input.Get("Names") is Value.ArrayValue array ? array.Items.Count : call.Input.Text("Names") is null ? 0 : 1;
                var isDate = call.Input.Get("When") is Value.DateTimeValue date
                    && date.Content.StartsWith("2026-12-20T08:45:29", StringComparison.Ordinal);
                var context = string.Join(',', call.Context.Select(c => $"{c.Name}={c.Value}"));
                var text = $"{call.Target?.Text("Id")} {call.Input.Text("Priority")} {isDate} {names} {call.Input.Text("Factor")} [{context}]";
                return [("ReturnValue", Value.Text("0")), ("Result", Value.Text(text))];
            });
            await using var winRm = new TestServer(new WmiService(repository));
            await using var dcom = new DcomHost(repository);
            var options = transport == WmiTransport.WinRm
                ? winRm.Client()
                : winRm.Client() with { Connector = new Failing(new SocketException((int)SocketError.ConnectionRefused)) };
            await using var client = await WmiQueryClient.ConnectAsync(options, dcom.Client);
            Assert.Equal(transport, client.Transport);

            var rows = new List<WmiRow>();
            var path = await client.CreateAsync("Test_Priority", [("id", "one"), ("Since", since)]);
            Assert.Equal("root\\cimv2:Test_Priority.Id=\"one\"", path, ignoreCase: true);
            rows.Add(await client.GetAsync(path));
            Assert.Equal(since, rows[0]["Since"]);
            rows.Add(await client.GetAsync("Test_Priority='one'"));
            rows.Add(await client.GetAsync("//./root/other:Test_Priority.Id=\"there\""));

            // Any integer for a uint32, a date, an array, a number for a real, and nothing.
            var scoped = client.WithContext(new WbemContext().Set("Verbose", new ContextValue.Bool(true)));
            await using (scoped)
            {
                rows.Add(await scoped.InvokeAsync(
                    path,
                    "Set",
                    [("Priority", 64L), ("When", since), ("Names", new[] { "a", "b" }), ("Factor", 2)]));
            }

            Assert.Equal("one 64 True 2 2 [Verbose=true]", rows[^1]["Result"]);
            Assert.Equal(0u, rows[^1]["ReturnValue"]);
            Assert.True(rows[^1].TryGetValue("Nothing", out var nothing));
            Assert.Null(nothing);
            rows.Add(await client.InvokeAsync(path, "Set", [("Priority", DayOfWeek.Monday), ("Names", null)]));
            Assert.Equal("one 1 False 0  []", rows[^1]["Result"]);
            foreach (var (name, value) in new (string, object)[] { ("Priority", -1), ("Priority", "x"), ("When", 5), ("Nope", "x") })
            {
                await Assert.ThrowsAnyAsync<ArgumentException>(() => client.InvokeAsync(path, "Set", [(name, value)]));
            }

            await Assert.ThrowsAsync<ArgumentException>(() => client.InvokeAsync(path, "Nope"));

            const string Process = "root\\cimv2:Win32_Process.Handle='1001'";
            var links = await client.ReferencesAsync(Process, new() { ResultClass = "Test_Link" }).ToListAsync();
            Assert.Equal("full", Assert.Single(links)["Id"]);
            rows.AddRange(links);
            var processes = await client.AssociatorsAsync("Test_Link.Id='full'").ToListAsync();
            rows.AddRange(processes);

            var error = await Assert.ThrowsAnyAsync<Exception>(() => client.CreateAsync("Test_Priority", [("Id", "one")]));
            Assert.Equal(CimStatus.AlreadyExists, WmiError.StatusOf(error));
            await client.UpdateAsync(path, [("Since", since.AddDays(1))]);
            rows.Add(await client.GetAsync(path));
            Assert.Equal(since.AddDays(1), rows[^1]["Since"]);
            await client.DeleteAsync(path);
            foreach (var call in new Func<Task>[]
            {
                () => client.GetAsync(path), () => client.DeleteAsync(path), () => client.UpdateAsync(path, [("Since", since)]),
            })
            {
                Assert.Equal(CimStatus.NotFound, WmiError.StatusOf(await Assert.ThrowsAnyAsync<Exception>(call)));
            }

            await Assert.ThrowsAsync<ArgumentException>(() => client.DeleteAsync("Test_Priority"));
            results.Add(rows);
        }

        AssertSame(results[1], results[0]);
    }

    /// <summary>
    /// What a query gave, even of some properties only, is enough to go on with: read it again, call a method on it, follow it
    /// to others, change it and delete it.
    /// </summary>
    [Fact]
    public async Task AnObjectGotEarlier()
    {
        var results = new List<List<WmiRow>>();
        foreach (var transport in new[] { WmiTransport.WinRm, WmiTransport.Dcom })
        {
            var repository = CreateRepository();
            await using var winRm = new TestServer(new WmiService(repository));
            await using var dcom = new DcomHost(repository);
            var options = transport == WmiTransport.WinRm
                ? winRm.Client()
                : winRm.Client() with { Connector = new Failing(new SocketException((int)SocketError.ConnectionRefused)) };
            await using var client = await WmiQueryClient.ConnectAsync(options, dcom.Client with { Namespace = "root\\cimv2\\security" });

            const string Query = "SELECT Name FROM Win32_Process WHERE Handle = '1001'";
            var rows = await client.QueryAsync(Query, "root/cimv2").ToListAsync();
            var process = Assert.Single(rows);
            var server = transport == WmiTransport.WinRm ? options.ServerName : dcom.Client.ServerName;
            Assert.Equal((server, "root\\cimv2"), (process.ServerName, process.Namespace));
            Assert.Equal("root\\cimv2:Win32_Process.Handle=\"1001\"", process.Path);
            Assert.Equal(["Handle", "Name"], process.Keys.Order(StringComparer.Ordinal));

            var whole = await client.GetAsync(process);
            Assert.Equal(process.Path, whole.Path);
            Assert.True(whole.Count > process.Count);
            var output = await client.InvokeAsync(process, "GetOwner");
            Assert.Equal(("owner-of-p1.exe", null), (output["User"], output.Path));
            await Assert.ThrowsAsync<ArgumentException>(() => client.GetAsync(output));
            rows.AddRange([whole, output]);

            var member = Assert.Single(
                await client.ReferencesAsync(process, new() { ResultClass = "Test_Member" }).ToListAsync());
            Assert.Equal(
                "root\\cimv2:Test_Member.Part=\"Win32_Process.Handle=\\\"1002\\\"\",Whole=\"Win32_Process.Handle=\\\"1001\\\"\"",
                member.Path);
            AssertSame(member, await client.GetAsync(member));
            Assert.Equal("root\\cimv2:Win32_Process.Handle=\"1002\"", member.GetReference("Part"));
            var part = await client.GetAsync(member.GetReference("Part")!);
            var associated = await client.AssociatorsAsync(process, new() { AssociationClass = "Test_Member" }).ToListAsync();
            AssertSame([part], associated);

            await client.UpdateAsync(member, [("Note", "changed")]);
            var changed = await client.GetAsync(member);
            Assert.Equal("changed", changed["Note"]);
            await client.DeleteAsync(member);
            var error = await Assert.ThrowsAnyAsync<Exception>(() => client.GetAsync(member));
            Assert.Equal(CimStatus.NotFound, WmiError.StatusOf(error));

            // A row does for a reference, as its path.
            var path = await client.CreateAsync("root\\cimv2:Test_Member", [("Whole", process), ("Part", process.Path)]);
            var created = await client.GetAsync(path);
            Assert.Equal((process.Path, process.Path), (created.GetReference("Whole"), created.GetReference("Part")));

            var only = Assert.Single(await client.QueryAsync("SELECT Size FROM Test_Only", "root\\cimv2").ToListAsync());
            Assert.Equal("root\\cimv2:Test_Only=@", only.Path);
            rows.AddRange([part, member, changed, created, await client.GetAsync(only)]);
            results.Add(rows);
        }

        AssertSame(results[1], results[0]);
    }

    [Theory]
    [InlineData("A=@", @"root\cimv2:A=@")]
    [InlineData(@"\\HOST\ROOT\CIMV2:A.L=2,K=""v""", @"root\cimv2:A.K=""v"",L=""2""")]
    [InlineData(@"root/other:A=""v""", @"root\other:A=""v""")]
    [InlineData(@"A.K=""C:\\a.b=c""", @"root\cimv2:A.K=""C:\\a.b=c""")]
    [InlineData(@"A.Ref=""\\\\HOST\\root\\cimv2:B.K=1""", @"root\cimv2:A.Ref=""B.K=\""1\""""")]
    [InlineData(@"A.Ref=""\\\\HOST\\root\\other:B.K=1""", @"root\cimv2:A.Ref=""root\\other:B.K=\""1\""""")]
    [InlineData("A.K", null)]
    public void PathsOfObjects(string path, string? expected) =>
        Assert.Equal(expected, WmiRow.ObjectPath(path, "root\\cimv2", key => key == "Ref"));

    [Fact]
    public async Task ARefusedPasswordIsNotTriedAgain()
    {
        await using var winRm = new TestServer(new WmiService(TestRepository.CreateSmall()));
        await using var dcom = new DcomHost();
        var wrong = winRm.Client(password: "wrong");
        var error = await Assert.ThrowsAsync<WinRmException>(() => WmiQueryClient.ConnectAsync(wrong, dcom.Client));
        Assert.Equal(WinRmError.AuthenticationFailed, error.Error);
        await using var client = await WmiQueryClient.ConnectAsync(wrong, dcom.Client, e => e is WinRmException);
        Assert.Equal(WmiTransport.Dcom, client.Transport);
    }

    [Fact]
    public async Task TheFailureOfDcomIsThrown()
    {
        await using var dcom = new DcomHost();
        var winRm = new WinRmOptions
        {
            ServerName = "testserver",
            Credential = DcomHost.Account,
            Connector = new Failing(new SocketException((int)SocketError.HostUnreachable)),
        };
        await Assert.ThrowsAsync<SecurityContextException>(() => WmiQueryClient.ConnectAsync(
            winRm, dcom.Client with { Credential = new NetworkCredential("alice", "wrong", "TEST") }));
    }

    [Theory]
    [InlineData(WinRmError.AuthenticationFailed, 401, false)]
    [InlineData(WinRmError.HttpStatus, 403, false)]
    [InlineData(WinRmError.HttpStatus, 404, true)]
    [InlineData(WinRmError.HttpStatus, 407, false)]
    [InlineData(WinRmError.Protocol, null, true)]
    [InlineData(WinRmError.AuthenticationNotOffered, null, true)]
    [InlineData(WinRmError.NotEncrypted, null, false)]
    public void Unavailable(WinRmError error, int? status, bool expected) =>
        Assert.Equal(expected, WmiQueryClient.IsUnavailable(new WinRmException(error, "", status)));

    [Fact]
    public void UnavailableConnections()
    {
        Assert.True(WmiQueryClient.IsUnavailable(new TimeoutException()));
        Assert.True(WmiQueryClient.IsUnavailable(new IOException()));
        Assert.False(WmiQueryClient.IsUnavailable(new System.Security.Authentication.AuthenticationException()));
        Assert.False(WmiQueryClient.IsUnavailable(new OperationCanceledException()));
    }

    /// <summary>Against Windows: what each transport leaves out or writes its own way.</summary>
    [SkippableTheory]
    [InlineData("SELECT * FROM Win32_BIOS")]
    [InlineData("SELECT * FROM Win32_ComputerSystem")]
    [InlineData("SELECT * FROM Win32_Processor", "LoadPercentage")]
    [InlineData("SELECT * FROM Win32_LogicalDisk", "FreeSpace")]
    [InlineData("SELECT * FROM Win32_NetworkAdapterConfiguration")]
    [InlineData("SELECT * FROM Win32_VideoController")]
    [InlineData("SELECT * FROM Win32_PhysicalMemory")]
    [InlineData("SELECT * FROM Win32_Printer")]
    [InlineData("SELECT * FROM Win32_Share")]
    [InlineData("SELECT * FROM Win32_Group WHERE LocalAccount = 'True'")]
    [InlineData("SELECT * FROM Win32_QuickFixEngineering")]
    [InlineData("SELECT * FROM Win32_LogicalDiskToPartition")]
    [InlineData("SELECT EndingAddress FROM Win32_LogicalDiskToPartition")]
    [InlineData("SELECT Started FROM CIM_Service WHERE Name = 'LanmanWorkstation'")]
    [InlineData("SELECT CSName, Version FROM Win32_OperatingSystem")]
    [InlineData("SELECT * FROM Win32_WMISetting")]
    [InlineData("SELECT Name FROM Win32_Volume")]
    [InlineData("SELECT PartComponent FROM Win32_SystemServices")]
    [InlineData("SELECT Caption, InstallDate, MUILanguages FROM Win32_OperatingSystem")]
    [InlineData("SELECT Name, State, DelayedAutoStart FROM Win32_Service WHERE StartMode = 'Auto'")]
    [InlineData("ASSOCIATORS OF {Win32_DiskPartition.DeviceID='Disk #0, Partition #0'} WHERE ResultClass = Win32_DiskDrive")]
    public async Task WindowsGivesTheSameRows(string query, params string[] changing)
    {
        var (first, second) = await ConnectToWindowsAsync();
        await using (first)
        await using (second)
        {
            await SameRowsAsync(first, second, query, Namespace, changing);
        }
    }

    /// <summary>The rows of a query, which are the same over both transports but for the values of <paramref name="changing"/>.</summary>
    private static async Task<List<WmiRow>> SameRowsAsync(
        WmiQueryClient first, WmiQueryClient second, string query, string ns, params string[] changing)
    {
        // Some providers give another order each time.
        List<WmiRow> expected = [.. (await second.QueryAsync(query, ns).ToListAsync()).OrderBy(r => r.Path, StringComparer.Ordinal)];
        List<WmiRow> actual = [.. (await first.QueryAsync(query, ns).ToListAsync()).OrderBy(r => r.Path, StringComparer.Ordinal)];
        AssertSame(expected, actual, changing);
        foreach (var row in actual.Where(r => r.Path is not null).Take(2))
        {
            Assert.Equal(row.Path, (await first.GetAsync(row)).Path);
            Assert.Equal(row.Path, (await second.GetAsync(row)).Path);
        }

        return actual;
    }

    /// <summary>Against Windows: one object, a method, associations, and an environment variable made, changed and deleted.</summary>
    [SkippableFact]
    public async Task WindowsDoesTheSame()
    {
        var (first, second) = await ConnectToWindowsAsync();
        await using (first)
        await using (second)
        {
            var results = new List<List<WmiRow>>();
            foreach (var client in new[] { first, second })
            {
                const string Service = "Win32_Service.Name=\"LanmanWorkstation\"";
                var rows = new List<WmiRow> { await client.GetAsync(Service) };
                Assert.Equal("Win32_Service", rows[0].ClassName);
                rows.AddRange(await client.AssociatorsAsync(Service, new() { ResultClass = "Win32_ComputerSystem" }).ToListAsync());
                rows.AddRange(await client.ReferencesAsync(Service, new() { ResultClass = "Win32_SystemServices" }).ToListAsync());
                Assert.Equal(3, rows.Count);
                rows.Add(await client.InvokeAsync("StdRegProv", "GetStringValue", [
                    ("hDefKey", 0x8000_0002L),
                    ("sSubKeyName", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
                    ("sValueName", "SystemRoot")]));
                Assert.Equal(@"C:\Windows", rows[^1].GetString("sValue"), ignoreCase: true);

                var name = $"IRONWMI_TEST_{Guid.NewGuid():N}";
                var path = await client.CreateAsync(
                    "Win32_Environment", [("Name", name), ("UserName", "<SYSTEM>"), ("VariableValue", "one")]);
                try
                {
                    Assert.Equal("one", (await client.GetAsync(path))["VariableValue"]);
                    await client.UpdateAsync(path, [("VariableValue", "two")]);
                    Assert.Equal("two", (await client.GetAsync(path))["VariableValue"]);
                }
                finally
                {
                    await client.DeleteAsync(path);
                }

                var error = await Assert.ThrowsAnyAsync<Exception>(() => client.GetAsync(path));
                Assert.Equal(CimStatus.NotFound, WmiError.StatusOf(error));
                results.Add(rows);
            }

            AssertSame(results[1], results[0]);
        }
    }

    /// <summary>
    /// Against Windows: an association, whose keys are references, made by each transport in a throwaway namespace; got, changed,
    /// followed and deleted by its path.
    /// </summary>
    [SkippableFact]
    public async Task WindowsFollowsAssociations()
    {
        var (first, second) = await ConnectToWindowsAsync();
        await using (first)
        await using (second)
        {
            var name = $"IronWmiTestLinks{Environment.ProcessId}";
            var ns = await second.CreateAsync("root:__NAMESPACE", [("Name", name)]);
            try
            {
                await DefineLinksAsync($"root\\{name}");
                foreach (var thing in new[] { "w", "a \"quoted\" \\ name" })
                {
                    await second.CreateAsync($"root\\{name}:IronWmi_Thing", [("Name", thing)]);
                }

                async Task<WmiRow> OneAsync(string query)
                {
                    var row = Assert.Single(await first.QueryAsync(query, $"root\\{name}").ToListAsync());
                    AssertSame(Assert.Single(await second.QueryAsync(query, $"root\\{name}").ToListAsync()), row);
                    return row;
                }

                var whole = await OneAsync("SELECT Count FROM IronWmi_Thing WHERE Name = 'w'");
                var part = await OneAsync("SELECT Count FROM IronWmi_Thing WHERE Name LIKE 'a %'");
                foreach (var client in new[] { first, second })
                {
                    var path = await client.CreateAsync($"root\\{name}:IronWmi_Link", [("Whole", whole), ("Part", part)]);
                    await client.UpdateAsync(path, [("Spare", whole)]);
                    var link = await second.GetAsync(path);
                    AssertSame(link, await first.GetAsync(path));
                    Assert.Equal(path, link.Path);
                    Assert.Equal(
                        (whole.Path, part.Path, whole.Path),
                        (link.GetReference("Whole"), link.GetReference("Part"), link.GetReference("Spare")));
                    AssertSame(link, await OneAsync("SELECT * FROM IronWmi_Link"));
                    Assert.Equal(path, (await OneAsync("SELECT Spare FROM IronWmi_Link")).Path);
                    var filter = new AssociationFilter { AssociationClass = "IronWmi_Link", ResultRole = "Part" };
                    foreach (var other in new[] { first, second })
                    {
                        Assert.Equal(part.Path, Assert.Single(await other.AssociatorsAsync(whole, filter).ToListAsync()).Path);
                    }

                    await client.DeleteAsync(link);
                    var error = await Assert.ThrowsAnyAsync<Exception>(() => first.GetAsync(link));
                    Assert.Equal(CimStatus.NotFound, WmiError.StatusOf(error));
                }
            }
            finally
            {
                await second.DeleteAsync(ns);
            }
        }
    }

    /// <summary>As the MOF compiler makes them: WinRM finds no key without these qualifiers.</summary>
    private static Property Declare(string name, CimBaseType type, string cimType, ushort order, bool isKey)
    {
        const QualifierFlavor ToAll = QualifierFlavor.PropagateToInstance | QualifierFlavor.PropagateToDerivedClass;
        var property = new Property(name, type, order, 0);
        property.Qualifiers.Add(new Qualifier("CIMTYPE", ToAll, CimBaseType.String, new CimValue.String(cimType)));
        if (isKey)
        {
            property.Qualifiers.Add(Qualifier.Flag("key", ToAll | QualifierFlavor.NotOverridable));
        }

        return property;
    }

    private static ClassType Define(string name, List<Property> properties, params List<Qualifier> qualifiers)
    {
        var part = new ClassPart { Name = name, Properties = properties, Qualifiers = qualifiers };
        part.SortProperties();
        return new ClassType { Current = new ClassAndMethods { Class = part } };
    }

    private static async Task DefineLinksAsync(string ns)
    {
        await using var client = await WmiClient.ConnectAsync(LabOptions() with { Namespace = ns });
        await client.PutClassAsync(Define(
            "IronWmi_Thing",
            [Declare("Name", CimBaseType.String, "string", 0, true), Declare("Count", CimBaseType.Uint32, "uint32", 1, false)]));
        await client.PutClassAsync(Define(
            "IronWmi_Link",
            [
                Declare("Whole", CimBaseType.Reference, "ref:IronWmi_Thing", 0, true),
                Declare("Part", CimBaseType.Reference, "ref:IronWmi_Thing", 1, true),
                Declare("Spare", CimBaseType.Reference, "ref:IronWmi_Thing", 2, false),
            ],
            Qualifier.Flag("Association", default)));
    }

    private static WmiClientOptions LabOptions()
    {
        static string Variable(string name)
        {
            var value = Environment.GetEnvironmentVariable(name);
            Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
            return value!;
        }

        var server = Variable("IRONWMI_TEST_SERVER");
        var user = Variable("IRONWMI_TEST_USER").Split('\\');
        var credential = new NetworkCredential(user[^1], Variable("IRONWMI_TEST_PASSWORD"), user.Length > 1 ? user[0] : "");
        return new WmiClientOptions { ServerName = server, Credential = credential };
    }

    internal static async Task<(WmiQueryClient WinRm, WmiQueryClient Dcom)> ConnectToWindowsAsync(string? server = null)
    {
        var dcom = LabOptions();
        dcom = dcom with { ServerName = server ?? dcom.ServerName };
        var winRm = new WinRmOptions { ServerName = dcom.ServerName, Credential = dcom.Credential };
        var first = await WmiQueryClient.ConnectAsync(winRm, dcom);
        var second = await WmiQueryClient.ConnectAsync(winRm with { Connector = new Failing(new IOException()) }, dcom);
        Assert.Equal((WmiTransport.WinRm, WmiTransport.Dcom), (first.Transport, second.Transport));
        return (first, second);
    }

    internal sealed class Failing(Exception error) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
            throw error;
    }
}
