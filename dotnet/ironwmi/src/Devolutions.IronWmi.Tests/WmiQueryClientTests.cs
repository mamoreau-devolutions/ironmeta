using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests;

public class WmiQueryClientTests
{
    private static readonly string[] Queries =
    [
        "SELECT * FROM Win32_Process",
        "SELECT Name, ProcessId FROM Win32_Process WHERE Handle = '1003'",
        "SELECT * FROM Test_Link",
        "SELECT Tags,Snapshot FROM Test_Link",
        "REFERENCES OF {Win32_Process.Handle='1001'}",
    ];

    private static Repository CreateRepository()
    {
        var repository = DcomHost.CreateRepository();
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
    }

    private static void AssertSame(IReadOnlyList<WmiRow> expected, IReadOnlyList<WmiRow> actual, params string[] except)
    {
        Assert.Equal(expected.Count, actual.Count);
        Assert.All(expected.Zip(actual), rows => AssertSame(rows.First, rows.Second, except));
    }

    private static void AssertSame(WmiRow expected, WmiRow actual, params string[] except)
    {
        Assert.Equal(expected.ClassName, actual.ClassName);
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
            Assert.Equal("Test_Priority.Id=\"one\"", path, ignoreCase: true);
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
    [InlineData("SELECT Caption, InstallDate, MUILanguages FROM Win32_OperatingSystem")]
    [InlineData("SELECT Name, State, DelayedAutoStart FROM Win32_Service WHERE StartMode = 'Auto'")]
    [InlineData("ASSOCIATORS OF {Win32_DiskPartition.DeviceID='Disk #0, Partition #0'} WHERE ResultClass = Win32_DiskDrive")]
    public async Task WindowsGivesTheSameRows(string query, params string[] changing)
    {
        var (first, second) = await ConnectToWindowsAsync();
        await using (first)
        await using (second)
        {
            AssertSame(await second.QueryAsync(query).ToListAsync(), await first.QueryAsync(query).ToListAsync(), changing);
        }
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

    private static async Task<(WmiQueryClient WinRm, WmiQueryClient Dcom)> ConnectToWindowsAsync()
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
        var winRm = new WinRmOptions { ServerName = server, Credential = credential };
        var dcom = new WmiClientOptions { ServerName = server, Credential = credential };
        var first = await WmiQueryClient.ConnectAsync(winRm, dcom);
        var second = await WmiQueryClient.ConnectAsync(winRm with { Connector = new Failing(new IOException()) }, dcom);
        Assert.Equal((WmiTransport.WinRm, WmiTransport.Dcom), (first.Transport, second.Transport));
        return (first, second);
    }

    private sealed class Failing(Exception error) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
            throw error;
    }
}
