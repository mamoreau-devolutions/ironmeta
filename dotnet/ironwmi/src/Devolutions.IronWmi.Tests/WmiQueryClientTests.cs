using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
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
        await using var first = await WmiQueryClient.ConnectAsync(winRm, dcom);
        await using var second = await WmiQueryClient.ConnectAsync(
            winRm with { Connector = new Failing(new IOException()) }, dcom);
        Assert.Equal((WmiTransport.WinRm, WmiTransport.Dcom), (first.Transport, second.Transport));
        AssertSame(await second.QueryAsync(query).ToListAsync(), await first.QueryAsync(query).ToListAsync(), changing);
    }

    private sealed class Failing(Exception error) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default) =>
            throw error;
    }
}
