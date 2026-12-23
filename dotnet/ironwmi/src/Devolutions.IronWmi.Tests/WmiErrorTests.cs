using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests;

public class WmiErrorTests
{
    public static TheoryData<Exception, uint> Failures => new()
    {
        { new WmiException("Get", WbemStatus.NotFound), 0x8004_1002 },
        { RpcException.Fault("Get", 5), 0x8007_0005 },
        { RpcException.Fault("Get", 0x1C01_0003), 0x8007_06B5 },
        { RpcException.Fault("Get", 0x1C01_0009), 0x8007_06BE },
        { RpcException.Fault("Get", 0x8001_0108), 0x8001_0108 },
        { new RpcException(RpcError.EndpointNotFound, ""), 0x8007_06D9 },
        { new RpcException(RpcError.ConnectionClosed, ""), 0x8007_06BE },
        { new WsManFaultException(new Fault { WsManCode = 2150858778 }), 0x8033_801A },
        { new WsManFaultException(new Fault { WsManCode = 5 }), 0x8007_0005 },
        { new WsManFaultException(new Fault { Subcode = "w:AccessDenied" }), 0x8007_0005 },
        { new WinRmException(WinRmError.HttpStatus, "", 503), 0x8019_01F7 },
        { new WinRmException(WinRmError.AuthenticationFailed, ""), 0x8007_0005 },
        { new SecurityContextException(SecurityError.LogonDenied, "", 0x8009_030C), 0x8007_0005 },
        { new SecurityContextException(SecurityError.NoAuthority, ""), 0x8009_0311 },
        { new AuthenticationException(), 0x8009_0327 },
        { new SocketException((int)SocketError.HostNotFound), 0x8007_06BA },
        { new SocketException((int)SocketError.TimedOut), 0x8007_06BA },
        { new IOException("", new SocketException((int)SocketError.ConnectionReset)), 0x8007_06BE },
        { new TimeoutException(), 0x8007_05B4 },
        { new AggregateException(new WmiException("Get", WbemStatus.NotFound)), 0x8004_1002 },
        { new WireFormatException(""), 0x8007_000D },
        { new ArgumentException(), 0x8007_0057 },
    };

    [Theory]
    [MemberData(nameof(Failures))]
    public void Codes(Exception exception, uint code) => Assert.Equal(code, (uint)WmiError.HResultOf(exception));

    /// <summary>What Windows' own client gives, over DCOM and over WinRM.</summary>
    [Theory]
    [InlineData(0x8004_1010, CimStatus.InvalidClass)]
    [InlineData(0x8004_100E, CimStatus.InvalidNamespace)]
    [InlineData(0x8004_1017, CimStatus.InvalidQuery)]
    [InlineData(0x8004_1002, CimStatus.NotFound)]
    [InlineData(0x8004_1019, CimStatus.AlreadyExists)]
    [InlineData(0x8004_1024, CimStatus.Failed)]
    [InlineData(0x8007_0005, CimStatus.Failed)]
    public void Status(uint code, CimStatus status)
    {
        var error = new WmiException("Get", new WbemStatus(code));
        Assert.Equal(status, WmiError.StatusOf(error));
        Assert.Equal(status, WmiError.StatusOf(new AggregateException(error)));
        Assert.Equal($"HRESULT 0x{code:x8}", WmiError.MessageIdOf(error));
    }

    [Fact]
    public async Task AServerThatRefusesConnections()
    {
        // Bound, and not listening.
        using var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)socket.LocalEndPoint!).Port;
        await FailsAsync(WmiError.ServerUnavailable, () => WmiClient.ConnectAsync(Dcom(port)));
        await FailsAsync(WmiError.ServerUnavailable, () => QueryAsync(WinRm(port), "SELECT * FROM Win32_Process"));
    }

    [Fact]
    public async Task AServerThatDoesNotAnswer()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        await FailsAsync(
            WmiError.ServerUnavailable,
            () => WmiClient.ConnectAsync(Dcom(port) with { ConnectTimeout = TimeSpan.FromMilliseconds(200) }));
    }

    [Fact]
    public async Task RefusedByTheServer()
    {
        await using var dcom = new DcomHost();
        await FailsAsync(
            WmiError.AccessDenied,
            () => WmiClient.ConnectAsync(dcom.Client with { Credential = new("alice", "wrong", "TEST") }));
        await FailsAsync(
            unchecked((int)WbemStatus.InvalidNamespace.Value),
            () => WmiClient.ConnectAsync(dcom.Client with { Namespace = "root\\nope" }));

        await using var winRm = new TestServer(new WmiService(TestRepository.CreateSmall()));
        await FailsAsync(WmiError.AccessDenied, () => QueryAsync(winRm.Client(password: "wrong"), "SELECT * FROM Win32_Process"));
    }

    /// <summary>As Windows does, over WinRM: the code is in the instance.</summary>
    [Fact]
    public void AWmiErrorInAFault()
    {
        var error = Assert.Throws<WsManFaultException>(() => WmiFault(
            "<p:MSFT_WmiError xmlns:p=\"x\"><p:Message>No class.</p:Message><p:error_Code>2150858778</p:error_Code></p:MSFT_WmiError>"));
        Assert.Equal("No class.", error.Fault.Message);
        Assert.Equal(0x8033_801A, (uint)WmiError.HResultOf(error));
        Assert.Equal(CimStatus.Failed, WmiError.StatusOf(error));

        error = Assert.Throws<WsManFaultException>(() => WmiFault(
            "<p:MSFT_WmiError xmlns:p=\"x\"><p:CIMStatusCode>5</p:CIMStatusCode><p:MessageID>HRESULT 0x80338000</p:MessageID>"
            + "<p:error_Code>2150858752</p:error_Code></p:MSFT_WmiError>"));
        Assert.Equal(CimStatus.InvalidClass, WmiError.StatusOf(error));
        Assert.Equal("HRESULT 0x80338000", WmiError.MessageIdOf(error));

        // An instance that does not exist, or exists already.
        Assert.Equal(CimStatus.NotFound, WmiError.StatusOf(new WsManFaultException(new Fault { WsManCode = 0x8033_8000 })));
        Assert.Equal(CimStatus.AlreadyExists, WmiError.StatusOf(new WsManFaultException(new Fault { WsManCode = 0x8033_8033 })));
    }

    /// <summary>The server gives such an error as Windows does.</summary>
    [Fact]
    public async Task AWmiErrorOfTheServer()
    {
        var repository = TestRepository.CreateSmall();
        repository.OnMethod(TestRepository.Namespace, "Win32_Process", "Fail", _ => throw new WsManFaultException(new Fault
        {
            Code = "s:Receiver",
            Reason = "Not possible.",
            WsManCode = 0x8033_8102,
            CimError = new CimError(7, "HRESULT 0x80338102"),
        }));
        await using var server = new TestServer(new WmiService(repository));
        await using var client = new WinRmClient(server.Client());
        var error = await Assert.ThrowsAsync<WsManFaultException>(() => client.InvokeAsync("Win32_Process", null, "Fail"));
        Assert.Equal(CimStatus.NotSupported, WmiError.StatusOf(error));
        Assert.Equal("HRESULT 0x80338102", WmiError.MessageIdOf(error));
        Assert.Equal(0x8033_8102, (uint)WmiError.HResultOf(error));
    }

    private static void WmiFault(string detail) => WmiResponse.Instance(
        $"<s:Envelope xmlns:s=\"{Ns.Soap}\"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code>"
        + $"<s:Reason><s:Text>x</s:Text></s:Reason><s:Detail>{detail}</s:Detail></s:Fault></s:Body></s:Envelope>");

    private static WmiClientOptions Dcom(int port) => new()
    {
        ServerName = "127.0.0.1",
        ResolverPort = port,
        Credential = new("alice", "x"),
    };

    private static WinRmOptions WinRm(int port) => new()
    {
        ServerName = "127.0.0.1",
        Port = port,
        Credential = new("alice", "x"),
    };

    private static async Task QueryAsync(WinRmOptions options, string query)
    {
        await using var client = new WinRmClient(options);
        await foreach (var _ in client.QueryAsync(query))
        {
        }
    }

    private static async Task FailsAsync(int code, Func<Task> action) =>
        Assert.Equal((uint)code, (uint)WmiError.HResultOf(await Assert.ThrowsAnyAsync<Exception>(action)));
}
