using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.SqlServer.Tests;

/// <summary>Over WinRM and DCOM, against the test server of WMI with the classes of SQL Server.</summary>
public class ManagedComputerTests
{
    public const string Thumbprint = "ABABABABABABABABABABABABABABABABABABABAB";

    private static async Task<SqlServerException> FailsAsync(SqlServerError error, Func<Task> work)
    {
        var exception = await Assert.ThrowsAsync<SqlServerException>(work);
        Assert.Equal(error, exception.Error);
        return exception;
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ServicesAndTheirProperties(WmiTransport transport)
    {
        await using var host = new SqlServerHost(transport);
        await using var computer = await host.ConnectAsync();
        Assert.Equal((transport, 16), (computer.Transport, computer.Version));
        var services = await computer.GetServicesAsync();
        Assert.Equal(["MSSQLSERVER", "TWO", null], services.Select(s => s.InstanceName));

        var service = await computer.GetServiceAsync("MSSQL$TWO");
        Assert.Equal((SqlServiceType.SqlServer, SqlServiceState.Stopped), (service.Type, service.State));
        Assert.Equal((SqlStartMode.Manual, true), (service.StartMode, service.AcceptsStop));
        Assert.Equal(@"NT Service\MSSQL$TWO", service.Account);
        Assert.Empty(service.Dependencies);
        await FailsAsync(SqlServerError.NotFound, () => computer.GetServiceAsync("no"));

        var properties = await computer.GetAdvancedPropertiesAsync(service);
        Assert.Equal(6, properties.Count);
        Assert.Equal(("16.0.1000.6", false), (properties.GetString("version"), properties.GetFlag("CLUSTERED")));
        Assert.Null(properties["VSNAME"]!.Value);
        Assert.Equal(2_702_571_241, properties["SKU"]!.Value);

        await computer.SetStartupParametersAsync(service, "-dA;-lB;-T1118");
        await computer.SetAdvancedPropertyAsync(properties["ERRORREPORTING"]!, false);
        await Assert.ThrowsAsync<ArgumentException>(
            () => computer.SetAdvancedPropertyAsync(properties["ERRORREPORTING"]!, "no"));
        await Assert.ThrowsAsync<ArgumentException>(() => computer.SetAdvancedPropertyAsync(properties["VERSION"]!, "17"));
        Assert.Equal(
            [
                "SqlServiceAdvancedProperty.SetStringValue{PropertyIndex=4,PropertyName=STARTUPPARAMETERS,"
                + "ServiceName=MSSQL$TWO,SqlServiceType=1}(StrValue=-dA;-lB;-T1118)",
                "SqlServiceAdvancedProperty.SetNumericalValue{PropertyIndex=5,PropertyName=ERRORREPORTING,"
                + "ServiceName=MSSQL$TWO,SqlServiceType=1}(NumValue=0)",
            ],
            host.TakeCalls());
        await FailsAsync(
            SqlServerError.NotFound, async () => await computer.SetStartupParametersAsync(services[2], "-T1118"));
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ServicesAreChanged(WmiTransport transport)
    {
        await using var host = new SqlServerHost(transport);
        await using var computer = await host.ConnectAsync();
        var service = await computer.GetServiceAsync("MSSQL$TWO");
        await computer.StartServiceAsync(service);
        await computer.StopServiceAsync(service);
        await computer.PauseServiceAsync(service);
        await computer.ResumeServiceAsync(service);
        await computer.SetStartModeAsync(service, SqlStartMode.Automatic);
        await computer.SetServiceAccountAsync(service, @"D\sql", "p<w>&\"d");
        await computer.SetServicePasswordAsync(service, "old", "new");
        const string Target = "{SQLServiceType=1,ServiceName=MSSQL$TWO}";
        Assert.Equal(
            [
                $"SqlService.StartService{Target}()",
                $"SqlService.StopService{Target}()",
                $"SqlService.PauseService{Target}()",
                $"SqlService.ResumeService{Target}()",
                $"SqlService.SetStartMode{Target}(StartMode=2)",
                $@"SqlService.SetServiceAccount{Target}(ServiceStartName=D\sql,ServiceStartPassword=p<w>&""d)",
                $"SqlService.SetServiceAccountPassword{Target}(AccountNewPassword=new,AccountOldPassword=old)",
            ],
            host.TakeCalls());
        await Assert.ThrowsAsync<ArgumentException>(() => computer.SetServiceAccountAsync(service, "", "x"));

        host.ReturnCode = 22;
        var error = await FailsAsync(
            SqlServerError.Method, () => computer.SetServiceAccountAsync(service, "nobody", "secret"));
        Assert.Equal((22u, "SqlService.SetServiceAccount"), (error.Code, error.Method));
        Assert.Equal(
            "SqlService.SetServiceAccount returned 22: the account is invalid or may not run the service", error.Message);

        await computer.WaitForStateAsync("MSSQL$TWO", SqlServiceState.Stopped, TimeSpan.Zero);
        await Assert.ThrowsAsync<TimeoutException>(
            () => computer.WaitForStateAsync("MSSQL$TWO", SqlServiceState.Running, TimeSpan.Zero));
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task InstancesAndTheirProtocols(WmiTransport transport)
    {
        await using var host = new SqlServerHost(transport);
        await using var computer = await host.ConnectAsync();
        Assert.Equal(["MSSQLSERVER", "TWO"], (await computer.GetInstancesAsync()).Select(i => i.Name));
        var instance = await computer.GetInstanceAsync("TWO");
        await FailsAsync(SqlServerError.NotFound, () => computer.GetInstanceAsync("no"));

        Assert.Equal([("Sm", true), ("Np", false), ("Tcp", true)], instance.Protocols.Select(p => (p.Name, p.IsEnabled)));
        var tcp = instance.Protocol("tcp")!;
        Assert.Equal((2, 2), (tcp.Properties.Count, tcp.IPAddresses.Count));
        var (first, all) = (tcp.IPAddresses[0], tcp.IPAddress("ipall")!);
        Assert.Equal((true, null), (first.IsEnabled, all.IsEnabled));
        Assert.Equal(("10.0.0.1", null), (first.Address, first.TcpPort));
        Assert.Equal((null, "1433", null), (all.Address, all.TcpPort, all.TcpDynamicPorts));
        Assert.Equal((true, 30_000u), (tcp.Property("ListenOnAllIPs")!.Value, tcp.Property("KeepAlive")!.Value));

        await computer.SetProtocolEnabledAsync("TWO", "Np", true);
        await computer.SetProtocolEnabledAsync("TWO", "Np", false);
        await computer.SetIPAddressEnabledAsync("TWO", "IP1", false);
        await computer.SetProtocolPropertyAsync(tcp.Property("ListenOnAllIPs")!, false);
        await computer.SetProtocolPropertyAsync(tcp.Property("KeepAlive")!, 60_000);
        await computer.SetProtocolPropertyAsync(all.Property("TcpPort")!, "");
        await Assert.ThrowsAsync<ArgumentException>(() => computer.SetProtocolPropertyAsync(all.Property("TcpPort")!, 1433));
        await Assert.ThrowsAsync<ArgumentException>(
            () => computer.SetProtocolPropertyAsync(tcp.Property("KeepAlive")!, -1));
        Assert.Equal(
            [
                "ServerNetworkProtocol.SetEnable{InstanceName=TWO,ProtocolName=Np}()",
                "ServerNetworkProtocol.SetDisable{InstanceName=TWO,ProtocolName=Np}()",
                "ServerNetworkProtocolIPAddress.SetDisable{InstanceName=TWO,IpAddressName=IP1,ProtocolName=Tcp}()",
                "ServerNetworkProtocolProperty.SetFlag{IPAddressName=,InstanceName=TWO,PropertyName=ListenOnAllIPs,"
                + "PropertyType=0,ProtocolName=Tcp}(BoolValue=false)",
                "ServerNetworkProtocolProperty.SetNumericalValue{IPAddressName=,InstanceName=TWO,"
                + "PropertyName=KeepAlive,PropertyType=1,ProtocolName=Tcp}(NumValue=60000)",
                "ServerNetworkProtocolProperty.SetStringValue{IPAddressName=IPAll,InstanceName=TWO,"
                + "PropertyName=TcpPort,PropertyType=1,ProtocolName=Tcp}(StrValue=)",
            ],
            host.TakeCalls());
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task CertificateHadrAndFilestream(WmiTransport transport)
    {
        await using var host = new SqlServerHost(transport);
        await using var computer = await host.ConnectAsync();
        Assert.Equal(Thumbprint, await computer.GetCertificateAsync("TWO"));
        await computer.SetCertificateAsync("TWO", Thumbprint);
        await computer.RemoveCertificateAsync("TWO");
        await Assert.ThrowsAsync<ArgumentException>(() => computer.SetCertificateAsync("TWO", "AB CD"));

        var hadr = await computer.GetHadrAsync("MSSQLSERVER");
        Assert.Equal((false, true, "wsfc"), (hadr!.IsEnabled, hadr.CanChange, hadr.ClusterName));
        Assert.Null(await computer.GetHadrAsync("TWO"));
        await computer.SetHadrAsync("MSSQLSERVER", true);
        await computer.SetHadrAsync("MSSQLSERVER", false);
        await FailsAsync(SqlServerError.NotFound, () => computer.SetHadrAsync("TWO", true));

        var filestream = await computer.GetFilestreamAsync("TWO");
        Assert.Equal((SqlFilestreamLevel.LocalFiles, "FILES"), (filestream.Level, filestream.ShareName));
        Assert.False(await computer.SetFilestreamAsync("TWO", SqlFilestreamLevel.RemoteFiles, "NEW"));
        const string Hadr = "HADRServiceSettings.ChangeHADRService{CanSetHADRService=true,InstanceName=MSSQLSERVER}";
        Assert.Equal(
            [
                "ServerSettings.GetCurrentCertificate{InstanceName=TWO}()",
                $"ServerSettings.SetCurrentCertificate{{InstanceName=TWO}}(SHA={Thumbprint})",
                "ServerSettings.RemoveCertificate{InstanceName=TWO}()",
                $"{Hadr}(HADRServiceEnabled=1)",
                $"{Hadr}(HADRServiceEnabled=0)",
                "FilestreamSettings.EnableFilestream{InstanceName=TWO}(AccessLevel=3,ShareName=NEW)",
            ],
            host.TakeCalls());

        host.ReturnCode = 0x8007_0BC3;
        Assert.True(await computer.SetFilestreamAsync("TWO", SqlFilestreamLevel.RemoteFiles, "NEW"));
        host.ReturnCode = 0x8004_100C;
        var error = await FailsAsync(
            SqlServerError.Method, () => computer.SetFilestreamAsync("TWO", SqlFilestreamLevel.RemoteFiles, "NEW"));
        Assert.Equal("FilestreamSettings.EnableFilestream returned 0x8004100C", error.Message);
        Assert.Equal(unchecked((int)0x8004_100C), WmiError.HResultOf(error));
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ClientProtocolsAndAliases(WmiTransport transport)
    {
        await using var host = new SqlServerHost(transport);
        await using var computer = await host.ConnectAsync();
        var protocols = await computer.GetClientProtocolsAsync();
        Assert.Equal([("sm", 1u, true), ("tcp", 2u, true), ("np", 0u, false)], protocols.Select(p => (p.Name, p.Order, p.IsEnabled)));
        var port = protocols[1].Property("Default Port")!;
        Assert.Equal((1433u, null), (port.Value, port.InstanceName));
        await computer.SetProtocolPropertyAsync(port, 1434);
        await computer.SetClientProtocolEnabledAsync("np", true);
        await computer.SetClientProtocolOrderAsync("np", 1);
        Assert.Equal(
            [
                "ClientNetworkProtocolProperty.SetNumericalValue{PropertyIdx=3,PropertyType=1,ProtocolName=tcp}"
                + "(NumValue=1434)",
                "ClientNetworkProtocol.SetEnable{ProtocolName=np}()",
                "ClientNetworkProtocol.SetOrderValue{ProtocolName=np}(OrderValue=1)",
            ],
            host.TakeCalls());

        var old = Assert.Single(await computer.GetAliasesAsync());
        Assert.Equal(new SqlServerAlias(@"it's\old", "db", "tcp", "1433"), old);
        var alias = new SqlServerAlias("new \"one\"", "db2", "np", @"\\db2\pipe\sql\query");
        await computer.CreateAliasAsync(alias);
        await FailsAsync(SqlServerError.AlreadyExists, () => computer.CreateAliasAsync(alias));
        Assert.Equal([old, alias], await computer.GetAliasesAsync());
        await computer.DeleteAliasAsync(old.Name);
        Assert.Equal([alias], await computer.GetAliasesAsync());
        await FailsAsync(SqlServerError.NotFound, () => computer.DeleteAliasAsync("no"));
    }

    /// <summary>A server with WMI but without SQL Server, or with what an uninstalled one left.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AServerWithoutSqlServer(bool isLeft)
    {
        Repository Create()
        {
            var repository = new Repository();
            repository.Add(@"root\cimv2", Instance.New("Other", ""));
            if (isLeft)
            {
                const string Name = "ComputerManagement15";
                repository.AddClass(SqlServerHost.Root, SqlServerHost.NamespaceClass);
                repository.Add(SqlServerHost.Root, Instance.New("__NAMESPACE", "").With("Name", Value.Text(Name)));
                repository.Add($@"{SqlServerHost.Root}\{Name}", Instance.New("Other", ""));
            }

            return repository;
        }

        await using var winRm = new TestServer(new WmiService(Create()));
        await using var dcom = new DcomHost(Create());
        await FailsAsync(SqlServerError.NotInstalled, () => ManagedComputer.ConnectAsync(winRm.Client()));
        await FailsAsync(SqlServerError.NotInstalled, () => ManagedComputer.ConnectAsync(dcom.Client));
        await FailsAsync(SqlServerError.NotInstalled, () => ManagedComputer.ConnectAsync(winRm.Client(), dcom.Client));
    }

    [Fact]
    public async Task DcomStandsInForWinRm()
    {
        await using var winRm = new SqlServerHost(WmiTransport.WinRm);
        await using var dcom = new SqlServerHost(WmiTransport.Dcom);
        await using var first = await ManagedComputer.ConnectAsync(winRm.WinRm.Client(), dcom.Dcom.Client);
        Assert.Equal(WmiTransport.WinRm, first.Transport);
        var unreachable = winRm.WinRm.Client() with { Connector = new Unreachable() };
        await using var second = await ManagedComputer.ConnectAsync(unreachable, dcom.Dcom.Client);
        Assert.Equal(WmiTransport.Dcom, second.Transport);

        // Not after a refused password.
        var wrong = winRm.WinRm.Client(password: "wrong");
        await Assert.ThrowsAsync<WinRmException>(() => ManagedComputer.ConnectAsync(wrong, dcom.Dcom.Client));
    }

    /// <summary>The connection over DCOM starts on another thread, which does not act as the user of the caller.</summary>
    [SkippableFact]
    [SupportedOSPlatform("windows")]
    public async Task DcomIsOfTheUserWhoConnects()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        await using var host = new SqlServerHost(WmiTransport.WinRm);
        var winRm = host.WinRm.Client() with { Connector = new Unreachable() };
        var users = new Users();
        var dcom = new WmiClientOptions { ServerName = "server", UseCurrentUser = true, Connector = users };

        // The runtime loads what it needs as the user of the thread: let it do so before.
        await Assert.ThrowsAnyAsync<IOException>(() => ManagedComputer.ConnectAsync(winRm, dcom));
        await Assert.ThrowsAnyAsync<IOException>(() => WindowsUser.RunAsync(
            WindowsUserKind.Identified, flows: false, () => ManagedComputer.ConnectAsync(winRm, dcom)));
        Assert.Equal([TokenImpersonationLevel.None, TokenImpersonationLevel.Identification], users.Levels);
    }

    private sealed class Unreachable : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(50), cancellationToken);
            throw new IOException("unreachable");
        }
    }

    /// <summary>Remembers who connects.</summary>
    [SupportedOSPlatform("windows")]
    private sealed class Users : IStreamConnector
    {
        public List<TokenImpersonationLevel> Levels { get; } = [];

        public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
        {
            Levels.Add(WindowsUser.Current.Level);
            throw new IOException("unreachable");
        }
    }
}
