using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Tests.Proxy;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Live;

/// <summary>
/// The client against Windows, with the variables of the Rust tests: <c>IRONWMI_WINRM_SERVER</c> (the full name),
/// <c>IRONWMI_WINRM_HTTPS_SERVER</c>, <c>IRONWMI_TEST_USER</c>, <c>IRONWMI_TEST_PASSWORD</c>, <c>IRONWMI_TEST_KDC</c>.
/// </summary>
public class WinRmLiveTests
{
    private static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    private static WinRmOptions Options(string server = "IRONWMI_WINRM_SERVER")
    {
        var account = Account(Variable("IRONWMI_TEST_USER"), Variable("IRONWMI_TEST_PASSWORD"));
        return new WinRmOptions { ServerName = Variable(server).Split(':')[0], Credential = account };
    }

    private static NetworkCredential Account(string user, string password) =>
        user.Split('\\', 2) is [var domain, var name]
            ? new NetworkCredential(name, password, domain)
            : new NetworkCredential(user, password);

    /// <summary>The codes that Windows' own client gives.</summary>
    [SkippableFact]
    public async Task ErrorCodes()
    {
        async Task FailsAsync(WinRmOptions options, string query, uint code, CimStatus status = CimStatus.Failed)
        {
            await using var client = new WinRmClient(options);
            var error = await Assert.ThrowsAnyAsync<Exception>(async () => await client.QueryAsync(query).ToListAsync());
            Assert.Equal(code, (uint)WmiError.HResultOf(error));
            Assert.Equal(status, WmiError.StatusOf(error));
            Assert.Equal($"HRESULT 0x{code:x8}", WmiError.MessageIdOf(error));
        }

        var options = Options();
        await FailsAsync(options, "SELECT * FROM Win32_Nope", 0x8033_801A, CimStatus.InvalidClass);
        await FailsAsync(options, "SELECT Nope FROM Win32_Service", 0x8033_801A, CimStatus.InvalidParameter);
        await FailsAsync(options, "SELEKT", 0x8033_801A);
        await FailsAsync(
            options with { Credential = new("ironwmi-nobody", "wrong", options.Credential!.Domain) },
            "SELECT * FROM Win32_Process",
            0x8007_0005);
    }

    private static async Task CheckAsync(WinRmOptions options, Action? whileConnected = null)
    {
        await using var client = new WinRmClient(options);
        var os = Assert.Single(await client.QueryTypedAsync("SELECT * FROM Win32_OperatingSystem").ToListAsync());
        Assert.IsType<CimValue.String>(os.Get("Caption"));
        Assert.IsType<CimValue.DateTime>(os.Get("LastBootUpTime"));
        Assert.IsType<CimValue.Uint32>(os.Get("NumberOfUsers"));
        whileConnected?.Invoke();
    }

    /// <summary>A process is started once, although the connection is lost before the answer: Windows has the answer.</summary>
    [SkippableFact]
    public async Task ALostAnswerIsAskedForAgain()
    {
        var options = Options();
        var network = new LossyNetwork(async token =>
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            await socket.ConnectAsync(options.ServerName, WinRmOptions.HttpPort, token);
            return new NetworkStream(socket, ownsSocket: true);
        });
        await using var client = new WinRmClient(options with { Connector = network, RobustConnections = true });
        var mark = $"ironwmi-{Guid.NewGuid():N}";
        var query = $"SELECT ProcessId FROM Win32_Process WHERE Name = 'cmd.exe' AND CommandLine LIKE '%{mark}%'";
        Assert.Empty(await client.QueryAsync(query).ToListAsync());
        network.Losses = 1;
        var output = await client.InvokeAsync(
            "Win32_Process",
            [],
            "Create",
            [("CommandLine", Value.Text($"cmd.exe /c ping -n 10 127.0.0.1 >nul & rem {mark} {new string('x', 2000)}"))]);
        Assert.Equal((0, 2), (network.Losses, network.Connections));
        Assert.Equal("0", output.Text("ReturnValue"));
        var process = Assert.Single(await client.QueryAsync(query).ToListAsync());
        Assert.Equal(output.Text("ProcessId"), process.Text("ProcessId"));
    }

    /// <summary>For <see cref="WithTheSspiOfWindows"/>, before any test makes a key: see <see cref="WindowsUser.LogOn"/>.</summary>
    [ModuleInitializer]
    internal static void Prepare()
    {
        if (OperatingSystem.IsWindows()
            && Environment.GetEnvironmentVariable("IRONWMI_TEST_USER") is { Length: > 0 } user
            && Environment.GetEnvironmentVariable("IRONWMI_TEST_PASSWORD") is { Length: > 0 } password)
        {
            WindowsUser.Prepare((Account(user, password), 0));
        }
    }

    /// <summary>The SSPI of Windows, with the account, or as a current user who has it for the network.</summary>
    [SkippableTheory]
    [InlineData(WinRmAuthentication.Ntlm, false, false)]
    [InlineData(WinRmAuthentication.Ntlm, false, true)]
    [InlineData(WinRmAuthentication.Ntlm, true, false)]
    [InlineData(WinRmAuthentication.Ntlm, true, true)]
    [InlineData(WinRmAuthentication.Kerberos, false, false)]
    [InlineData(WinRmAuthentication.Kerberos, false, true)]
    [InlineData(WinRmAuthentication.Kerberos, true, false)]
    [InlineData(WinRmAuthentication.Kerberos, true, true)]
    [InlineData(WinRmAuthentication.Negotiate, false, false)]
    [InlineData(WinRmAuthentication.Negotiate, false, true)]
    public async Task WithTheSspiOfWindows(WinRmAuthentication authentication, bool isTls, bool isCurrentUser)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");
        var options = Options(isTls ? "IRONWMI_WINRM_HTTPS_SERVER" : "IRONWMI_WINRM_SERVER") with
        {
            Authentication = authentication,
            Backend = SecurityBackend.System,
            UseTls = isTls,
            TlsOptions = new WinRmTlsOptions { TrustServerCertificate = true },
        };
        if (!isCurrentUser)
        {
            // Outside of the domain, Windows finds no KDC for its short name.
            var account = options.Credential!;
            var domain = options.ServerName.Split('.', 2)[^1];
            await CheckAsync(options with { Credential = new(account.UserName, account.Password, domain) });
            return;
        }

        await NetworkUser.RunAsync(
            options.Credential!, () => CheckAsync(options with { Credential = null, UseCurrentUser = true }));
    }

    [SkippableTheory]
    [InlineData(WinRmAuthentication.Ntlm)]
    [InlineData(WinRmAuthentication.Negotiate)]
    public async Task Http(WinRmAuthentication authentication) =>
        await CheckAsync(Options() with { Authentication = authentication });

    /// <summary>
    /// With <c>IRONWMI_WINRM_CREDSSP</c>, the full name of a server that allows it
    /// (<c>WSMan:\localhost\Service\Auth\CredSSP</c>).
    /// </summary>
    [SkippableTheory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task CredSsp(bool isKerberos, bool isTls)
    {
        var options = Options("IRONWMI_WINRM_CREDSSP");
        var factory = new RecordingFactory();
        await CheckAsync(options with
        {
            Authentication = WinRmAuthentication.CredSsp,
            SecurityContextFactory = factory,

            // An address is no name for Kerberos.
            ServerName = isKerberos
                ? options.ServerName
                : (await Dns.GetHostAddressesAsync(options.ServerName, AddressFamily.InterNetwork))[0].ToString(),
            KdcUrl = isKerberos ? new Uri(Variable("IRONWMI_TEST_KDC")) : null,
            UseTls = isTls,
            TlsOptions = new WinRmTlsOptions { TrustServerCertificate = true },
        },
        () => Assert.Equal(isKerberos ? "Kerberos" : "NTLM", factory.Package));
    }

    private sealed class RecordingFactory : ISecurityContextFactory
    {
        private ISecurityContext? _context;

        public string? Package => _context?.PackageName;

        public ISecurityContext CreateClient(ClientSecurityOptions options) =>
            _context = SspiSecurityContextFactory.Instance.CreateClient(options);

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    [SkippableTheory]
    [InlineData(WinRmAuthentication.Kerberos)]
    [InlineData(WinRmAuthentication.Negotiate)]
    public async Task Kerberos(WinRmAuthentication authentication) => await CheckAsync(Options() with
    {
        Authentication = authentication,
        KdcUrl = new Uri(Variable("IRONWMI_TEST_KDC")),
    });

    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Https(bool binding) => await CheckAsync(Options("IRONWMI_WINRM_HTTPS_SERVER") with
    {
        UseTls = true,
        ChannelBinding = binding,
        TlsOptions = new WinRmTlsOptions { TrustServerCertificate = true },
    });

    [SkippableFact]
    public async Task WrongPassword()
    {
        var options = Options();
        await using var client = new WinRmClient(options with
        {
            Credential = new NetworkCredential("ironwmi-nobody", "wrong", options.Credential!.Domain),
        });
        var error = await Assert.ThrowsAsync<WinRmException>(() => client.ConnectAsync());
        Assert.Equal(WinRmError.AuthenticationFailed, error.Error);
    }

    [SkippableFact]
    public async Task Services()
    {
        await using var client = new WinRmClient(Options()) { BatchSize = 20, MaxEnvelopeSize = 65536 };
        var services = await client.QueryTypedAsync("SELECT Name, StartName, State FROM Win32_Service").ToListAsync();
        Assert.True(services.Count > 50);
        Assert.Contains(services, s => Equals(s.Get("Name"), new CimValue.String("WinRM")));

        // An early stop releases the enumeration; the client goes on.
        await client.QueryAsync("SELECT * FROM Win32_Service").FirstAsync();
        var spooler = await client.GetAsync("Win32_Service", [("Name", "WinRM")]);
        Assert.Equal("Running", spooler.Text("State"));
        var output = await client.InvokeTypedAsync("Win32_Service", [("Name", "WinRM")], "InterrogateService");
        Assert.Equal("ReturnValue", output[0].Name);
    }

    [SkippableFact]
    public async Task EmbeddedInstancesAndEvents()
    {
        await using var client = new WinRmClient(Options());
        await using var events = await client.SubscribeAsync(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'PING.EXE'");
        var startup = Instance.New("Win32_ProcessStartup", WmiRequest.WmiResourceUri(client.Namespace, "Win32_ProcessStartup"))
            .With("ShowWindow", Value.Text("0"));
        var created = await client.InvokeAsync(
            "Win32_Process",
            null,
            "Create",
            [("CommandLine", Value.Text("ping.exe -n 8 127.0.0.1")), ("ProcessStartupInformation", new Value.InstanceValue(startup))]);
        Assert.Equal("0", created.Text("ReturnValue"));
        IReadOnlyList<Instance> found = [];
        for (var i = 0; i < 5 && found.Count == 0; i++)
        {
            found = await events.NextAsync(TimeSpan.FromSeconds(5));
        }

        Assert.NotEmpty(found);
        Assert.IsType<Value.InstanceValue>(found[0].Get("TargetInstance"));
    }

    [SkippableFact]
    public async Task Faults()
    {
        await using var client = new WinRmClient(Options());
        var fault = await Assert.ThrowsAsync<WsManFaultException>(
            async () => await client.QueryAsync("SELECT * FROM Win32_NoSuchClass").ToListAsync());
        Assert.NotEmpty(fault.Fault.Message!);
        Assert.NotEmpty((await client.IdentifyAsync()).ProductVersion);
    }
}
