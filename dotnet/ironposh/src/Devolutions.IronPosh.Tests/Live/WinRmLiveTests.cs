using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Tests.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Live;

/// <summary>
/// Against the PowerShell of a Windows server: <c>IRONPOSH_TEST_SERVER</c> and <c>IRONPOSH_TEST_HTTPS_SERVER</c> (full
/// names), <c>IRONPOSH_TEST_USER</c> (<c>DOMAIN\user</c>, with the DNS name of the domain: outside of it, Windows finds no KDC
/// for the short one), <c>IRONPOSH_TEST_PASSWORD</c>, and <c>IRONPOSH_TEST_KDC</c>, the URL of a KDC or a KDC proxy. Optional:
/// <c>IRONPOSH_TEST_KDC_CA</c>, the file of the certificate that a KDC proxy is trusted by; <c>IRONPOSH_TEST_CONFIGURATION</c>,
/// a configuration besides that of Windows PowerShell, such as <c>PowerShell.7</c>; <c>IRONPOSH_TEST_SILENCE</c>, for how
/// many seconds a command says nothing; and <c>IRONPOSH_TEST_GATEWAY</c>, for <see cref="TestGateway"/>.
/// </summary>
// The KDC may be a proxy, which needs the HTTP client that some tests replace.
[Collection(NativeHttpTests.Name)]
public class WinRmLiveTests
{
    internal static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    internal static WinRmOptions Connection(int connections = 5, string server = "IRONPOSH_TEST_SERVER")
    {
        return new WinRmOptions
        {
            ServerName = Variable(server),
            Credential = Account(Variable("IRONPOSH_TEST_USER"), Variable("IRONPOSH_TEST_PASSWORD")),
            Authentication = WinRmAuthentication.Ntlm,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MaxConnections = connections,
        };
    }

    private static WinRmOptions With(WinRmAuthentication authentication, WinRmOptions connection) =>
        authentication == WinRmAuthentication.Ntlm ? connection : connection with
        {
            Authentication = authentication,
            KdcUrl = new Uri(Variable("IRONPOSH_TEST_KDC")),
            SecurityContextFactory = KdcAuthorities.OfVariable(),
        };

    private static NetworkCredential Account(string user, string password) => user.Split('\\', 2) is [var domain, var name]
        ? new NetworkCredential(name, password, domain)
        : new NetworkCredential(user, password);

    /// <summary>
    /// For <see cref="Windows_logs_in_by_choice"/>, before any test makes a key: see <see cref="WindowsUser.LogOn"/>.
    /// </summary>
    [ModuleInitializer]
    internal static void Prepare()
    {
        if (OperatingSystem.IsWindows()
            && Environment.GetEnvironmentVariable("IRONPOSH_TEST_USER") is { Length: > 0 } user
            && Environment.GetEnvironmentVariable("IRONPOSH_TEST_PASSWORD") is { Length: > 0 } password)
        {
            WindowsUser.Prepare((Account(user, password), 0));
        }
    }

    private static Task<RunspacePool> OpenAsync(WinRmOptions connection, RunspacePoolOptions? options = null) =>
        RunspacePool.OpenAsync(new WinRmShellTransport(new() { Connection = connection }), options);

    [SkippableTheory]
    [InlineData("en-US", "1.5")]
    [InlineData("fr-CA", "1,5")]
    public async Task Scripts_have_the_culture_of_the_options(string locale, string number)
    {
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(new() { Connection = Connection(), Locale = locale }));
        var result = await pool.InvokeAsync("(Get-Culture).Name; (Get-UICulture).Name; (1.5).ToString()");
        Assert.Equal([locale, locale, number], result.EnsureNoErrors().Output.Select(o => o.AsString()));
    }

    [SkippableTheory]
    [InlineData(1, WinRmAuthentication.Ntlm)]
    [InlineData(2, WinRmAuthentication.Ntlm)]
    [InlineData(5, WinRmAuthentication.Ntlm)]
    [InlineData(1, WinRmAuthentication.Kerberos)]
    [InlineData(5, WinRmAuthentication.Kerberos)]
    public async Task Session_does_everything(int connections, WinRmAuthentication authentication)
    {
        await using var pool = await OpenAsync(With(authentication, Connection(connections)), new() { MaxRunspaces = 3 });
        await CheckAsync(pool);
    }

    [SkippableTheory]
    [InlineData(1, false)]
    [InlineData(4, false)]
    [InlineData(1, true)]
    [InlineData(4, true)]
    public async Task Gateway_forwards_the_session(int connections, bool isTls)
    {
        var connection = Connection(connections, isTls ? "IRONPOSH_TEST_HTTPS_SERVER" : "IRONPOSH_TEST_SERVER") with
        {
            UseTls = isTls,
            Connector = TestGateway.Relay(isTls),
        };
        await using var pool = await OpenAsync(connection, new() { MaxRunspaces = 3 });
        await CheckAsync(pool);
    }

    /// <summary>The client knows only an account that the gateway made up, for each connection another.</summary>
    [SkippableTheory]
    [InlineData(1, WinRmAuthentication.Ntlm)]
    [InlineData(4, WinRmAuthentication.Ntlm)]
    [InlineData(1, WinRmAuthentication.Kerberos)]
    [InlineData(4, WinRmAuthentication.Kerberos)]
    public async Task Gateway_signs_in(int connections, WinRmAuthentication authentication)
    {
        var connection = Connection(connections);
        connection = connection with
        {
            Credential = null,
            Authentication = authentication,
            Connector = TestGateway.Inject(connection.Credential!),
        };
        await using var pool = await OpenAsync(connection, new() { MaxRunspaces = 3 });
        await CheckAsync(pool);
    }

    private static async Task CheckAsync(RunspacePool pool)
    {
        var result = await pool.InvokeAsync(PsPipeline.Script("param($s) $s.Length; Write-Error 'bad'; Write-Warning 'careful'")
            .AddParameter("s", PsSecureString.From("secret")));
        Assert.Equal(6, result.Output[0].AsInt32());
        Assert.Equal("bad", result.Errors[0].Message);
        Assert.Equal("careful", result.Warnings[0].Message);

        var sum = await pool.InvokeAsync(
            new PsPipeline().AddCommand("Measure-Object").AddSwitch("Sum"), Enumerable.Range(1, 50).Cast<object?>());
        Assert.Equal(1275.0, sum.EnsureNoErrors().Output[0]["Sum"]!.ToClrValue());

        var text = new string('x', 1_500_000);
        var large = await pool.InvokeAsync(PsPipeline.Script("param($a) $a.Length; $a").AddParameter("a", text));
        Assert.Equal(text.Length, large.EnsureNoErrors().Output[0].AsInt32());
        Assert.Equal(text, large.Output[1].AsString());

        var parallel = await Task.WhenAll(Enumerable.Range(0, 5).Select(i => pool.InvokeAsync($"Start-Sleep -Milliseconds 300; {i}")));
        Assert.Equal([0, 1, 2, 3, 4], parallel.Select(r => r.EnsureNoErrors().Output[0].AsInt32()));

        await using (var running = await pool.StartAsync("'started'; Start-Sleep 600"))
        {
            await using var records = running.ReadAllAsync().GetAsyncEnumerator();
            Assert.True(await records.MoveNextAsync());
            var watch = Stopwatch.StartNew();
            await running.StopAsync();
            Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(10));
            await Assert.ThrowsAsync<PipelineStoppedException>(async () => await records.MoveNextAsync());
        }

        await Assert.ThrowsAsync<PipelineFailedException>(() => pool.InvokeAsync("throw 'no'"));
        await pool.CloseAsync();
    }

    private sealed class Silent : PsHost;

    /// <summary>From the PowerShell of this computer, with the WinRM client of Windows.</summary>
    [SkippableFact]
    public async Task Local_process_enters_the_session_of_a_server()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "PowerShell has WinRM on Windows only");
        await using var pool = await RunspacePool.OpenAsync(
            LocalPowerShell.Start(new() { Executables = [LocalPowerShellOptions.PowerShell] }),
            new() { Host = new Silent(), CanEnterSessions = true });
        await CheckEnteringAsync(pool, PsPipeline.Script(
            """
            param($credential, $server)
            $options = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck
            Enter-PSSession -ComputerName $server -Credential $credential -UseSSL -SessionOption $options
            """).AddParameter("server", Variable("IRONPOSH_TEST_HTTPS_SERVER")));
    }

    /// <param name="pool">With the runspace that enters another.</param>
    /// <param name="enter">Enters, with the parameter <c>credential</c>.</param>
    internal static async Task CheckEnteringAsync(RunspacePool pool, PsPipeline enter)
    {
        const string script = "$PID; [bool] (Get-Process -Id $PID | Where-Object Name -eq wsmprovhost); [Environment]::UserName";
        var credential = new PsCredential(Variable("IRONPOSH_TEST_USER"), PsSecureString.From(Variable("IRONPOSH_TEST_PASSWORD")));
        var before = (await pool.InvokeAsync("$x = 5; " + script)).EnsureNoErrors().Output;
        Assert.False(before[1].AsBoolean());

        (await pool.InvokeAsync(enter.AddParameter("credential", credential.ToValue()))).EnsureNoErrors();
        var inside = (await pool.InvokeAsync($"$y = 7; {script}; $x")).EnsureNoErrors().Output;
        Assert.NotEqual(before[0].AsInt32(), inside[0].AsInt32());
        Assert.True(inside[1].AsBoolean());
        Assert.Equal(credential.UserName.Split('\\')[^1], inside[2].AsString(), ignoreCase: true);
        Assert.True(inside[3].IsNull);
        Assert.Equal(7, (await pool.InvokeAsync("$y")).EnsureNoErrors().Output[0].AsInt32());

        await ExitAsync(pool, "Exit-PSSession");
        var after = (await pool.InvokeAsync("$PID; $x")).EnsureNoErrors().Output;
        Assert.Equal((before[0].AsInt32(), 5), (after[0].AsInt32(), after[1].AsInt32()));
    }

    /// <summary>
    /// The session ends while its last pipeline still runs: how that one ends is a matter of luck. PowerShell refuses others
    /// until the session is closed.
    /// </summary>
    internal static async Task ExitAsync(RunspacePool pool, string script)
    {
        var error = await Record.ExceptionAsync(() => pool.InvokeAsync(script));
        for (var watch = Stopwatch.StartNew(); error is not null; error = await Record.ExceptionAsync(() => pool.InvokeAsync("1")))
        {
            Assert.True(error is PipelineStoppedException or PipelineFailedException, error.ToString());
            Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(30));
            await Task.Delay(20);
        }
    }

    [SkippableTheory]
    [InlineData(1)]
    [InlineData(5)]
    public async Task Silent_commands_go_on(int connections)
    {
        await using var pool = await OpenAsync(Connection(connections));
        var seconds = Environment.GetEnvironmentVariable("IRONPOSH_TEST_SILENCE") is { Length: > 0 } text ? int.Parse(text) : 25;
        var result = await pool.InvokeAsync($"Start-Sleep {seconds}; 'awake'");
        Assert.Equal("awake", result.EnsureNoErrors().Output[0].AsString());
    }

    /// <summary>
    /// The security library of Windows, with the account or as a current user who has it for the network. Kerberos needs the DNS name
    /// of the domain in <c>IRONPOSH_TEST_USER</c>, unless this computer is in the domain.
    /// </summary>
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
    public async Task Windows_logs_in_by_choice(WinRmAuthentication authentication, bool isTls, bool isCurrentUser)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");
        var backends = new SecurityBackends();
        var connection = Connection(server: isTls ? "IRONPOSH_TEST_HTTPS_SERVER" : "IRONPOSH_TEST_SERVER") with
        {
            Authentication = authentication,
            Backend = SecurityBackend.System,
            SecurityContextFactory = backends,
            UseTls = isTls,
            TlsOptions = new() { TrustServerCertificate = true },
        };
        if (isCurrentUser)
        {
            await NetworkUser.RunAsync(
                connection.Credential!, () => UseAsync(connection with { Credential = null, UseCurrentUser = true }));
        }
        else
        {
            await UseAsync(connection);
        }

        async Task UseAsync(WinRmOptions options)
        {
            await using var pool = await OpenAsync(options, new() { MaxRunspaces = 3 });
            var results = await Task.WhenAll(Enumerable.Range(0, 3).Select(
                i => pool.InvokeAsync($"Start-Sleep -Milliseconds 300; {i}; [Security.Principal.WindowsIdentity]::GetCurrent().AuthenticationType")));
            Assert.Equal([0, 1, 2], results.Select(r => r.EnsureNoErrors().Output[0].AsInt32()));
            if (authentication != WinRmAuthentication.Negotiate)
            {
                Assert.All(results, r => Assert.Equal($"{authentication}", r.Output[1].AsString(), ignoreCase: true));
            }

            var text = new string('x', 300_000);
            var large = await pool.InvokeAsync(PsPipeline.Script("param($a) $a").AddParameter("a", text));
            Assert.Equal(text, large.EnsureNoErrors().Output[0].AsString());
            Assert.InRange(backends.Used.Count, 2, 5);
            Assert.All(backends.Used, b => Assert.Equal(SecurityBackend.System, b));
        }
    }

    /// <summary>Windows keeps the answers of a client that loses its connections: the output comes once, and nothing runs twice.</summary>
    [SkippableTheory]
    [InlineData(1, false, WinRmAuthentication.Ntlm)]
    [InlineData(1, true, WinRmAuthentication.Ntlm)]
    [InlineData(5, false, WinRmAuthentication.Ntlm)]
    [InlineData(5, true, WinRmAuthentication.Ntlm)]
    [InlineData(5, true, WinRmAuthentication.Kerberos)]
    public async Task Robust_connections_lose_nothing(int connections, bool isAnswered, WinRmAuthentication authentication)
    {
        var (isOpen, requests, cuts) = (false, 0, 0);

        // Not those of the authentication: with Kerberos they are large too.
        bool IsCut(string request) => Volatile.Read(ref isOpen) && request.Length > 2000
            && !request.Contains("Authorization:", StringComparison.OrdinalIgnoreCase)
            && Interlocked.Increment(ref requests) % 4 == 0 && Interlocked.Increment(ref cuts) > 0;
        var connector = new CutConnector(TestShellServer.CutDuring(IsCut, isAnswered));
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(new()
        {
            Connection = With(authentication, Connection(connections)) with { Connector = connector },
            RobustConnections = true,
        }));
        await pool.InvokeAsync("$runs = 0");
        Volatile.Write(ref isOpen, true);
        for (var i = 1; i <= 3; i++)
        {
            var result = await pool.InvokeAsync(
                PsPipeline.Script("$global:runs++; 1..30 | ForEach-Object { $_; Start-Sleep -Milliseconds 100 }; $input | ForEach-Object { $_ }; 'x' * 100kb"),
                Enumerable.Range(31, 20).Cast<object?>());
            var output = result.EnsureNoErrors().Output;
            Assert.Equal(Enumerable.Range(1, 50).Cast<int?>(), output.Take(50).Select(o => o.AsInt32()));
            Assert.Equal(100 * 1024, Assert.Single(output.Skip(50)).AsString()!.Length);
        }

        Volatile.Write(ref isOpen, false);
        Assert.InRange(cuts, 3, int.MaxValue);
        Assert.Equal(3, (await pool.InvokeAsync("$runs")).Output[0].AsInt32());
        await pool.CloseAsync();
    }

    private sealed class CutConnector(Func<ConnectedStream, ConnectedStream> onConnect) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            onConnect(await TcpStreamConnector.Instance.ConnectAsync(host, port, cancellationToken));
    }

    [SkippableFact]
    public async Task Lost_session_is_noticed()
    {
        await using var pool = await OpenAsync(Connection());
        await Assert.ThrowsAnyAsync<PowerShellException>(() => pool.InvokeAsync("Stop-Process -Id $PID -Force"));
        await pool.Closed.WaitAsync(TimeSpan.FromSeconds(30));
        await Assert.ThrowsAsync<RunspacePoolException>(() => pool.InvokeAsync("1"));
    }

    [SkippableFact]
    public async Task Configuration_is_used()
    {
        var name = Variable("IRONPOSH_TEST_CONFIGURATION");
        await using var pool = await RunspacePool.OpenAsync(
            new WinRmShellTransport(new() { Connection = Connection(), ConfigurationName = name }));
        var used = await pool.InvokeAsync("$PSSenderInfo.ConfigurationName; $PSVersionTable.PSVersion.Major");
        Assert.Equal(name, used.EnsureNoErrors().Output[0].AsString());
        Assert.Equal(pool.ServerVersion!.Major, used.Output[1].AsInt32());
    }

    [SkippableFact]
    public async Task Configuration_that_does_not_exist_is_refused()
    {
        var transport = new WinRmShellTransport(new() { Connection = Connection(), ConfigurationName = "No.Such" });
        var refused = await Assert.ThrowsAsync<WinRmFaultException>(() => RunspacePool.OpenAsync(transport));
        Assert.NotNull(refused.Fault.WsManCode);
        Assert.NotEmpty(refused.Message);
    }

    [SkippableFact]
    public async Task Wrong_password_is_refused()
    {
        var connection = Connection() with { Credential = new NetworkCredential("ironposh-nobody", "wrong", "NOWHERE") };
        var refused = await Assert.ThrowsAsync<WinRmException>(() => OpenAsync(connection));
        Assert.Equal(WinRmError.AuthenticationFailed, refused.Error);
    }

    [SkippableTheory]
    [InlineData(WinRmAuthentication.Kerberos)]
    [InlineData(WinRmAuthentication.Negotiate)]
    public async Task Kerberos(WinRmAuthentication authentication)
    {
        await using var pool = await OpenAsync(With(authentication, Connection()));
        var type = await pool.InvokeAsync("$PSSenderInfo.UserInfo.Identity.AuthenticationType");
        Assert.Equal("Kerberos", type.EnsureNoErrors().Output[0].AsString());
    }

    /// <summary>With CredSSP only, a script can go on to another computer: here the one with the files of the domain.</summary>
    [SkippableTheory]
    [InlineData(WinRmAuthentication.Ntlm, false, false)]
    [InlineData(WinRmAuthentication.CredSsp, true, false)]
    [InlineData(WinRmAuthentication.CredSsp, true, true)]
    public async Task Password_is_delegated(WinRmAuthentication authentication, bool isDelegated, bool useTls)
    {
        await using var pool = await OpenAsync(
            Connection(server: useTls ? "IRONPOSH_TEST_HTTPS_SERVER" : "IRONPOSH_TEST_SERVER") with
            {
                Authentication = authentication,
                UseTls = useTls,
                TlsOptions = new() { TrustServerCertificate = useTls },
            });
        var reached = await pool.InvokeAsync(
            @"Test-Path ""\\$((Get-CimInstance Win32_ComputerSystem).Domain)\SYSVOL"" -ErrorAction Ignore");
        Assert.Equal(isDelegated, reached.Output[0].AsBoolean());
    }

    /// <summary>Trusts one more certificate for a KDC proxy.</summary>
    internal sealed class KdcAuthorities(string? file) : ISecurityContextFactory
    {
        public static KdcAuthorities OfVariable() => new(Environment.GetEnvironmentVariable("IRONPOSH_TEST_KDC_CA"));

        public ISecurityContext CreateClient(ClientSecurityOptions options) =>
            SspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
            {
                Package = options.Package,
                Credential = options.Credential,
                TargetName = options.TargetName,
                KdcUrl = options.KdcUrl,
                KdcCertificateAuthorities = string.IsNullOrEmpty(file) ? null : [X509CertificateLoader.LoadCertificateFromFile(file)],
                ChannelBinding = options.ChannelBinding,
                Sign = options.Sign,
                Encrypt = options.Encrypt,
            });

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Https(bool binding)
    {
        await using var pool = await OpenAsync(Connection(server: "IRONPOSH_TEST_HTTPS_SERVER") with
        {
            UseTls = true,
            ChannelBinding = binding,
            TlsOptions = new WinRmTlsOptions { TrustServerCertificate = true },
        });
        Assert.Equal(3, (await pool.InvokeAsync("1 + 2")).EnsureNoErrors().Output[0].AsInt32());
    }
}
