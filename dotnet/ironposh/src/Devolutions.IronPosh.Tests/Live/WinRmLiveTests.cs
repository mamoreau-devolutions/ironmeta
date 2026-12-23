using System.Diagnostics;
using System.Net;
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
/// names), <c>IRONPOSH_TEST_USER</c> (<c>DOMAIN\user</c>), <c>IRONPOSH_TEST_PASSWORD</c>, and <c>IRONPOSH_TEST_KDC</c>, the
/// URL of a KDC or a KDC proxy. Optional: <c>IRONPOSH_TEST_KDC_CA</c>, the file of the certificate that a KDC proxy is
/// trusted by; <c>IRONPOSH_TEST_CONFIGURATION</c>, a configuration besides that of Windows PowerShell, such as
/// <c>PowerShell.7</c>; and <c>IRONPOSH_TEST_SILENCE</c>, for how many seconds a command says nothing.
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
        var user = Variable("IRONPOSH_TEST_USER").Split('\\', 2);
        return new WinRmOptions
        {
            ServerName = Variable(server),
            Credential = new NetworkCredential(user[^1], Variable("IRONPOSH_TEST_PASSWORD"), user.Length > 1 ? user[0] : ""),
            Authentication = WinRmAuthentication.Ntlm,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MaxConnections = connections,
        };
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
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(5)]
    public async Task Session_does_everything(int connections)
    {
        await using var pool = await OpenAsync(Connection(connections), new() { MaxRunspaces = 3 });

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

    /// <summary>Windows keeps the answers of a client that loses its connections: the output comes once, and nothing runs twice.</summary>
    [SkippableTheory]
    [InlineData(1, false)]
    [InlineData(1, true)]
    [InlineData(5, false)]
    [InlineData(5, true)]
    public async Task Robust_connections_lose_nothing(int connections, bool isAnswered)
    {
        var (isOpen, requests, cuts) = (false, 0, 0);

        // The messages of the authentication are smaller.
        bool IsCut(string request) => Volatile.Read(ref isOpen) && request.Length > 2000
            && Interlocked.Increment(ref requests) % 4 == 0 && Interlocked.Increment(ref cuts) > 0;
        var connector = new CutConnector(TestShellServer.CutDuring(IsCut, isAnswered));
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(new()
        {
            Connection = Connection(connections) with { Connector = connector },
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
        await using var pool = await OpenAsync(Connection() with
        {
            Authentication = authentication,
            KdcUrl = new Uri(Variable("IRONPOSH_TEST_KDC")),
            SecurityContextFactory = KdcAuthorities.OfVariable(),
        });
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
