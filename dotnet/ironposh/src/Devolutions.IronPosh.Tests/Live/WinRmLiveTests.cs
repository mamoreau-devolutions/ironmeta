using System.Diagnostics;
using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Live;

/// <summary>
/// Against the PowerShell of a Windows server: <c>IRONPOSH_TEST_SERVER</c> and <c>IRONPOSH_TEST_HTTPS_SERVER</c> (full
/// names), <c>IRONPOSH_TEST_USER</c> (<c>DOMAIN\user</c>), <c>IRONPOSH_TEST_PASSWORD</c>, and <c>IRONPOSH_TEST_KDC</c>, the
/// URL of a KDC or a KDC proxy.
/// </summary>
public class WinRmLiveTests
{
    private static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    private static WinRmOptions Connection(int connections = 5, string server = "IRONPOSH_TEST_SERVER")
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
        var result = await pool.InvokeAsync("Start-Sleep 25; 'awake'");
        Assert.Equal("awake", result.EnsureNoErrors().Output[0].AsString());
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
        });
        var type = await pool.InvokeAsync("$PSSenderInfo.UserInfo.Identity.AuthenticationType");
        Assert.Equal("Kerberos", type.EnsureNoErrors().Output[0].AsString());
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
