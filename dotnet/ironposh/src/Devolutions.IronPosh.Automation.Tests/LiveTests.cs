using System.Diagnostics;
using System.Management.Automation;
using System.Management.Automation.Remoting;
using System.Management.Automation.Runspaces;
using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Automation.Tests;

using RunspacePool = System.Management.Automation.Runspaces.RunspacePool;

/// <summary>Against a Windows server: the variables are those of the tests of the client.</summary>
public class LiveTests
{
    private static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    internal static WinRmShellOptions Options(
        int connections = 6, WinRmAuthentication authentication = WinRmAuthentication.Ntlm, bool useTls = false, string? configuration = null)
    {
        var user = Variable("IRONPOSH_TEST_USER").Split('\\', 2);
        return new()
        {
            Connection = new()
            {
                ServerName = Variable(useTls ? "IRONPOSH_TEST_HTTPS_SERVER" : "IRONPOSH_TEST_SERVER"),
                Credential = new NetworkCredential(user[^1], Variable("IRONPOSH_TEST_PASSWORD"), user.Length > 1 ? user[0] : ""),
                Authentication = authentication,
                KdcUrl = authentication == WinRmAuthentication.Kerberos ? new Uri(Variable("IRONPOSH_TEST_KDC")) : null,
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                UseTls = useTls,
                TlsOptions = new() { TrustServerCertificate = useTls },
                MaxConnections = connections,
            },
            ConfigurationName = configuration ?? WinRmShellOptions.DefaultConfigurationName,
        };
    }

    [SkippableTheory]
    [InlineData(1, WinRmAuthentication.Ntlm, false)]
    [InlineData(6, WinRmAuthentication.Ntlm, false)]
    [InlineData(6, WinRmAuthentication.Ntlm, true)]
    [InlineData(6, WinRmAuthentication.Kerberos, false)]
    public Task Pool_does_everything(int connections, WinRmAuthentication authentication, bool useTls) =>
        Session.CheckAsync(new WinRmConnectionInfo(Options(connections, authentication, useTls)));

    [SkippableFact]
    public Task Other_configuration_is_used() =>
        Session.CheckAsync(new WinRmConnectionInfo(Options(configuration: Variable("IRONPOSH_TEST_CONFIGURATION"))));

    [SkippableFact]
    public async Task Tools_get_their_objects()
    {
        using var pool = RunspaceFactory.CreateRunspacePool(1, 4, new WinRmConnectionInfo(Options()));
        await pool.OpenAsync();
        var results = await Task.WhenAll(
            Session.InvokeAsync(pool, "Get-CimInstance Win32_Service -Filter \"Name='WinRM'\" | Select-Object *"),
            Session.InvokeAsync(pool, "Get-EventLog -LogName System -Newest 200"),
            Session.InvokeAsync(pool, @"Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'"),
            Session.InvokeAsync(pool, "Get-Service"));
        Assert.Equal("Running", results[0][0].Properties["State"].Value);
        Assert.Equal(200, results[1].Count);
        Assert.All(results[1], e => Assert.IsType<DateTime>(e.Properties["TimeGenerated"].Value));
        Assert.StartsWith("Windows", (string)results[2][0].Properties["ProductName"].Value);
        Assert.Contains(results[3], s => "WinRM".Equals(s.Properties["Name"].Value));
    }

    /// <summary>PowerShell makes real objects of CIM of these, with a library that it has for Windows only.</summary>
    [SkippableFact]
    public async Task Cim_objects()
    {
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, new WinRmConnectionInfo(Options()));
        await pool.OpenAsync();
        const string script = "Get-CimInstance Win32_OperatingSystem";
        if (OperatingSystem.IsWindows())
        {
            Assert.IsType<DateTime>((await Session.InvokeAsync(pool, script))[0].Properties["LastBootUpTime"].Value);
            return;
        }

        await Assert.ThrowsAnyAsync<RuntimeException>(() => Session.InvokeAsync(pool, script));
        Assert.Equal((RunspacePoolState.Opened, "next"), (pool.RunspacePoolStateInfo.State, (await Session.InvokeAsync(pool, "'next'"))[0].BaseObject));
    }

    [SkippableFact]
    public async Task Wrong_password_is_an_error_at_once()
    {
        var info = new WinRmConnectionInfo(Options());
        info.Credential = new PSCredential(info.Credential!.UserName, new NetworkCredential("", Guid.NewGuid().ToString()).SecurePassword);
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, info);
        var watch = Stopwatch.StartNew();
        await Assert.ThrowsAsync<PSRemotingTransportException>(() => pool.OpenAsync());
        Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(20));
    }

    [SkippableTheory]
    [InlineData(1)]
    [InlineData(6)]
    public async Task Lost_session_is_noticed(int connections)
    {
        using var pool = RunspaceFactory.CreateRunspacePool(1, 2, new WinRmConnectionInfo(Options(connections)));
        await pool.OpenAsync();
        await Assert.ThrowsAnyAsync<RuntimeException>(() => Session.InvokeAsync(pool, "Stop-Process -Id $PID -Force"));
        for (var watch = Stopwatch.StartNew(); pool.RunspacePoolStateInfo.State == RunspacePoolState.Opened; await Task.Delay(100))
        {
            Assert.InRange(watch.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(90));
        }
    }
}
