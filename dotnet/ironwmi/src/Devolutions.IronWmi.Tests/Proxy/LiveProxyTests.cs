using System.Diagnostics;
using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Proxy;

/// <summary>
/// The proxy in front of Windows, with <c>IRONWMI_WINRM_SERVER</c>, <c>IRONWMI_TEST_USER</c> and
/// <c>IRONWMI_TEST_PASSWORD</c>; and Windows' own client, PowerShell's CIM cmdlets, when <c>IRONWMI_TEST_WINDOWS_CLIENT</c>
/// is set.
/// </summary>
public class LiveProxyTests
{
    private static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    private static WinRmOptions Upstream()
    {
        var user = Variable("IRONWMI_TEST_USER").Split('\\', 2);
        return new WinRmOptions
        {
            ServerName = Variable("IRONWMI_WINRM_SERVER").Split(':')[0],
            Credential = new NetworkCredential(user[^1], Variable("IRONWMI_TEST_PASSWORD"), user.Length > 1 ? user[0] : ""),
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };
    }

    [SkippableFact]
    public async Task ToWindows()
    {
        var proxy = new WinRmProxy(Upstream(), new ReadOnlyPolicy());
        await using var server = new TestServer(proxy);
        await using var client = new WinRmClient(server.Client());
        var os = Assert.Single(await client.QueryAsync("SELECT Caption FROM Win32_OperatingSystem").ToListAsync());
        Assert.Contains("Windows", os.Text("Caption"), StringComparison.Ordinal);
        Assert.Equal("Running", (await client.GetAsync("Win32_Service", [("Name", "WinRM")])).Text("State"));
        Assert.Contains("Microsoft", (await client.IdentifyAsync()).ProductVendor, StringComparison.Ordinal);
        await Assert.ThrowsAsync<WsManFaultException>(
            () => client.InvokeAsync("Win32_Process", null, "Create", [("CommandLine", Value.Text("notepad.exe"))]));
    }

    /// <summary>What it asks every day goes through a policy on classes, but the class denied.</summary>
    [SkippableFact]
    public async Task FromTheWindowsClient()
    {
        Variable("IRONWMI_TEST_WINDOWS_CLIENT");
        await using var server = new TestServer(new WinRmProxy(Upstream(), new DeniedClassesPolicy("Win32_Share")));
        var output = await RunAsync(server.Port, """
            "OS=" + (Get-CimInstance -CimSession $session Win32_OperatingSystem).Caption
            "SERVICE=" + (Get-CimInstance -CimSession $session Win32_Service -Filter "Name='WinRM'").State
            "CLASS=" + (Get-CimClass -CimSession $session Win32_Process).CimClassName
            "OWNER=" + (Get-CimInstance -CimSession $session Win32_Process -Filter 'ProcessId=4' | Invoke-CimMethod -MethodName GetOwner).ReturnValue
            "QUERY=" + (@(Get-CimInstance -CimSession $session -Query 'SELECT Name FROM Win32_Service WHERE StartMode = "Auto"').Count -gt 0)
            try { Get-CimInstance -CimSession $session Win32_Share | Out-Null; 'SHARE=allowed' } catch { 'SHARE=denied' }
            """);
        Assert.Matches("OS=.*Windows", output);
        Assert.Contains("SERVICE=Running", output, StringComparison.Ordinal);
        Assert.Contains("CLASS=Win32_Process", output, StringComparison.Ordinal);
        Assert.Matches("OWNER=[0-9]", output);
        Assert.Contains("QUERY=True", output, StringComparison.Ordinal);
        Assert.Contains("SHARE=denied", output, StringComparison.Ordinal);
    }

    /// <summary>The Windows client against the C# server itself.</summary>
    [SkippableFact]
    public async Task TheWindowsClientWithTheServer()
    {
        Variable("IRONWMI_TEST_WINDOWS_CLIENT");
        await using var server = new TestServer(new WmiService(TestRepository.Create()));
        var output = await RunAsync(server.Port, """
            "OS=" + (Get-CimInstance -CimSession $session Win32_OperatingSystem).Caption
            "OWNER=" + (Get-CimInstance -CimSession $session Win32_Process -Filter "Handle='1003'" | Invoke-CimMethod -MethodName GetOwner).User
            """);
        Assert.Contains("OS=ironwmi test OS", output, StringComparison.Ordinal);
        Assert.True(output.Contains("OWNER=owner-of-p3.exe", StringComparison.Ordinal), output);
    }

    private static async Task<string> RunAsync(int port, string commands)
    {
        const string Session = """
            $ErrorActionPreference = 'Stop'
            $credential = New-Object PSCredential('TEST\alice', (ConvertTo-SecureString $env:PROXY_PASSWORD -AsPlainText -Force))
            $session = New-CimSession -ComputerName localhost -Port $env:PROXY_PORT -Credential $credential -Authentication Negotiate

            """;
        var start = new ProcessStartInfo("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", Session + commands])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["PROXY_PORT"] = $"{port}";
        start.Environment["PROXY_PASSWORD"] = TestServer.Password;
        start.Environment.Remove("PSModulePath");
        using var process = Process.Start(start)!;
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(limit.Token);
            var error = process.StandardError.ReadToEndAsync(limit.Token);
            await process.WaitForExitAsync(limit.Token);
            return await output + await error;
        }
        catch (OperationCanceledException)
        {
            process.Kill();
            throw;
        }
    }
}
