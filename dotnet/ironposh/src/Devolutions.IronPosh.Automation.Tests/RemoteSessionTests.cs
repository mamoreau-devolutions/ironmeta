using System.ComponentModel;
using System.Diagnostics;
using System.Management.Automation;
using System.Management.Automation.Remoting;
using System.Management.Automation.Runspaces;
using System.Runtime.InteropServices;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.Tests.Live;
using Devolutions.IronPosh.Tests.Samples;
using Devolutions.IronPosh.Tests.Server;
using Xunit;

namespace Devolutions.IronPosh.Automation.Tests;

/// <summary>Sessions for PowerShell's own commands: in this process, and in the console of the <c>pwsh</c> of this computer.</summary>
[Collection("Real PowerShell")]
public class RemoteSessionTests
{
    private static readonly TimeSpan s_limit = TimeSpan.FromMinutes(5);

    /// <summary>PowerShell waits a minute for answers that do not come.</summary>
    private static readonly TimeSpan s_quick = TimeSpan.FromSeconds(45);

    private static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    /// <summary>PowerShell looks for the native libraries of a module in a folder for the platform, beside its assemblies.</summary>
    private static void PlaceNativeLibrary(string folder)
    {
        var platform = RuntimeInformation.RuntimeIdentifier;
        var extension = OperatingSystem.IsWindows() ? ".dll" : OperatingSystem.IsMacOS() ? ".dylib" : ".so";
        var source = Path.Combine(folder, "runtimes", platform, "native");
        var file = new[] { $"DevolutionsSspi{extension}", $"libDevolutionsSspi{extension}" }
            .Select(name => Path.Combine(source, name)).FirstOrDefault(File.Exists);
        Skip.If(file is null, $"there is no DevolutionsSspi for {platform}");
        var target = Path.Combine(folder, platform, $"DevolutionsSspi{extension}");
        if (!File.Exists(target))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file!, target);
        }
    }

    /// <summary>Runs the script of the tests in a console that reads these lines once the session is entered.</summary>
    private static async Task<string> RunConsoleAsync(string way, IReadOnlyDictionary<string, string> variables, params string[] lines)
    {
        var folder = AppContext.BaseDirectory;
        PlaceNativeLibrary(folder);
        var info = new ProcessStartInfo(
            "pwsh", ["-NoLogo", "-NoProfile", "-NoExit", "-File", Path.Combine(folder, "Session.ps1"), "-Folder", folder, "-Way", way])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        info.Environment["NO_COLOR"] = "1";
        foreach (var (name, value) in variables)
        {
            info.Environment[$"IRONPOSH_SESSION_{name}"] = value;
        }

        Process process;
        try
        {
            process = Process.Start(info)!;
        }
        catch (Win32Exception)
        {
            throw new SkipException("there is no pwsh");
        }

        using (process)
        {
            var texts = Task.WhenAll(process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
            try
            {
                await process.StandardInput.WriteAsync(string.Join('\n', lines) + "\n");
                process.StandardInput.Close();
            }
            catch (IOException)
            {
                // It has ended.
            }

            try
            {
                await process.WaitForExitAsync().WaitAsync(s_limit);
            }
            catch (TimeoutException)
            {
                process.Kill(entireProcessTree: true);
                throw new TimeoutException(string.Concat(await texts));
            }

            var text = string.Concat(await texts).ReplaceLineEndings("\n");
            Skip.If(text.Contains("too old", StringComparison.Ordinal), "the pwsh is too old");
            return text;
        }
    }

    /// <summary>What the script and the console do, in the order of a user.</summary>
    private static async Task CheckConsoleAsync(string way, IReadOnlyDictionary<string, string> variables)
    {
        var text = await RunConsoleAsync(
            way,
            variables,
            "$x = 6 * 7",
            "Write-Host \"kept $x\"; Read-Host question",
            "an answer",
            "\"title $($Host.UI.RawUI.WindowTitle = 'a title'; $Host.UI.RawUI.WindowTitle)\"",
            "throw 'a failure'",
            "\"still $($PSSenderInfo -ne $null)\"",
            "exit",
            "\"back $($null -eq $PSSenderInfo) $($session.State)\"",
            "Remove-PSSession $session",
            "\"left $(@(Get-PSSession).Count)\"",
            "exit");
        string[] expected =
        [
            "listed: mine", "invoked: 5 True", "large: 2000000", "file: copied", "stopped: True", "completed: Get-ChildItem", "[there]: PS ",
            "kept 42", "an answer\n", "title a title", "a failure", "still True", "back True Opened", "left 0",
        ];
        var at = 0;
        foreach (var part in expected)
        {
            var next = text.IndexOf(part, at, StringComparison.Ordinal);
            Assert.True(next >= 0, $"no \"{part}\" in its place:\n{text}");
            at = next + part.Length;
        }
    }

    [SkippableTheory]
    [InlineData(1)]
    [InlineData(4)]
    public async Task Console_enters_a_session_through_a_tunnel(int connections)
    {
        await using var server = new TestShellServer(() => LocalPowerShell.Start(new() { Executables = ["pwsh"] })) { IdleTimeout = null };
        await using var tunnel = new Tunnel { Target = ("127.0.0.1", server.Listen()) };
        await CheckConsoleAsync("WinRm", new Dictionary<string, string>
        {
            ["SERVER"] = TestShellServer.Name,
            ["USER"] = TestShellServer.User,
            ["PASSWORD"] = TestShellServer.Password,
            ["CONNECTIONS"] = $"{connections}",
            ["TUNNELS"] = string.Join(' ', Enumerable.Range(0, 20).Select(_ => tunnel.NewUrl(TestShellServer.Name, 5985))),
        });
        Assert.InRange(tunnel.Tokens.Used, 1, 20);
        Assert.Equal(0, ((WinRmShellService)server.Service).ShellCount);
    }

    /// <param name="throughGateway">Through <see cref="TestGateway"/>.</param>
    [SkippableTheory]
    [InlineData("WinRm", 1, false)]
    [InlineData("WinRm", 4, false)]
    [InlineData("Ssh", 1, false)]
    [InlineData("WinRm", 1, true)]
    [InlineData("WinRm", 4, true)]
    [InlineData("Ssh", 1, true)]
    public Task Console_enters_a_session_of_a_real_server(string way, int connections, bool throughGateway)
    {
        var server = Variable(way == "Ssh" ? "IRONPOSH_TEST_SSH_SERVER" : "IRONPOSH_TEST_SERVER");
        return CheckConsoleAsync(way, new Dictionary<string, string>
        {
            ["SERVER"] = server,
            ["USER"] = Variable("IRONPOSH_TEST_USER"),
            ["PASSWORD"] = Variable("IRONPOSH_TEST_PASSWORD"),
            ["CONNECTIONS"] = $"{connections}",
            ["TUNNELS"] = throughGateway
                ? string.Join(' ', Enumerable.Range(0, 20).Select(_ => TestGateway.NewUrl(server, way == "Ssh" ? 22 : 5985)))
                : "",
        });
    }

    // ---- In this process ----

    [Fact]
    public async Task Failure_to_open_says_why()
    {
        var watch = Stopwatch.StartNew();
        await using var server = new TestShellServer(() => new SimulatedPowerShell(Exercise.RunAsync));
        var options = server.Options(1);
        options = options with { Connection = options.Connection with { Credential = new("alice", "wrong") } };
        var error = await Assert.ThrowsAsync<PSRemotingTransportException>(
            () => Task.Run(() => RemoteSession.Open(new WinRm.WinRmShellTransport(options), "there")).WaitAsync(s_limit));
        Assert.IsType<IronWmi.WinRm.WinRmException>(error.GetBaseException());
        Assert.InRange(watch.Elapsed, TimeSpan.Zero, s_quick);
    }

    [Fact]
    public async Task Lost_session_is_noticed()
    {
        var watch = Stopwatch.StartNew();
        await using var shell = new SimulatedPowerShell(Exercise.RunAsync);
        var session = await Task.Run(() => RemoteSession.Open(shell, "there")).WaitAsync(s_limit);
        Assert.Equal(("there", RunspaceState.Opened), (session.ComputerName, session.Runspace.RunspaceStateInfo.State));
        using var running = PowerShell.Create(session.Runspace);
        var ending = running.AddCommand("sleep").InvokeAsync();
        shell.Abort("out of order");
        await Assert.ThrowsAnyAsync<RuntimeException>(() => ending.WaitAsync(s_limit));
        for (var i = 0; i < 100 && session.Runspace.RunspaceStateInfo.State == RunspaceState.Opened; i++)
        {
            await Task.Delay(100);
        }

        Assert.Equal(RunspaceState.Broken, session.Runspace.RunspaceStateInfo.State);
        Assert.Contains("out of order", session.Runspace.RunspaceStateInfo.Reason.ToString(), StringComparison.Ordinal);
        await Task.Run(session.Runspace.Dispose).WaitAsync(s_limit);
        Assert.InRange(watch.Elapsed, TimeSpan.Zero, s_quick);
    }
}
