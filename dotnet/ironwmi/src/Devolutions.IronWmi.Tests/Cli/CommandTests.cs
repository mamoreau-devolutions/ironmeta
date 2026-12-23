using System.Collections.Concurrent;
using System.Diagnostics;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Interop;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;
using static Devolutions.IronWmi.Tests.Cli.Commands;

namespace Devolutions.IronWmi.Tests.Cli;

/// <summary>The commands of <c>ironwmi</c> against the test servers.</summary>
public class CommandTests
{
    private const string EventQuery = "SELECT * FROM __InstanceDeletionEvent WITHIN 1";
    private const string Event = "__InstanceDeletionEvent\n  TargetInstance = <instance of Win32_Process>\n";

    private static Task<Outcome> RunAsync(TestServer server, string command, params string[] args) =>
        Commands.RunAsync([command, $"127.0.0.1:{server.Port}", .. args, "-t", "winrm", .. Ntlm]);

    [Fact]
    public async Task Reading()
    {
        await using var server = new TestServer(new WmiService(TestRepository.Create()));
        Assert.Equal(
            "Win32_Process.Handle=\"1007\"\n  Name = p7.exe\n  Handle = 1007\n",
            (await RunAsync(server, "query", "SELECT Name FROM Win32_Process WHERE Handle = '1007'")).Succeeded());
        Assert.Contains(
            "\n  LastBootUpTime = 2026-12-20T08:45:29.557429-05:00\n",
            (await RunAsync(server, "get", "Win32_OperatingSystem=@")).Succeeded(),
            StringComparison.Ordinal);
        Assert.StartsWith(
            "class Win32_Process : CIM_Process\n  [key] string Handle\n  string Name\n  uint32 ProcessId\n"
            + "  uint32 GetOwner([out] string User)\n"
            + "  static uint32 Create([in] string CommandLine, [out] uint32 ProcessId)\n",
            (await RunAsync(server, "class", "Win32_Process")).Succeeded(),
            StringComparison.Ordinal);
        Assert.Equal(
            "ReturnValue = 0\nUser = owner-of-p3.exe\n",
            (await RunAsync(server, "call", "Win32_Process.Handle=\"1003\"", "GetOwner")).Succeeded());
        Assert.Contains(
            "SecurityProfile = ", (await RunAsync(server, "identify")).Succeeded(), StringComparison.Ordinal);

        // Without credentials, the server says less.
        var anonymous = await Commands.RunAsync(["identify", $"127.0.0.1:{server.Port}"], password: null);
        Assert.StartsWith("ProductVendor = ironwmi\n", anonymous.Succeeded(), StringComparison.Ordinal);
        Assert.DoesNotContain("SecurityProfile", anonymous.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Writing()
    {
        const string Path = "Win32_Environment.Name=\"A\",UserName=\"<SYSTEM>\"";
        await using var server = new TestServer(new WmiService(TestRepository.Create()));
        var created = await RunAsync(
            server, "create", "Win32_Environment", "Name=A", "UserName=<SYSTEM>", "VariableValue=one");
        Assert.Equal($"created {Path}\n", created.Succeeded());
        Assert.Equal("updated\n", (await RunAsync(server, "set", Path, "variablevalue='2'")).Succeeded());
        Assert.Contains(
            "\n  VariableValue = 2\n", (await RunAsync(server, "get", Path)).Succeeded(), StringComparison.Ordinal);
        (await RunAsync(server, "set", Path)).Failed("set needs name=value arguments");
        (await RunAsync(server, "set", Path, "Other=1")).Failed("Win32_Environment has no property Other");
        Assert.Equal("deleted\n", (await RunAsync(server, "delete", Path)).Succeeded());
        (await RunAsync(server, "get", Path)).Failed("ironwmi: WS-Management fault: ");
        (await RunAsync(server, "query")).Failed("query needs a WQL query");
        (await RunAsync(server, "classes")).Failed("classes needs DCOM");
    }

    [Fact]
    public async Task Verbose()
    {
        await using var server = new TestServer(new WmiService(TestRepository.Create()));
        var outcome = await RunAsync(server, "get", "Win32_OperatingSystem=@", "-v");
        Assert.Contains($"connected to 127.0.0.1, port {server.Port}\n", outcome.Error, StringComparison.Ordinal);
        Assert.DoesNotContain(TestServer.Password, outcome.Error + outcome.Succeeded(), StringComparison.Ordinal);
        outcome = await RunAsync(server, "get", "Win32_OperatingSystem=@", "-v", "-p", "a secret");
        outcome.Failed("401");
        Assert.DoesNotContain("secret", outcome.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Watch()
    {
        var repository = TestRepository.Create();
        await using var server = new TestServer(new WmiService(repository));
        await using var events = new Raising(repository);
        Assert.Equal(
            Event + Event + Event, (await RunAsync(server, "watch", EventQuery, "--count", "3")).Succeeded());
        Assert.Empty((await RunAsync(server, "watch", EventQuery, "--count", "0")).Succeeded());
    }

    /// <summary>Ctrl+C prints no error, and ends the subscription on the server.</summary>
    [Fact]
    public async Task InterruptedWatch()
    {
        var recorder = new Recorder(new WmiService(TestRepository.Create()));
        await using var server = new TestServer(recorder);
        using var source = new CancellationTokenSource();
        var watching = Commands.RunAsync(
            ["watch", $"127.0.0.1:{server.Port}", EventQuery, "-t", "winrm", .. Ntlm], cancellationToken: source.Token);
        await recorder.WaitForAsync("enumeration/Pull").WaitAsync(Patience);
        await source.CancelAsync();
        Assert.Equal(new Outcome(130, "", ""), await watching);
        await recorder.WaitForAsync("eventing/Unsubscribe").WaitAsync(Patience);
    }

    [SkippableFact]
    public async Task InterruptedWatchOverDcom()
    {
        using var server = await RustServer.StartAsync();
        using var source = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var outcome = await Commands.RunAsync(
            ["watch", $"127.0.0.1:{server.DcomPort}", EventQuery, .. Ntlm], cancellationToken: source.Token);
        Assert.Equal(new Outcome(130, "", ""), outcome);
    }

    /// <summary>A reader that closes the pipe early, such as <c>| head -1</c>, ends a watch quietly.</summary>
    [Fact]
    public async Task ClosedOutput()
    {
        var repository = TestRepository.Create();
        await using var server = new TestServer(new WmiService(repository));
        await using var events = new Raising(repository);
        using var process = Process.Start(new ProcessStartInfo(
            "dotnet",
            [
                Path.Combine(AppContext.BaseDirectory, "ironwmi.dll"), "watch", $"127.0.0.1:{server.Port}", EventQuery,
                "-t", "winrm", .. Ntlm,
            ])
        {
            Environment = { ["IRONWMI_PASSWORD"] = TestServer.Password },
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        try
        {
            process.StandardOutput.Close();
            var error = await process.StandardError.ReadToEndAsync().WaitAsync(Patience);
            await process.WaitForExitAsync().WaitAsync(Patience);
            Assert.Equal((0, ""), (process.ExitCode, error));
        }
        finally
        {
            process.Kill();
        }
    }

    /// <summary>Raises the same event again and again: a subscription gets only those raised after it is made.</summary>
    internal sealed class Raising : IAsyncDisposable
    {
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _running;

        public Raising(Repository repository) => _running = RunAsync(repository);

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            await _running;
            _stop.Dispose();
        }

        private async Task RunAsync(Repository repository)
        {
            while (!_stop.IsCancellationRequested)
            {
                repository.RaiseEvent(
                    TestRepository.Namespace,
                    Instance.New("__InstanceDeletionEvent", "")
                        .With("TargetInstance", new Value.InstanceValue(TestRepository.Process("cmd.exe", "100"))));
                await Task.Delay(100, _stop.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        }
    }

    /// <summary>Records the requests to a service.</summary>
    private sealed class Recorder(IWinRmService service) : IWinRmService
    {
        private readonly ConcurrentQueue<string> _envelopes = new();

        public async Task WaitForAsync(string text)
        {
            while (!_envelopes.Any(e => e.Contains(text, StringComparison.Ordinal)))
            {
                await Task.Delay(20);
            }
        }

        public IWinRmSession OpenSession(ClientIdentity identity) => new Session(this, service.OpenSession(identity));

        private sealed class Session(Recorder recorder, IWinRmSession session) : IWinRmSession
        {
            public Task<string> RespondAsync(string envelope, CancellationToken cancellationToken)
            {
                recorder._envelopes.Enqueue(envelope);
                return session.RespondAsync(envelope, cancellationToken);
            }

            public ValueTask DisposeAsync() => session.DisposeAsync();
        }
    }
}
