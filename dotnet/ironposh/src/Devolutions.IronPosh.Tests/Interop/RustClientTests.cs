using System.Diagnostics;
using Devolutions.IronPosh.Proxy;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Tests.Server;
using Xunit;

namespace Devolutions.IronPosh.Tests.Interop;

/// <summary>
/// The Rust command-line client, <c>cargo build -p ironposh-client-tokio</c>, against the C# server.
/// <c>IRONPOSH_TEST_RUST_CLIENT</c> names its program; without it, the tests are skipped.
/// </summary>
[Collection(RealPowerShell.Collection)]
public class RustClientTests
{
    private static async Task<(int Code, string Output)> RunAsync(int port, string password, params string[] arguments)
    {
        var program = Environment.GetEnvironmentVariable("IRONPOSH_TEST_RUST_CLIENT");
        Skip.If(string.IsNullOrEmpty(program), "IRONPOSH_TEST_RUST_CLIENT is not set");
        var start = new ProcessStartInfo(
            program!, ["-s", "127.0.0.1", "-p", $"{port}", "-u", TestShellServer.User, "-P", password, .. arguments])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        var log = Path.GetTempFileName();
        start.Environment["IRONPOSH_TOKIO_LOG_FILE"] = log;
        using var process = Process.Start(start)!;
        using var limit = new CancellationTokenSource(RealPowerShell.Limit);
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(limit.Token);
            var error = process.StandardError.ReadToEndAsync(limit.Token);
            await process.WaitForExitAsync(limit.Token);
            return (process.ExitCode, await output + await error);
        }
        catch (OperationCanceledException)
        {
            process.Kill();
            await process.WaitForExitAsync(CancellationToken.None);
            throw new TimeoutException("the client did not end");
        }
        finally
        {
            File.Delete(log);
        }
    }

    /// <summary>With the proxy between the client and the server.</summary>
    private static FilteredTransport Behind(IPsrpTransport server) => new(server, new AllowScripts());

    private sealed class AllowScripts : IPipelinePolicy
    {
        public PolicyDecision Decide(CreatePipeline pipeline) => PolicyDecision.Allow;
    }

    [SkippableTheory]
    [InlineData("ntlm")]
    [InlineData("ntlm", "--parallel")]
    [InlineData("negotiate", "--parallel")]
    [InlineData("basic", "--parallel", "--http-insecure")]
    public async Task Runs_a_command(string authentication, params string[] options)
    {
        await using var server = new TestShellServer(() => Behind(LocalPowerShell.Start()));
        var port = server.Listen();
        var (code, output) = await RunAsync(
            port, TestShellServer.Password,
            ["-a", authentication, .. options, "-c", "1..3 | ForEach-Object { \"item $_\" }; 'é' * 5000 | ForEach-Object Length"]);
        Assert.True(code == 0, output);
        Assert.Contains("item 1", output, StringComparison.Ordinal);
        Assert.Contains("item 3", output, StringComparison.Ordinal);
        Assert.Contains("5000", output, StringComparison.Ordinal);

        (code, _) = await RunAsync(port, "wrong", ["-a", authentication, .. options, "-c", "1"]);
        Assert.NotEqual(0, code);
    }
}
