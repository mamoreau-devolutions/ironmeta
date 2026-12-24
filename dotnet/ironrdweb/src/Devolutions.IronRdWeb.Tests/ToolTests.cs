using System.Diagnostics;
using System.Text;
using Devolutions.IronRdWeb.Cli;
using Xunit;

namespace Devolutions.IronRdWeb.Tests;

/// <summary>
/// The command-line tool, against its own server and, with <c>IRONRDWEB_TEST_RUST_CLI</c>, against the Rust one.
/// </summary>
public class ToolTests
{
    private static string? RustTool => Environment.GetEnvironmentVariable("IRONRDWEB_TEST_RUST_CLI");

    [Fact]
    public async Task OwnServer()
    {
        using var ending = new CancellationTokenSource();
        var output = new LineStream();
        var serving = Tool(output).RunAsync(["serve"], ending.Token);
        await CheckAsync(await output.FirstLine, args => RunAsync(args));
        await ending.CancelAsync();
        Assert.Equal(0, await serving);
    }

    [Fact]
    public async Task Finds()
    {
        Assert.Equal((0, "_msradc.example.com"), await RunAsync(["find", "a@example.com"]));
        Assert.Equal((0, "https://a.example/feed"), await RunAsync(["find", "a@example.com", "https://a.example/feed"]));
        Assert.Equal(1, (await RunAsync(["find", "a"])).Code);
        Assert.Equal(1, (await RunAsync(["nothing"])).Code);
        Assert.Equal(1, (await RunAsync(["list", "a", "--user"])).Code);
        Assert.Contains("Usage", (await RunAsync(["--help"])).Output, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task RustServer()
    {
        Skip.If(RustTool is null, "IRONRDWEB_TEST_RUST_CLI is not set");
        using var server = StartRust(["serve"]);
        try
        {
            await CheckAsync((await server.StandardOutput.ReadLineAsync())!, args => RunAsync(args));
        }
        finally
        {
            server.Kill();
        }
    }

    [SkippableFact]
    public async Task RustClient()
    {
        Skip.If(RustTool is null, "IRONRDWEB_TEST_RUST_CLI is not set");
        using var ending = new CancellationTokenSource();
        var output = new LineStream();
        var serving = Tool(output).RunAsync(["serve"], ending.Token);
        await CheckAsync(await output.FirstLine, async args =>
        {
            using var client = StartRust(args);
            var errors = client.StandardError.ReadToEndAsync();
            var text = await client.StandardOutput.ReadToEndAsync();
            await client.WaitForExitAsync();
            await errors;
            return (client.ExitCode, text.Trim());
        });
        await ending.CancelAsync();
        await serving;
    }

    private static async Task CheckAsync(string url, Func<string[], Task<(int Code, string Output)>> run)
    {
        var list = await run(["list", url, "--allow-http", "--user", "user"]);
        Assert.Equal(0, list.Code);
        Assert.Contains("app      Notepad  [notepad]", list.Output, StringComparison.Ordinal);
        Assert.Contains("desktop  Desktop  [desktop]", list.Output, StringComparison.Ordinal);
        var rdp = await run(["rdp", url, "NOTEPAD", "--allow-http", "--user", "user", "--gateway", "gw.example.com"]);
        Assert.Equal(0, rdp.Code);
        Assert.Contains("gatewayhostname:s:gw.example.com\r\n", rdp.Output, StringComparison.Ordinal);
        Assert.Equal(1, (await run(["rdp", url, "other", "--allow-http", "--user", "user"])).Code);
        Assert.Equal(1, (await run(["list", url, "--allow-http", "--user", "nobody"])).Code);
        Assert.Equal(1, (await run(["list", url, "--user", "user"])).Code);
    }

    private static Process StartRust(string[] args)
    {
        var start = new ProcessStartInfo(RustTool!, args)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["IRONRDWEB_PASSWORD"] = "password of a test";
        return Process.Start(start)!;
    }

    private static Tool Tool(Stream output) => new()
    {
        Output = output,
        Error = TextWriter.Null,
        Variable = _ => "password of a test",
    };

    private static async Task<(int Code, string Output)> RunAsync(string[] args)
    {
        using var output = new MemoryStream();
        var code = await Tool(output).RunAsync(args, CancellationToken.None);
        return (code, Encoding.UTF8.GetString(output.ToArray()).Trim());
    }

    /// <summary>Gives the first line as soon as it is written.</summary>
    private sealed class LineStream : MemoryStream
    {
        private readonly TaskCompletionSource<string> _line = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<string> FirstLine => _line.Task;

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _line.TrySetResult(Encoding.UTF8.GetString(buffer.Span).Trim());
            return ValueTask.CompletedTask;
        }
    }
}
