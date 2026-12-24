using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using Devolutions.IronRadius.Cli;
using Xunit;

namespace Devolutions.IronRadius.Tests.Cli;

/// <summary>
/// The commands, and the Rust and C# implementations against each other: each prints the same, whichever has the client, the
/// proxy or the server. The variable names the Rust program (<c>cargo build -p ironradius-cli</c>:
/// <c>target/debug/ironradius</c>); without it, only C# is tested.
/// </summary>
public sealed partial class InteropTests : IDisposable
{
    private const string Variable = "IRONRADIUS_TEST_RUST_CLI";

    private readonly Certificates _certificates = new();
    private readonly DirectoryInfo _files = Directory.CreateTempSubdirectory("ironradius");

    public InteropTests()
    {
        using var certificate = _certificates.Issue("localhost", "localhost");
        using var key = certificate.GetECDsaPrivateKey()!;
        File.WriteAllBytes(PathOf("ca"), _certificates.Authority.RawData);
        File.WriteAllBytes(PathOf("cert"), certificate.RawData);
        File.WriteAllBytes(PathOf("key"), key.ExportPkcs8PrivateKey());
    }

    /// <summary>Whether the client, the proxy and the server are the Rust ones.</summary>
    public static TheoryData<bool, bool, bool> Sides => new()
    {
        { false, false, false },
        { true, false, false },
        { false, true, false },
        { false, false, true },
        { true, true, false },
        { false, true, true },
        { true, false, true },
    };

    public void Dispose()
    {
        _certificates.Dispose();
        _files.Delete(true);
    }

    /// <summary>A client over TLS to a proxy, which goes on over UDP.</summary>
    [SkippableTheory]
    [MemberData(nameof(Sides))]
    public async Task Commands(bool isRustClient, bool isRustProxy, bool isRustServer)
    {
        await using var server = await StartAsync(
            isRustServer,
            ["serve", "-l", "127.0.0.1:0", "--client", "127.0.0.0/8", "--user", "alice", "--user", "eve", "--code", "123456"]);
        await using var proxy = await StartAsync(
            isRustProxy,
            [
                "proxy", "--listen-tls", "127.0.0.1:0", "--client", "127.0.0.1", "--allow-user", "Alice",
                "--cert", PathOf("cert"), "--key", PathOf("key"), "--client-ca", PathOf("ca"),
                "-s", $"127.0.0.1:{server.Port}",
            ]);
        string[] tls =
        [
            "-t", "tls", "--ca", PathOf("ca"), "--server-name", "localhost", "--cert", PathOf("cert"), "--key", PathOf("key"),
            "-s", $"127.0.0.1:{proxy.Port}",
        ];
        string[] udp = ["-s", $"127.0.0.1:{server.Port}"];
        foreach (var way in (string[][])[tls, udp])
        {
            foreach (var method in (string[])["pap", "chap", "mschapv2"])
            {
                (await RunAsync(
                    isRustClient,
                    ["login", "alice", "-m", method, "-a", "Calling-Station-Id=here", .. way],
                    "123456\n")).AssertIs(0, "Access-Accept");
                (await RunAsync(isRustClient, ["login", "alice", "-m", method, .. way], "654321\n"))
                    .AssertIs(2, "Access-Reject");
            }

            (await RunAsync(isRustClient, ["status", .. way])).AssertIs(0, $"{way[^1]}: Access-Accept");
        }

        (await RunAsync(isRustClient, ["login", "eve", .. tls])).AssertIs(2, "Access-Reject");

        // Accounting has a port of its own except over TLS.
        await using var direct = await StartAsync(
            isRustServer,
            [
                "serve", "--listen-tls", "127.0.0.1:0", "--client", "127.0.0.1",
                "--cert", PathOf("cert"), "--key", PathOf("key"),
            ]);
        tls[^1] = $"127.0.0.1:{direct.Port}";
        (await RunAsync(isRustClient, ["account", "start", "session", "-a", "User-Name=alice", .. tls]))
            .AssertIs(0, "Accounting-Response");
    }

    [Fact]
    public async Task WrongCommands()
    {
        foreach (var arguments in (string[][])
        [
            ["fly"], ["login", "x"], ["login", "x", "-s"], ["status", "-s", "a:b"], ["status", "-s", "x", "-t", "bird"],
            ["status", "--fast"], ["account", "pause", "1", "-s", "x"], ["login", "x", "-s", "x", "-a", "NAS-Port"],
            ["login", "x", "-s", "x", "-a", "Nothing=1"], ["login", "x", "-s", "x", "-a", "Class=0x1"], ["serve"],
            ["serve", "--client", "127.0.0.1"], ["serve", "--client", "x"],
            ["serve", "--client", "127.0.0.1", "--listen-tls", "127.0.0.1:0"],
        ])
        {
            (await RunAsync(false, arguments)).AssertIs(1, "");
        }

        Assert.StartsWith("Usage:", (await RunAsync(false, [])).Output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("host", "host", null)]
    [InlineData("host:18", "host", 18)]
    [InlineData("[::1]:18", "[::1]", 18)]
    [InlineData("::1", "::1", null)]
    public void Ports(string text, string host, int? port) => Assert.Equal((host, port), Options.SplitPort(text));

    private static string? Get(string name) => name switch
    {
        "IRONRADIUS_SECRET" or "IRONRADIUS_CLIENT_SECRET" => "a shared secret",
        "IRONRADIUS_PASSWORD" => "pässword",
        _ => null,
    };

    private static ProcessStartInfo Rust(string[] arguments)
    {
        var path = Environment.GetEnvironmentVariable(Variable);
        Skip.If(string.IsNullOrEmpty(path), $"{Variable} is not set");
        var start = new ProcessStartInfo(path!, arguments)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (var name in (string[])["IRONRADIUS_SECRET", "IRONRADIUS_CLIENT_SECRET", "IRONRADIUS_PASSWORD"])
        {
            start.Environment[name] = Get(name);
        }

        return start;
    }

    private static async Task<Result> RunAsync(bool isRust, string[] arguments, string input = "")
    {
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        if (!isRust)
        {
            var output = new StringWriter();
            var error = new StringWriter();
            var tool = new Tool
            {
                Input = new StringReader(input),
                Output = output,
                Error = error,
                Variable = Get,
            };
            var code = await tool.RunAsync(arguments, patience.Token);
            return new Result(code, output.ToString(), error.ToString());
        }

        using var process = Process.Start(Rust(arguments))!;
        await process.StandardInput.WriteAsync(input);
        process.StandardInput.Close();
        var errors = process.StandardError.ReadToEndAsync(patience.Token);
        var text = await process.StandardOutput.ReadToEndAsync(patience.Token);
        await process.WaitForExitAsync(patience.Token);
        return new Result(process.ExitCode, text, await errors);
    }

    private static async Task<Running> StartAsync(bool isRust, string[] arguments)
    {
        if (isRust)
        {
            var process = Process.Start(Rust(arguments))!;
            var line = await process.StandardError.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(30));
            return new Running(PortIn(line), async () =>
            {
                process.Kill();
                await process.WaitForExitAsync();
                process.Dispose();
            });
        }

        var ending = new CancellationTokenSource();
        var error = new FirstLine();
        var running = new Tool
        {
            Input = TextReader.Null,
            Output = TextWriter.Null,
            Error = error,
            Variable = Get,
        }.RunAsync(arguments, ending.Token);
        return new Running(PortIn(await error.Line.WaitAsync(TimeSpan.FromSeconds(30))), async () =>
        {
            await ending.CancelAsync();
            Assert.Equal(0, await running);
            ending.Dispose();
        });
    }

    private static int PortIn(string? line) => int.Parse(LastNumber().Match(line!).Value, null);

    [GeneratedRegex(@"\d+$")]
    private static partial Regex LastNumber();

    private string PathOf(string name) => Path.Combine(_files.FullName, name);

    private sealed record Result(int Code, string Output, string Error)
    {
        public void AssertIs(int code, string output) =>
            Assert.True(Code == code && Output.TrimEnd() == output, $"exit code {Code}\n{Output}\n{Error}");
    }

    private sealed class Running(int port, Func<Task> stop) : IAsyncDisposable
    {
        public int Port { get; } = port;

        public async ValueTask DisposeAsync() => await stop();
    }

    /// <summary>What a server says first: its address.</summary>
    private sealed class FirstLine : StringWriter
    {
        private readonly TaskCompletionSource<string?> _line = new();

        public Task<string?> Line => _line.Task;

        public override Task WriteLineAsync(string? value)
        {
            _line.TrySetResult(value);
            return Task.CompletedTask;
        }
    }
}
