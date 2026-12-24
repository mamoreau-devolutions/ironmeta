using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Cli;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Client;

namespace Devolutions.IronSmb.Tests.Cli;

public abstract class ToolTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : ToolTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : ToolTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    [SkippableFact]
    public async Task UsesFiles()
    {
        await using var server = await StartAsync();
        var content = string.Concat(Enumerable.Repeat("a line of a file\n", 200_000));
        var local = server.PathOf("local.txt");
        await File.WriteAllTextAsync(local, content);
        await SucceedsAsync(server, "mkdir", @"\one\two");
        Assert.Contains("3400000 bytes", await SucceedsAsync(server, "put", @"\one\two\file.txt", local));
        Assert.Equal(content, await File.ReadAllTextAsync(server.PathOf("one/two/file.txt")));
        Assert.Equal(content, await SucceedsAsync(server, "cat", @"\one\two\file.txt"));
        Assert.Contains("size:        3400000", await SucceedsAsync(server, "stat", @"\one\two\file.txt"));
        await SucceedsAsync(server, "mv", @"\one\two\file.txt", @"one\moved.txt");
        var lines = (await SucceedsAsync(server, "ls", @"\one")).Split(Environment.NewLine);
        Assert.Equal(["-        3400000 moved.txt", "d              0 two", ""], lines);
        var copy = server.PathOf("copy.txt");
        await SucceedsAsync(server, "get", @"\one\moved.txt", copy);
        Assert.Equal(content, await File.ReadAllTextAsync(copy));
        await SucceedsAsync(server, "rm", @"\one\moved.txt");
        await SucceedsAsync(server, "rmdir", @"\one\two");
        Assert.Empty(Directory.GetFileSystemEntries(server.PathOf("one")));
    }

    [SkippableFact]
    public async Task PrintsWhatWasNegotiated()
    {
        await using var server = await StartAsync();
        Assert.Contains("SMB 3.1.1", await SucceedsAsync(server, "info", ""));
        var info = await SucceedsAsync(
            server, "info", "", "--min", "2.1", "--max", "3.0.2", "--encrypt", "required", "--sign");
        Assert.Contains("SMB 3.0.2", info);
        Assert.Contains("encrypted:     True", info);
        var shares = await SucceedsAsync(server, "shares", "");
        Assert.Contains($"{TestServer.Share,-24} disk", shares);
        Assert.Contains($"{"IPC$",-24} ipc", shares);
    }

    [SkippableFact]
    public async Task FailsWithAnError()
    {
        await using var server = await StartAsync();
        var local = server.PathOf("untouched.txt");
        await File.WriteAllTextAsync(local, "as it was");
        var (code, output, error) = await RunAsync([.. CommandLine(server, "get", @"\missing.txt"), local]);
        Assert.Equal(1, code);
        Assert.Empty(output);
        Assert.Contains("OBJECT_NAME_NOT_FOUND", error);
        Assert.Equal("as it was", await File.ReadAllTextAsync(local));

        (code, _, error) = await RunAsync([.. CommandLine(server, "ls", ""), "--password", "wrong"]);
        Assert.Equal(1, code);
        Assert.Contains("LOGON_FAILURE", error);
    }

    [SkippableFact]
    public async Task WatchesUntilInterrupted()
    {
        await using var server = await StartAsync();
        using var interrupted = new CancellationTokenSource();
        using var output = new MemoryStream();
        var error = new SignalWriter("watching");
        var tool = new Tool
        {
            Output = output,
            Error = error,
            Variable = _ => null,
            Connector = TestNetwork.Instance,
        };
        var watching = tool.RunAsync(CommandLine(server, "watch", ""), interrupted.Token);
        await error.Seen.WaitAsync(TestServer.Patience);
        await SucceedsAsync(server, "mkdir", @"\new");
        using (var limit = new CancellationTokenSource(TestServer.Patience))
        {
            while (!Encoding.UTF8.GetString(output.ToArray()).Contains($"{"added",-13} new", StringComparison.Ordinal))
            {
                await Task.Delay(20, limit.Token);
            }
        }

        await interrupted.CancelAsync();
        Assert.Equal(0, await watching.WaitAsync(TestServer.Patience));
    }

    private static string[] CommandLine(TestServer server, string command, string path) =>
    [
        command, $@"\\{server.Address}\{TestServer.Share}{path}",
        "--user", TestServer.User, "--password", TestServer.Password,
    ];

    private static async Task<string> SucceedsAsync(
        TestServer server, string command, string path, params string[] more)
    {
        var (code, output, error) = await RunAsync([.. CommandLine(server, command, path), .. more]);
        Assert.True(code == 0, error);
        return output;
    }

    internal static async Task<(int Code, string Output, string Error)> RunAsync(string[] args)
    {
        using var output = new MemoryStream();
        var error = new StringWriter();
        var tool = new Tool
        {
            Output = output,
            Error = error,
            Variable = _ => null,
            Connector = TestNetwork.Instance,
        };
        var code = await tool.RunAsync(args).WaitAsync(TestServer.Patience);
        return (code, Encoding.UTF8.GetString(output.ToArray()), error.ToString());
    }

    /// <summary>Tells when a text was written.</summary>
    private sealed class SignalWriter(string text) : StringWriter
    {
        private readonly TaskCompletionSource _seen = new();

        public Task Seen => _seen.Task;

        public override Task WriteLineAsync(string? value)
        {
            if (value?.Contains(text, StringComparison.Ordinal) == true)
            {
                _seen.TrySetResult();
            }

            return base.WriteLineAsync(value);
        }
    }
}

public class ArgumentsTests
{
    [Theory]
    [InlineData("missing command")]
    [InlineData("unknown command", "steal", @"\\files\data", "-u", "me")]
    [InlineData("missing", "ls", "-u", "me")]
    [InlineData("second path", "put", @"\\files\data\a", "-u", "me")]
    [InlineData("too many", "ls", @"\\files\data", "more", "-u", "me")]
    [InlineData("unknown option", "ls", @"\\files\data", "-u", "me", "--verbos")]
    [InlineData("needs a value", "ls", @"\\files\data", "-u")]
    [InlineData("--current-user", "ls", @"\\files\data")]
    [InlineData("--current-user", "ls", @"\\files\data", "-u", "")]
    [InlineData("--current-user", "ls", @"\\files\data", "-u", "me", "--current-user")]
    [InlineData("--anonymous", "ls", @"\\files\data", "--anonymous", "-u", "me")]
    [InlineData("--anonymous", "ls", @"\\files\data", "--anonymous", "-p", "secret")]
    [InlineData("--kdc", "ls", @"\\files\data", "--current-user", "--kdc", "tcp://dc.example.com")]
    [InlineData("cannot read", "ls", @"\\files\data", "-u", "me", "--kdc-ca", "no-such-file.pem")]
    [InlineData("needs a URL", "ls", @"\\files\data", "-u", "me", "--kdc", "dc")]
    [InlineData("negotiate, kerberos, ntlm", "ls", @"\\files\data", "-u", "me", "--package", "1")]
    [InlineData("auto, sspi-rs, system", "ls", @"\\files\data", "-u", "me", "--sspi", "windows")]
    [InlineData("dialect", "ls", @"\\files\data", "-u", "me", "--min", "4")]
    [InlineData("above", "ls", @"\\files\data", "-u", "me", "--min", "3.1.1", "--max", "2.1")]
    public async Task RefusesWrongCommandLines(string message, params string[] args)
    {
        var (code, output, error) = await ToolTests.RunAsync(args);
        Assert.Equal(2, code);
        Assert.Empty(output);
        Assert.Contains(message, error.Split('\n')[0]);
    }

    /// <summary>What may be a password stays out of the error, which a script may log.</summary>
    [Theory]
    [InlineData("unknown option --password...", "--password=secret")]
    [InlineData("unknown option -p...", "-psecret")]
    [InlineData("unknown option -p...", "-p=secret")]
    [InlineData("one argument too many", "ls", "-p", "my", "secret")]
    [InlineData("unknown command", "-p", "my", "secret", "ls")]
    public async Task ErrorsDoNotShowTheValueOfAnOption(string message, params string[] args)
    {
        var (code, _, error) = await ToolTests.RunAsync(["-u", "me", .. args, @"\\files\data"]);
        Assert.Equal(2, code);
        Assert.Equal($"error: {message}", error.Split('\n')[0].TrimEnd());
        Assert.DoesNotContain("secret", error.Replace(Arguments.Usage, "", StringComparison.Ordinal));
    }

    [Fact]
    public async Task PrintsTheUsage()
    {
        var (code, output, error) = await ToolTests.RunAsync(["--help"]);
        Assert.Equal((0, Arguments.Usage, ""), (code, output, error));
    }

    [Fact]
    public void ReadsTheOptions()
    {
        var args = Arguments.Parse(
            [
                "ls", @"\\files:4445\data\docs", "-u", @"EXAMPLE\me", "--kdc", "https://gateway.example.com/KdcProxy",
                "--spn", "cifs/other", "--host", "192.0.2.1", "--package", "kerberos", "--no-compression", "--min", "3",
            ],
            name => name == "IRONSMB_PASSWORD" ? "from the environment" : null);
        Assert.Equal(("files", 4445, "docs"), (args.Path.Server, args.Options.Port, args.Path.Path));
        Assert.Equal("192.0.2.1", args.Options.Host);
        Assert.Empty(args.Options.Compression);
        Assert.Equal([Dialect.Smb30, Dialect.Smb302, Dialect.Smb311], args.Options.Dialects.Order());
        Assert.Equal("from the environment", args.Credential.Credential!.Password);
        Assert.Equal("cifs/other", args.Credential.ServicePrincipalName);
        Assert.Equal("gateway.example.com", args.Credential.KdcUrl!.Host);
    }

    [Theory]
    [InlineData(null, SecurityBackend.Auto)]
    [InlineData("auto", SecurityBackend.Auto)]
    [InlineData("sspi-rs", SecurityBackend.Portable)]
    [InlineData("SYSTEM", SecurityBackend.System)]
    public void ReadsTheSecurityLibrary(string? name, SecurityBackend expected)
    {
        string[] option = name is null ? [] : ["--sspi", name];
        foreach (var user in new[] { new[] { "-u", "me" }, ["--current-user"] })
        {
            var args = Arguments.Parse(["ls", @"\\files\data", .. user, .. option], _ => "from the environment");
            Assert.Equal(expected, args.Credential.Backend);
        }
    }

    [Fact]
    public void ReadsTheAnonymousUser()
    {
        var args = Arguments.Parse(["shares", @"\\files", "--anonymous"], _ => "from the environment");
        Assert.True(args.Credential.IsAnonymous);
    }

    /// <summary>The names on a server must not steer the terminal.</summary>
    [Fact]
    public void MakesTextsPrintable() => Assert.Equal("a?[2Jb?é", Tool.Printable("a\u001b[2Jb\u202eé"));
}
