using System.Diagnostics;
using System.Net;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>
/// The Rust client against the server of this library. The client is the command-line tool
/// (<c>cargo build -p ironsmb-cli</c>) that <see cref="Variable"/> names; the tests are skipped without it.
/// </summary>
public class RustClientTests
{
    private const string Variable = "IRONSMB_TEST_RUST_CLIENT";

    [SkippableTheory]
    [InlineData("2.0.2")]
    [InlineData("2.1")]
    [InlineData("3.0")]
    [InlineData("3.0.2")]
    [InlineData("3.1.1")]
    public async Task UsesFiles(string dialect)
    {
        await using var server = LocalServer.Start();
        string[] options =
        [
            "--min", dialect, "--max", dialect, "--host", "127.0.0.1", "--spn", "cifs/files.example.com",
        ];
        Assert.Contains(dialect, await RunAsync(server, "info", "", options), StringComparison.Ordinal);
        var content = string.Concat(Enumerable.Range(0, 300_000).Select(index => (char)('a' + (index % 23))));
        var local = server.PathOf("local.txt");
        await File.WriteAllTextAsync(local, content);
        await RunAsync(server, "mkdir", @"\one\two", options);
        await RunAsync(server, "put", @"\one\two\file.txt", [local, .. options]);
        Assert.Equal(content, await File.ReadAllTextAsync(server.PathOf("one/two/file.txt")));
        Assert.Equal(content, await RunAsync(server, "cat", @"\one\two\file.txt", options));
        var metadata = await RunAsync(server, "stat", @"\one\two\file.txt", options);
        Assert.Contains("300000", metadata, StringComparison.Ordinal);
        await RunAsync(server, "mv", @"\one\two\file.txt", [@"one\moved.txt", .. options]);
        var listing = await RunAsync(server, "ls", @"\one", options);
        Assert.Contains("moved.txt", listing, StringComparison.Ordinal);
        Assert.Contains("two", listing, StringComparison.Ordinal);
        await RunAsync(server, "rm", @"\one\moved.txt", options);
        await RunAsync(server, "rmdir", @"\one\two", options);
        Assert.Empty(Directory.GetFileSystemEntries(server.PathOf("one")));
    }

    [SkippableFact]
    public async Task EncryptsAndCompresses()
    {
        await using var server = LocalServer.Start(new() { EncryptSessions = true });
        var content = string.Concat(Enumerable.Repeat("the same line again\n", 20_000));
        await File.WriteAllTextAsync(server.PathOf("big.txt"), content);
        Assert.Equal(content, await RunAsync(server, "cat", @"\big.txt", "--compress", "--encrypt", "required"));
    }

    [SkippableFact]
    public async Task ListsShares()
    {
        await using var server = LocalServer.Start();
        var shares = await RunAsync(server, "shares", "");
        Assert.Contains(TestServer.Share, shares, StringComparison.Ordinal);
        Assert.Contains("IPC$", shares, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task LogsInAsNobodyAndAsAGuest()
    {
        await using var server = LocalServer.Start(new() { AllowAnonymous = true, UnknownUsersAreGuests = true });
        await File.WriteAllTextAsync(server.PathOf("a.txt"), "content");
        string[][] logins = [["--anonymous"], ["--user", "visitor", "--password", "x", "--sspi", "sspi-rs"]];
        foreach (var login in logins)
        {
            Assert.Equal("content", await RunAsync(server.Address, "cat", @"data\a.txt", login));
        }
    }

    [SkippableFact]
    public async Task FollowsDfsLinks()
    {
        await using var target = LocalServer.Start();
        await using var server = LocalServer.Start(new()
        {
            Minimum = Dialect.Smb30,
            Shares =
            [
                new(TestServer.Share),
                new("dfs")
                {
                    Subdirectory = "root",
                    DfsRoot = true,
                    Links = [("docs", [@"\\127.0.0.1\data\docs"])],
                },
            ],
        });
        var resolved = await RunAsync(server, "resolve", @"\docs\a.txt", "dfs", []);
        Assert.Contains(@"\\127.0.0.1\data\docs\a.txt", resolved, StringComparison.Ordinal);
    }

    private static Task<string> RunAsync(
        TestServer server, string command, string path, params string[] options) =>
        RunAsync(server, command, path, TestServer.Share, options);

    private static Task<string> RunAsync(
        TestServer server, string command, string path, string share, string[] options) => RunAsync(
            server.Address, TestServer.User, TestServer.Password, command, $@"{share}{path}", options);

    /// <summary>Runs a command on <c>share\path</c>; returns what it printed.</summary>
    internal static Task<string> RunAsync(
        IPEndPoint address, string user, string password, string command, string path, params string[] options) =>
        RunAsync(
            address,
            command,
            path,
            [.. options, "--user", user, "--password", password, "--sspi", "sspi-rs"]);

    private static async Task<string> RunAsync(IPEndPoint address, string command, string path, string[] options)
    {
        var program = Environment.GetEnvironmentVariable(Variable);
        Skip.If(string.IsNullOrEmpty(program), $"{Variable} is not set");
        string[] arguments = [command, $@"\\{address}\{path}", .. options];
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo(program!, arguments)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            },
        };
        process.Start();
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TestServer.Patience);
        Assert.True(process.ExitCode == 0, $"{command}: {await errors}");
        return await output;
    }
}
