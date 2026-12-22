using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Server;
using Devolutions.IronSsh.Sftp;
using Devolutions.IronSsh.Tests.Client;
using Devolutions.IronSsh.Tests.Proxy;
using Xunit;

namespace Devolutions.IronSsh.Tests;

/// <summary>
/// The Rust client and proxy (<c>cargo build -p ironssh-tokio --examples</c>) with this implementation on the other side.
/// <c>IRONSSH_TEST_RUST_EXAMPLES</c> names their directory.
/// </summary>
public class RustTests
{
    private static Process Start(string name, Dictionary<string, string> variables, params string[] args)
    {
        var path = Path.Combine(
            Live.Require("IRONSSH_TEST_RUST_EXAMPLES"), OperatingSystem.IsWindows() ? $"{name}.exe" : name);
        var start = new ProcessStartInfo(path, args) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var (variable, value) in variables)
        {
            start.Environment[variable] = value;
        }

        return Process.Start(start)!;
    }

    private static async Task<(int Code, string Output, string Errors)> ExecuteAsync(
        int port, string user, string password, string command)
    {
        using var process = Start(
            "exec",
            new()
            {
                ["IRONSSH_SERVER"] = $"127.0.0.1:{port}",
                ["IRONSSH_USER"] = user,
                ["IRONSSH_PASSWORD"] = password,
            },
            command);
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(ClientFixture.Limit);
        return (process.ExitCode, await output, await errors);
    }

    [SkippableFact]
    public async Task TheRustClientWithThisServer()
    {
        using var server = new TcpServer(stream => new SshServer(ClientFixture.ServerConfig()).ServeAsync(stream));
        Assert.Equal((0, "from Rust\n", ""), await ExecuteAsync(server.Port, "user", "secret", "echo from Rust"));
        Assert.Equal(3, (await ExecuteAsync(server.Port, "user", "secret", "exit 3")).Code);
        var flood = await ExecuteAsync(server.Port, "user", "secret", "flood 6291456");
        Assert.Equal((0, 6 << 20), (flood.Code, flood.Output.Length));
        Assert.Contains("authentication", (await ExecuteAsync(server.Port, "user", "wrong", "echo")).Errors);
    }

    [SkippableFact]
    public async Task TheRustClientThroughThisProxy()
    {
        var fixture = new ProxyFixture();
        using var proxy = new TcpServer(async stream =>
        {
            var client = fixture.Serve();
            _ = stream.CopyToAsync(client);
            await client.CopyToAsync(stream);
        });
        Assert.Equal((0, "both\n", ""), await ExecuteAsync(proxy.Port, "alice", "proxy-pass", "echo both"));
        await fixture.ExpectAsync("login password");
        await fixture.ExpectAsync("exit ExitStatus");
    }

    /// <summary>
    /// The Rust proxy between this client and this server: its server and client sides, and its reading of SFTP, all at once.
    /// </summary>
    [SkippableFact]
    public async Task ThisClientThroughTheRustProxy()
    {
        using var server = new TcpServer(stream => new SshServer(ClientFixture.ServerConfig(), (name, channel) =>
        {
            _ = Task.Run(() => SftpClientTests.ServeAsync(channel, new SftpServer(new MemoryFileSystem())));
            return name == "sftp";
        }).ServeAsync(stream));
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        using var process = Start("proxy", new()
        {
            ["IRONSSH_SERVER"] = $"127.0.0.1:{server.Port}",
            ["IRONSSH_USER"] = "user",
            ["IRONSSH_PASSWORD"] = "secret",
            ["IRONSSH_PROXY_PASSWORD"] = "proxy-pass",
            ["IRONSSH_PROXY_LISTEN"] = $"127.0.0.1:{port}",
            ["IRONSSH_PROXY_DENY"] = "forbidden",
        });
        try
        {
            Assert.Contains("listening", await process.StandardError.ReadLineAsync().WaitAsync(ClientFixture.Limit));
            var log = process.StandardError.ReadToEndAsync();
            await using (var client = await SshClient.ConnectAsync("127.0.0.1", port, ProxyFixture.Alice()))
            {
                Assert.Equal(("through Rust\n", 0u), await client.RunAsync("echo through Rust"));
                await Assert.ThrowsAsync<SshException>(() => client.StartAsync("echo forbidden"));
                Assert.Equal(6 << 20, (await client.RunAsync("flood 6291456")).Output.Length);

                var data = new byte[3 << 20];
                Random.Shared.NextBytes(data);
                await using var sftp = await client.OpenSftpAsync();
                await sftp.WriteFileAsync("/data", data).WaitAsync(ClientFixture.Limit);
                client.Rekey();
                Assert.Equal(data, await sftp.ReadFileAsync("/data").WaitAsync(ClientFixture.Limit));

                using var listener = await client.ListenAsync("127.0.0.1", 0);
                var connection = (await listener.AcceptAsync().WaitAsync(ClientFixture.Limit))!;
                Assert.Equal(
                    $"forwarded to 127.0.0.1:{listener.Port}\n", await connection.Channel.StandardOutput.ReadToEndAsync());
            }

            process.Kill();
            Assert.Contains("refused", await log);
        }
        finally
        {
            process.Kill();
        }
    }
}
