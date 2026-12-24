using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Server;
using Devolutions.IronSsh.Sftp;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>
/// What people do with OpenSSH's programs, which are next to <c>IRONSSH_TEST_OPENSSH</c>, with the test server and through the
/// proxy.
/// </summary>
public class OpenSshSuiteTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromMinutes(2);

    /// <summary>The certificates of both sides: no key is known, only the authorities.</summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Certificates(bool isProxy)
    {
        using var setup = new Setup(isProxy);
        setup.WriteUserCertificate();
        var strict = setup.WithHostAuthority("127.0.0.1");
        Assert.Equal("hello", await setup.RunAsync("ssh", [.. strict, "user@127.0.0.1", "echo hello"]));

        // Not for another host.
        var other = await setup.TryRunAsync(
            "ssh", [.. setup.WithHostAuthority("192.0.2.1"), "user@127.0.0.1", "echo hello"], null);
        Assert.NotEqual(0, other.Code);
        Assert.Contains("Host key verification failed", other.Errors);
    }

    /// <summary>A large file each way, while both sides renew the keys every megabyte, with each kind of framing.</summary>
    [SkippableTheory]
    [InlineData(false, "aes256-gcm@openssh.com", "yes")]
    [InlineData(false, "aes128-ctr", "no")]
    [InlineData(true, "aes256-ctr", "yes")]
    [InlineData(true, "aes128-gcm@openssh.com", "no")]
    public async Task FilesWithNewKeys(bool isProxy, string cipher, string compression)
    {
        using var setup = new Setup(isProxy);
        var contents = new byte[40 << 20];
        new Random(1).NextBytes(contents.AsSpan(0, contents.Length / 2));
        await File.WriteAllBytesAsync(setup.PathOf("up"), contents);
        string[] options = ["-o", "RekeyLimit=1M", "-o", $"Ciphers={cipher}", "-o", $"Compression={compression}"];
        await setup.RunAsync(
            "sftp",
            [.. options, "-b", "-", "user@127.0.0.1"],
            "mkdir d\nput up d/file\nls -l d\nrename d/file d/renamed\nget d/renamed down\nrm d/renamed\nrmdir d\n");
        var received = await File.ReadAllBytesAsync(setup.PathOf("down"));
        Assert.True(contents.AsSpan().SequenceEqual(received), "changed");
        Assert.Equal(["/"], setup.Files.Nodes.Keys);

        await setup.RunAsync("scp", [.. options, "up", "user@127.0.0.1:copy"]);
        Assert.True(contents.AsSpan().SequenceEqual(((MemoryNode.File)setup.Files.Find("/copy")!).Contents), "changed");
    }

    /// <summary>
    /// Trees with their modes and times, resumed transfers, and small and large requests, with files on the disk.
    /// </summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    [UnsupportedOSPlatform("windows")]
    public async Task TreesAndResumedTransfers(bool isProxy)
    {
        Skip.If(OperatingSystem.IsWindows(), "modes");
        using var setup = new Setup(isProxy);
        var root = setup.PathOf("root");
        Directory.CreateDirectory(root);
        setup.CreateFileSystem = () => new LocalFileSystem(root);

        var data = new byte[5_000_001];
        new Random(1).NextBytes(data);
        var source = setup.PathOf("tree");
        Directory.CreateDirectory(Path.Combine(source, "sub", "empty"));
        foreach (var (name, contents, mode) in ((string, byte[], int)[])
        [
            ("big", data, 0x1A0), ("nothing", [], 0x180), ("sub/read only", data[..100_000], 0x100),
            ("sub/données 文件", data[..1], 0x1ED),
        ])
        {
            await File.WriteAllBytesAsync(Path.Combine(source, name), contents);
            File.SetUnixFileMode(Path.Combine(source, name), (UnixFileMode)mode);
        }

        File.SetUnixFileMode(Path.Combine(source, "sub"), (UnixFileMode)0x1E8);
        var time = DateTime.UnixEpoch.AddSeconds(1_000_000_000);
        foreach (var name in (string[])["big", "sub/read only", "sub/empty", "sub", ""])
        {
            time = time.AddSeconds(1);
            Directory.SetLastWriteTimeUtc(Path.Combine(source, name), time);
        }

        var expected = ReadTree(source);
        var i = 0;
        foreach (var options in (string[][])[[], ["-B", "261120", "-R", "128"], ["-B", "1000", "-R", "3"]])
        {
            i++;
            await File.WriteAllBytesAsync(Path.Combine(root, $"up{i}"), data[..2_500_000]);
            await File.WriteAllBytesAsync(setup.PathOf($"down{i}"), data[..2_500_000]);
            var output = await setup.RunAsync(
                "sftp",
                [.. options, "-b", "-", "user@127.0.0.1"],
                $"put -rp tree /tree{i}\nget -rp /tree{i} back{i}\nreput tree/big /up{i}\nreget /tree{i}/big down{i}\n"
                + $"ls -la /tree{i}/sub\nls -1 /tree{i}/*g\nchmod 604 /up{i}\n");
            Assert.Contains("données 文件", output, StringComparison.Ordinal);
            Assert.Equal(expected, ReadTree(Path.Combine(root, $"tree{i}")));
            Assert.Equal(expected, ReadTree(setup.PathOf($"back{i}")));
            Assert.Equal(data, await File.ReadAllBytesAsync(Path.Combine(root, $"up{i}")));
            Assert.Equal(data, await File.ReadAllBytesAsync(setup.PathOf($"down{i}")));
            Assert.Equal((UnixFileMode)0x184, File.GetUnixFileMode(Path.Combine(root, $"up{i}")));
        }

        // Each name with its mode, time and contents.
        static string[] ReadTree(string path) =>
        [
            .. Directory.EnumerateFileSystemEntries(path, "*", SearchOption.AllDirectories).Append(path)
                .Select(entry => $"{Path.GetRelativePath(path, entry)} {File.GetUnixFileMode(entry)} "
                    + $"{File.GetLastWriteTimeUtc(entry).Ticks / TimeSpan.TicksPerSecond} "
                    + (Directory.Exists(entry) ? "" : Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(entry)))))
                .Order(StringComparer.Ordinal),
        ];
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Forwardings(bool isProxy)
    {
        using var setup = new Setup(isProxy);
        var greeting = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var target = new TcpServer(async stream => greeting.TrySetResult(await stream.ReadToEndAsync()));
        var (local, socks) = (FreePort(), FreePort());
        using var process = setup.Start(
            "ssh",
            [
                "-N", "-o", "ExitOnForwardFailure=yes", "-L", $"127.0.0.1:{local}:echo:7", "-D", $"127.0.0.1:{socks}",
                "-R", $"8022:127.0.0.1:{target.Port}", "user@127.0.0.1",
            ]);

        // The server connects to a remote forwarding as soon as it has it.
        Assert.Equal("forwarded to localhost:8022\n", await greeting.Task.WaitAsync(Limit));

        // Several connections at once, larger than the window.
        await Task.WhenAll(Enumerable.Range(0, 4).Select(async i =>
        {
            using var client = await ConnectAsync(i % 2 == 0 ? local : socks);
            var stream = client.GetStream();
            if (i % 2 != 0)
            {
                await stream.WriteAsync((byte[])[5, 1, 0, 5, 1, 0, 3, 4, .. "echo"u8, 0, 7]);
                var answer = await stream.ReadBytesAsync(12);
                Assert.Equal([5, 0, 5, 0], answer[..4]);
            }

            var data = new byte[(3 << 20) + i];
            new Random(i).NextBytes(data);
            var writing = Task.Run(async () =>
            {
                await stream.WriteAsync(data);
                client.Client.Shutdown(SocketShutdown.Send);
            });
            var received = new MemoryStream();
            await stream.CopyToAsync(received).WaitAsync(Limit);
            await writing;
            Assert.True(data.AsSpan().SequenceEqual(received.ToArray()), "changed");
        }));

        // The SOCKS server of ssh as a proxy of this client.
        foreach (var kind in (ProxyKind[])[ProxyKind.Socks4a, ProxyKind.Socks5])
        {
            var proxy = new ProxyConnector(kind, "127.0.0.1", socks);
            await using (var stream = (await proxy.ConnectAsync("echo", 7).AsTask().WaitAsync(Limit)).Stream)
            {
                await stream.WriteAsync("proxied"u8.ToArray());
                Assert.Equal("proxied"u8.ToArray(), await stream.ReadBytesAsync(7));
            }

            var error = await Assert.ThrowsAsync<SshException>(() => proxy.ConnectAsync("other", 7).AsTask().WaitAsync(Limit));
            Assert.Contains($"the proxy 127.0.0.1:{socks} ", error.Message, StringComparison.Ordinal);
        }

        Assert.Equal("through", await setup.RunAsync("ssh", ["-W", "echo:7", "user@127.0.0.1"], "through"));
    }

    /// <summary>What only the programs for Unix have: the agent, sockets in the file system, and a shared connection.</summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AgentSocketsAndSharing(bool isProxy)
    {
        if (OperatingSystem.IsWindows())
        {
            throw new SkipException("only for Unix");
        }

        using var setup = new Setup(isProxy);
        var agentSocket = setup.PathOf("agent");
        using var agent = setup.Start("ssh-agent", ["-D", "-a", agentSocket], hasOptions: false);
        await WaitForAsync(agentSocket);
        await setup.RunAsync("ssh-add", ["id"], hasOptions: false, agent: agentSocket);
        File.Delete(setup.PathOf("id"));

        // The agent has the only copy of the key, and the server asks it for its keys.
        Assert.Equal(
            "a comment", await setup.RunAsync("ssh", ["-A", "user@127.0.0.1", "ssh-add"], agent: agentSocket));
        Assert.Equal("no agent", (await setup.TryRunAsync(
            "ssh", ["-a", "user@127.0.0.1", "ssh-add"], null, agent: agentSocket)).Output.Trim());

        var greeting = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var target = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        target.Bind(new UnixDomainSocketEndPoint(setup.PathOf("target")));
        target.Listen();
        _ = Task.Run(async () =>
        {
            using var accepted = await target.AcceptAsync();
            greeting.TrySetResult(await new NetworkStream(accepted).ReadToEndAsync());
        });
        string[] shared = ["-o", $"ControlPath={setup.PathOf("shared")}"];
        using var process = setup.Start(
            "ssh",
            [
                .. shared, "-M", "-N", "-L", $"{setup.PathOf("local")}:/run/echo.sock",
                "-R", $"/run/remote.sock:{setup.PathOf("target")}", "user@127.0.0.1",
            ],
            agent: agentSocket);
        Assert.Equal("forwarded to /run/remote.sock\n", await greeting.Task.WaitAsync(Limit));
        using var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await client.ConnectAsync(new UnixDomainSocketEndPoint(setup.PathOf("local")));
        await client.SendAsync("ping"u8.ToArray());
        Assert.Equal("ping"u8.ToArray(), await new NetworkStream(client).ReadBytesAsync(4).WaitAsync(Limit));

        // Many commands in one connection, at once.
        await WaitForAsync(setup.PathOf("shared"));
        var outputs = await Task.WhenAll(Enumerable.Range(0, 8).Select(
            i => setup.RunAsync("ssh", [.. shared, "user@127.0.0.1", $"echo {i}"])));
        Assert.Equal(Enumerable.Range(0, 8).Select(i => $"{i}"), outputs);
    }

    private static async Task<TcpClient> ConnectAsync(int port)
    {
        for (var attempt = 0; ; attempt++)
        {
            var client = new TcpClient();
            try
            {
                await client.ConnectAsync(IPAddress.Loopback, port);
                return client;
            }
            catch (SocketException) when (attempt < 100)
            {
                client.Dispose();
                await Task.Delay(100);
            }
        }
    }

    private static async Task WaitForAsync(string path)
    {
        for (var attempt = 0; !File.Exists(path); attempt++)
        {
            Assert.True(attempt < 600, $"no {path}");
            await Task.Delay(100);
        }
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    /// <summary>A server, perhaps behind a proxy, and a directory for the programs, with their key in <c>id</c>.</summary>
    private sealed class Setup : IDisposable
    {
        private readonly string _programs;
        private readonly DirectoryInfo _directory;
        private readonly UserKey _authority = UserKey.Generate(NativeAlgorithms.Ed25519);
        private readonly UserKey _key = UserKey.Generate(NativeAlgorithms.Ed25519, "a comment");
        private readonly TcpServer _server;

        public Setup(bool isProxy)
        {
            var program = Live.Require("IRONSSH_TEST_OPENSSH");
            _programs = Path.GetDirectoryName(program)!;
            _directory = Directory.CreateTempSubdirectory("ironssh-openssh-");
            Write("id", _key.ExportOpenSsh());
            Write("known", "");
            var front = ClientFixture.ServerConfig(_key) with
            {
                HostCertificates = [HostCertificate()],
                TrustedUserAuthorities = [_authority.PublicKeyBlob],
                RekeyAfterBytes = 1 << 20,
            };
            var back = ClientFixture.ServerConfig() with { RekeyAfterBytes = 1 << 20 };
            _server = new TcpServer(stream => isProxy
                ? new SshProxy(front).ServeAsync(stream, new Filter(this, back))
                : new SshServer(front, ServeSubsystem).ServeAsync(stream));
        }

        public MemoryFileSystem Files { get; } = new();

        /// <summary>What a session serves, instead of <see cref="Files"/>.</summary>
        public Func<SftpFileSystem>? CreateFileSystem { get; set; }

        public string PathOf(string name) => Path.Combine(_directory.FullName, name);

        public void WriteUserCertificate()
        {
            var options = UserCertificateOptions.Create("id", ["user"], TimeSpan.FromHours(1));
            Write("id-cert.pub", _authority.SignUserCertificate(
                HostKey.Parse(_key.PublicKeyBlob, NativeAlgorithms.Default), options) + "\n");
        }

        public string[] WithHostAuthority(string host)
        {
            Write("authorities", $"@cert-authority [{host}]:{_server.Port} {_authority.AuthorizedKeyLine}\n");
            return ["-o", "StrictHostKeyChecking=yes", "-o", $"UserKnownHostsFile={PathOf("authorities")}"];
        }

        public async Task<string> RunAsync(
            string program, string[] arguments, string? input = null, bool hasOptions = true, string? agent = null)
        {
            var (code, output, errors) = await TryRunAsync(program, arguments, input, hasOptions, agent);
            Assert.True(code == 0, $"{program} {string.Join(' ', arguments)}: {code}\n{output}\n{errors}");
            return output.Trim();
        }

        public async Task<(int Code, string Output, string Errors)> TryRunAsync(
            string program, string[] arguments, string? input, bool hasOptions = true, string? agent = null)
        {
            using var process = Start(program, arguments, hasOptions, agent);
            await process.Process.StandardInput.WriteAsync(input);
            process.Process.StandardInput.Close();
            await process.Process.WaitForExitAsync().WaitAsync(Limit);
            return (process.Process.ExitCode, await process.Output, await process.Errors);
        }

        /// <summary>Runs a program until it is disposed of. The first of its options wins, so these come last.</summary>
        public RunningProgram Start(string program, string[] arguments, bool hasOptions = true, string? agent = null)
        {
            string[] options = hasOptions
                ?
                [
                    "-F", "none", "-o", "BatchMode=yes", "-o", $"IdentityFile={PathOf("id")}",
                    "-o", $"Port={_server.Port}",
                ]
                : [];
            string[] defaults = hasOptions
                ? ["-o", "StrictHostKeyChecking=no", "-o", $"UserKnownHostsFile={PathOf("known")}", "-o", "LogLevel=ERROR"]
                : [];
            var at = arguments.Contains("StrictHostKeyChecking=yes") ? [] : defaults;
            var info = new ProcessStartInfo(Path.Combine(_programs, program), [.. options, .. at, .. arguments])
            {
                WorkingDirectory = _directory.FullName,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            info.Environment.Remove("SSH_AUTH_SOCK");
            if (agent is not null)
            {
                info.Environment["SSH_AUTH_SOCK"] = agent;
            }

            return new RunningProgram(Process.Start(info)!);
        }

        public void Dispose()
        {
            _server.Dispose();
            _directory.Delete(recursive: true);
        }

        private bool ServeSubsystem(string name, Stream stream)
        {
            if (name == "sftp")
            {
                _ = Task.Run(() => SftpClientTests.ServeAsync(stream, new SftpServer(CreateFileSystem?.Invoke() ?? Files), reverses: false));
                return true;
            }

            return false;
        }

        private void Write(string name, string text)
        {
            File.WriteAllText(PathOf(name), text);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(PathOf(name), UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }

        /// <summary>The certificate of the server's key, for 127.0.0.1.</summary>
        private byte[] HostCertificate() => Crypto.KeyTests.Write(writer =>
        {
            const string type = "ssh-ed25519";
            writer.WriteSshString(type + KeyType.CertificateSuffix);
            writer.WriteSshBytes(new byte[32]);
            writer.WriteBytes(ClientFixture.HostKey.PublicKeyBlob.AsSpan(4 + type.Length));
            writer.WriteUInt64BigEndian(1);
            writer.WriteUInt32BigEndian(2);
            writer.WriteSshString("host");
            writer.WriteSshBytes(Crypto.KeyTests.Write(list => list.WriteSshString("127.0.0.1")));
            writer.WriteUInt64BigEndian(0);
            writer.WriteUInt64BigEndian(ulong.MaxValue);
            writer.WriteSshBytes([]);
            writer.WriteSshBytes([]);
            writer.WriteSshBytes([]);
            writer.WriteSshBytes(_authority.PublicKeyBlob);
            writer.WriteSshBytes(_authority.Sign(type, writer.ToArray()));
        });

        /// <summary>Takes the key and its certificates, and logs in behind with a password that the client does not have.</summary>
        private sealed class Filter(Setup setup, ServerConfig back) : ProxyFilter
        {
            public override ValueTask<ProxyUpstream?> AuthenticateAsync(
                string userName, AuthAttempt attempt, CancellationToken cancellationToken)
            {
                var isAccepted = userName == "user" && attempt is AuthAttempt.PublicKey { Key: var blob }
                    && HostKey.Parse(blob, NativeAlgorithms.Default) is var key
                    && key.PublicKeyBlob.AsSpan().SequenceEqual(setup._key.PublicKeyBlob);
                return ValueTask.FromResult(isAccepted
                    ? new ProxyUpstream(ClientFixture.Serve(back, setup.ServeSubsystem), ClientFixture.Options().Config)
                    : null);
            }
        }
    }

    private sealed class RunningProgram(Process process) : IDisposable
    {
        public Process Process => process;

        public Task<string> Output { get; } = process.StandardOutput.ReadToEndAsync();

        public Task<string> Errors { get; } = process.StandardError.ReadToEndAsync();

        public void Dispose()
        {
            if (!process.HasExited)
            {
                process.Kill();
                process.WaitForExit();
            }

            process.Dispose();
        }
    }
}
