using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Sftp;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>The client with OpenSSH's server; see <see cref="OpenSshServer"/>.</summary>
public class OpenSshServerTests
{
    private const string EveryAlgorithm = """
        KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group-exchange-sha256
        Ciphers +aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc
        MACs +hmac-sha1,hmac-sha1-etm@openssh.com
        HostKeyAlgorithms +ssh-rsa
        PubkeyAcceptedAlgorithms +ssh-rsa
        """;

    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    private static async Task CheckAsync(SshClient client)
    {
        var result = await client.ExecuteAsync("echo ok; exit 3").WaitAsync(Limit);
        Assert.Equal(("ok\n", 3u), (Encoding.UTF8.GetString(result.Output), result.Exit.Status));
    }

    private static async Task RefusedAsync(SshError error, Func<Task<SshClient>> connect)
    {
        var exception = await Assert.ThrowsAsync<SshException>(async () =>
        {
            await using var client = await connect();
        });
        Assert.Equal(error, exception.Error);
    }

    // ---- Algorithms ----

    /// <summary>Each algorithm that both have, on its own, with a second key exchange.</summary>
    [SkippableFact]
    public async Task EachAlgorithm()
    {
        using var rsa = UserKey.Generate(KeyType.Rsa);
        UserKey[] ecdsa =
            [UserKey.Generate(KeyType.EcdsaNistP256), UserKey.Generate(KeyType.EcdsaNistP384), UserKey.Generate(KeyType.EcdsaNistP521)];
        using var server = await OpenSshServer.StartAsync(
            $"{EveryAlgorithm}\nHostKey {{0}}/rsa\nHostKey {{0}}/ec0\nHostKey {{0}}/ec1\nHostKey {{0}}/ec2\nHostKey {{0}}/host",
            [("rsa", rsa.ExportOpenSsh()), .. ecdsa.Select((key, i) => ($"ec{i}", key.ExportOpenSsh()))]);
        await File.AppendAllLinesAsync(server.GetPath("authorized"), [rsa.AuthorizedKeyLine, .. ecdsa.Select(key => key.AuthorizedKeyLine)]);
        var every = NativeAlgorithms.Default.WithLegacy();
        var aes = every.Ciphers.First(cipher => !cipher.IsAead);
        var config = server.Config() with { HostKeyPolicy = new HostKeyPolicy.AcceptAny(), Algorithms = every };
        (string Name, ClientConfig Config)[] cases =
        [
            .. every.KexMethods.Select(kex => (kex.Name, config with { Algorithms = every with { KexMethods = [kex] } })),
            .. every.Ciphers.Select(cipher => (cipher.Name, config with { Algorithms = every with { Ciphers = [cipher] } })),
            .. every.Macs.Select(mac => (mac.Name, config with { Algorithms = every with { Macs = [mac], Ciphers = [aes] } })),
            .. every.SignatureAlgorithms.Select(name => (name, config with { HostKeyAlgorithms = NameList.Create([name]) })),
            .. ecdsa.Append(rsa).Select(key => (
                $"login with {key.KeyType}", config with { Credentials = config.Credentials with { PrivateKeys = [key] } })),
        ];
        var (tested, failures) = (0, new List<string>());
        await Parallel.ForEachAsync(cases, new ParallelOptions { MaxDegreeOfParallelism = 6 }, async (item, _) =>
        {
            try
            {
                await using var client = await SshClient.ConnectAsync("127.0.0.1", server.Port, new SshClientOptions(item.Config));
                await CheckAsync(client);
                client.Rekey();
                await CheckAsync(client);
                Interlocked.Increment(ref tested);
            }
            catch (SshException e) when (e.Error == SshError.NoCommonAlgorithm)
            {
                // This version does not have it.
            }
            catch (Exception e)
            {
                lock (failures)
                {
                    failures.Add($"{item.Name}: {e.Message}");
                }
            }
        });
        Assert.True(failures.Count == 0, string.Join('\n', failures));
        Assert.InRange(tested, 30, cases.Length);
        Array.ForEach(ecdsa, key => key.Dispose());
    }

    [SkippableTheory]
    [InlineData(Compression.ZlibOpenSsh)]
    [InlineData(Compression.None)]
    public async Task Compressions(Compression compression)
    {
        using var server = await OpenSshServer.StartAsync();
        await using var client = await server.ConnectAsync(server.Config() with { Compression = [compression] });
        Assert.Equal(compression, client.Algorithms.ClientToServer.Compression);
        var data = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Range(0, 200_000).Select(i => $"line {i}\n")));
        await EchoAsync(client, data);
        client.Rekey();
        await EchoAsync(client, data);
    }

    // ---- Certificates ----

    /// <summary>Certificates of this library and of <c>ssh-keygen</c>, and those that the server must refuse.</summary>
    [SkippableFact]
    public async Task UserCertificates()
    {
        using var keygen = new Keygen();
        using var authority = UserKey.Generate(NativeAlgorithms.Ed25519);
        using var server = await OpenSshServer.StartAsync(
            "TrustedUserCAKeys {0}/ca\nRevokedKeys {0}/revoked", ("ca", authority.AuthorizedKeyLine + "\n"), ("revoked", ""));
        OpenSshServer.Save(keygen.GetPath("ca"), authority.ExportOpenSsh());
        var hour = TimeSpan.FromHours(1);
        var valid = UserCertificateOptions.Create("a test", [OpenSshServer.User], hour);
        foreach (var type in NativeAlgorithms.Default.KeyTypes)
        {
            using var key = UserKey.Generate(type);
            var subject = HostKey.Parse(key.PublicKeyBlob, NativeAlgorithms.Default);
            Task<SshClient> Connect(UserCertificateOptions options) => server.ConnectAsync(server.Config(
                key.WithCertificate(authority.SignUserCertificate(subject, options), NativeAlgorithms.Default)));
            await using (var client = await Connect(valid))
            {
                await CheckAsync(client);
            }

            await using (var client = await Connect(valid with { ForceCommand = "echo forced", SourceAddress = "127.0.0.0/8" }))
            {
                Assert.Equal("forced\n", Encoding.UTF8.GetString((await client.ExecuteAsync("echo other")).Output));
            }

            File.WriteAllText(keygen.GetPath("user.pub"), key.AuthorizedKeyLine + "\n");
            keygen.Run("-q", "-s", "ca", "-I", "a test", "-n", $"other,{OpenSshServer.User}", "-V", "-5m:+1h", "user.pub");
            await using (var client = await server.ConnectAsync(
                server.Config(key.WithCertificate(keygen.Read("user-cert.pub"), NativeAlgorithms.Default))))
            {
                await CheckAsync(client);
            }

            foreach (var refused in new[]
            {
                valid with { Principals = ["somebody"] },
                valid with { ValidBefore = DateTimeOffset.UtcNow - TimeSpan.FromMinutes(1) },
                valid with { ValidAfter = DateTimeOffset.UtcNow + hour, ValidBefore = DateTimeOffset.UtcNow + (2 * hour) },
                valid with { SourceAddress = "192.0.2.1" },
            })
            {
                await RefusedAsync(SshError.AuthenticationFailed, () => Connect(refused));
            }

            await RefusedAsync(SshError.AuthenticationFailed, () => server.ConnectAsync(server.Config(key)));
        }
    }

    /// <summary>The host certificates of <c>ssh-keygen</c>, against the lines of a <c>known_hosts</c> file.</summary>
    [SkippableFact]
    public async Task HostCertificates()
    {
        using var keygen = new Keygen();
        keygen.Run("-q", "-t", "ecdsa", "-N", "", "-f", "ca");
        keygen.Run("-q", "-t", "ecdsa", "-N", "", "-f", "other");
        foreach (var type in new[] { "ed25519", "ecdsa", "rsa" })
        {
            keygen.Run("-q", "-t", type, "-N", "", "-f", type);
            keygen.Run("-q", "-s", "ca", "-h", "-I", "a host", "-n", "server.example,127.0.0.1", "-V", "-5m:+1h", $"{type}.pub");
            using var server = await OpenSshServer.StartAsync(
                $"HostKey {{0}}/{type}\nHostCertificate {{0}}/cert", (type, keygen.Read(type)), ("cert", keygen.Read($"{type}-cert.pub")));
            Task<SshClient> Connect(string knownHosts, string host = "server.example") => server.ConnectAsync(server.Config() with
            {
                HostKeyPolicy = new HostKeyPolicy.Known(KnownHosts.Parse(knownHosts, NativeAlgorithms.Default), host, 22),
            });
            var (ca, other, plain) = (keygen.Read("ca.pub"), keygen.Read("other.pub"), keygen.Read($"{type}.pub"));
            await using (var client = await Connect($"@cert-authority *.example {ca}"))
            {
                Assert.EndsWith(KeyType.CertificateSuffix, client.Algorithms.HostKeyAlgorithm);
                Assert.NotNull(client.HostKey.Certificate);
                await CheckAsync(client);
                client.Rekey();
                await CheckAsync(client);
            }

            // The server still has the key without its certificate, for clients that know that one.
            await using (var client = await Connect($"server.example {plain}"))
            {
                Assert.Null(client.HostKey.Certificate);
                await CheckAsync(client);
            }

            await RefusedAsync(SshError.HostKeyRejected, () => Connect($"@cert-authority *.example {other}"));
            await RefusedAsync(SshError.HostKeyRejected, () => Connect($"@cert-authority * {ca}", "elsewhere.example"));
            await RefusedAsync(SshError.HostKeyRejected, () => Connect($"@cert-authority * {ca}@revoked * {ca}"));
            await RefusedAsync(SshError.HostKeyRejected, () => Connect($"@cert-authority * {ca}@revoked * {plain}"));
        }
    }

    // ---- The agent ----

    /// <summary>OpenSSH's agent with keys of each type and a certificate, for the login and forwarded to a session.</summary>
    [SkippableFact]
    public async Task TheAgent()
    {
        using var keygen = new Keygen();
        using var server = await OpenSshServer.StartAsync("TrustedUserCAKeys {0}/ca", ("ca", ""));
        var tools = Path.GetDirectoryName(Live.Require("IRONSSH_TEST_SSH_KEYGEN"))!;
        var socket = keygen.GetPath("agent");
        using var agent = Process.Start(new ProcessStartInfo(Path.Combine(tools, "ssh-agent"), ["-D", "-a", socket])
        {
            RedirectStandardOutput = true,
        })!;
        try
        {
            for (var i = 0; !File.Exists(socket) && i < 200; i++)
            {
                await Task.Delay(25);
            }

            keygen.Run("-q", "-t", "ed25519", "-N", "", "-f", "ca");
            File.WriteAllText(server.GetPath("ca"), keygen.Read("ca.pub"));
            async Task RunAddAsync(params string[] arguments)
            {
                using var add = Process.Start(new ProcessStartInfo(Path.Combine(tools, "ssh-add"), arguments)
                {
                    RedirectStandardError = true,
                    RedirectStandardOutput = true,
                    Environment = { ["SSH_AUTH_SOCK"] = socket },
                })!;
                var error = await add.StandardError.ReadToEndAsync();
                await add.WaitForExitAsync();
                Assert.True(add.ExitCode == 0, error);
            }

            // The server knows the key itself, or with a certificate only the authority.
            foreach (var (type, certified) in new[] { ("ed25519", false), ("ecdsa", false), ("rsa", false), ("rsa", true), ("ed25519", true) })
            {
                var name = $"{type}-{certified}";
                keygen.Run("-q", "-t", type, "-N", "", "-C", name, "-f", name);
                if (certified)
                {
                    keygen.Run("-q", "-s", "ca", "-I", "id", "-n", OpenSshServer.User, "-V", "-5m:+1h", $"{name}.pub");
                }

                await File.WriteAllTextAsync(server.GetPath("authorized"), certified ? "" : keygen.Read($"{name}.pub"));
                await RunAddAsync("-q", "-D");
                await RunAddAsync("-q", keygen.GetPath(name));
                using var identities = await SshAgent.ConnectAsync(socket);
                Assert.Equal(certified ? 2 : 1, (await identities.GetIdentitiesAsync()).Count);
                var config = server.Config();
                await using var client = await server.ConnectAsync(new SshClientOptions(
                    config with { Credentials = new ClientCredentials(OpenSshServer.User) })
                {
                    Agent = identities,
                });
                client.ForwardAgent(async token => await SshAgent.OpenAsync(socket, token));
                using var session = await client.OpenSessionAsync();
                await session.RequestAgentForwardingAsync();
                await session.ExecuteAsync($"{Path.Combine(tools, "ssh-add")} -l");
                Assert.Contains(name, await session.StandardOutput.ReadToEndAsync().WaitAsync(Limit));
                Assert.Equal(0u, (await session.WaitForExitAsync()).Status);
            }
        }
        finally
        {
            agent.Kill();
            await agent.WaitForExitAsync();
        }
    }

    // ---- Transfers ----

    private static async Task EchoAsync(SshClient client, byte[] data)
    {
        using var channel = await client.StartAsync("cat");
        var writing = Task.Run(async () =>
        {
            await channel.StandardInput.WriteAsync(data);
            channel.EndInput();
        });
        using var output = new MemoryStream();
        await channel.StandardOutput.CopyToAsync(output).WaitAsync(Limit);
        await writing;
        Assert.True(data.AsSpan().SequenceEqual(output.GetBuffer().AsSpan(0, (int)output.Length)), $"{output.Length} of {data.Length}");
        Assert.Equal(0u, (await channel.WaitForExitAsync().WaitAsync(Limit)).Status);
    }

    /// <summary>Large transfers both ways while the server, the client or both keep changing the keys.</summary>
    [SkippableTheory]
    [InlineData("1M", null)]
    [InlineData("default", 1 << 20)]
    [InlineData("700K", 1_000_000)]
    public async Task RekeyingDuringTransfers(string serverLimit, int? clientLimit)
    {
        using var server = await OpenSshServer.StartAsync($"RekeyLimit {serverLimit}\nLogLevel DEBUG1");
        await using var client = await server.ConnectAsync(server.Config() with { RekeyAfterBytes = clientLimit });
        var data = RandomNumberGenerator.GetBytes(16 << 20);
        await using var sftp = await client.OpenSftpAsync();
        var path = server.GetPath("large");
        await Task.WhenAll(EchoAsync(client, data), EchoAsync(client, data), Task.Run(async () =>
        {
            await sftp.WriteFileAsync(path, data);
            var back = await sftp.ReadFileAsync(path);
            Assert.True(data.AsSpan().SequenceEqual(back));
        }));
        var stored = await File.ReadAllBytesAsync(path);
        Assert.True(data.AsSpan().SequenceEqual(stored));
        Assert.InRange(server.Log.Split("SSH2_MSG_NEWKEYS sent").Length, 50, int.MaxValue);
    }

    // ---- Forwardings ----

    private static async Task<byte[]> RoundTripAsync(Stream stream, byte[] data)
    {
        var writing = stream.WriteAsync(data).AsTask();
        var result = new byte[data.Length];
        await stream.ReadExactlyAsync(result).AsTask().WaitAsync(Limit);
        await writing;
        return result;
    }

    private static async Task ServeEchoAsync(Socket listener)
    {
        while (true)
        {
            var socket = await listener.AcceptAsync();
            _ = Task.Run(async () =>
            {
                await using var stream = new NetworkStream(socket, true);
                await stream.CopyToAsync(stream);
            });
        }
    }

    /// <summary>Local, remote and dynamic, over TCP and Unix sockets, several at once, each to its end.</summary>
    [SkippableFact]
    public async Task Forwardings()
    {
        using var server = await OpenSshServer.StartAsync();
        await using var client = await server.ConnectAsync();
        using var target = new Socket(SocketType.Stream, ProtocolType.Tcp);
        target.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        target.Listen();
        using var unixTarget = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        unixTarget.Bind(new UnixDomainSocketEndPoint(server.GetPath("target")));
        unixTarget.Listen();
        _ = ServeEchoAsync(target);
        _ = ServeEchoAsync(unixTarget);
        var port = ((IPEndPoint)target.LocalEndPoint!).Port;
        var any = new IPEndPoint(IPAddress.Loopback, 0);
        using var local = client.ForwardLocal(any, "127.0.0.1", port);
        using var toSocket = client.ForwardLocal(any, server.GetPath("target"));
        using var dynamic = client.ForwardDynamic(any);
        using var remote = await client.ForwardRemoteAsync("127.0.0.1", 0, "127.0.0.1", port);

        async Task CheckAsync(EndPoint endPoint, bool isSocks = false)
        {
            using var socket = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(endPoint);
            await using var stream = new NetworkStream(socket);
            if (isSocks)
            {
                await stream.WriteAsync(new byte[] { 5, 1, 0 });
                await stream.ReadExactlyAsync(new byte[2]);
                await stream.WriteAsync(new byte[] { 5, 1, 0, 1, 127, 0, 0, 1, (byte)(port >> 8), (byte)port });
                var answer = new byte[10];
                await stream.ReadExactlyAsync(answer);
                Assert.Equal(0, answer[1]);
            }

            var data = RandomNumberGenerator.GetBytes(3_000_000);
            var back = await RoundTripAsync(stream, data);
            Assert.True(data.AsSpan().SequenceEqual(back));
            socket.Shutdown(SocketShutdown.Send);
            Assert.Equal(0, await stream.ReadAsync(new byte[1]).AsTask().WaitAsync(Limit));
        }

        await Task.WhenAll(Enumerable.Range(0, 4).SelectMany(_ => new[]
        {
            CheckAsync(local.LocalEndPoint!),
            CheckAsync(toSocket.LocalEndPoint!),
            CheckAsync(dynamic.LocalEndPoint!, true),
            CheckAsync(new IPEndPoint(IPAddress.Loopback, (int)remote.RemotePort)),
        }));

        // A socket of the server that comes back here.
        var path = server.GetPath("listener");
        using (var listener = await client.ListenOnSocketAsync(path))
        {
            var accepted = listener.AcceptAsync();
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path));
            using var channel = (await accepted.WaitAsync(Limit))!.Channel;
            await socket.SendAsync("ping"u8.ToArray());
            var received = new byte[4];
            await channel.StandardOutput.ReadExactlyAsync(received).AsTask().WaitAsync(Limit);
            Assert.Equal("ping"u8.ToArray(), received);
        }

        // Nothing listens there, and the address that the server already has.
        var error = await Assert.ThrowsAsync<SshException>(() => client.OpenDirectTcpAsync("127.0.0.1", 1));
        Assert.Equal(SshError.ChannelRefused, error.Error);
        error = await Assert.ThrowsAsync<SshException>(() => client.ListenAsync("127.0.0.1", server.Port));
        Assert.Equal(SshError.RequestRefused, error.Error);

        // The server stops listening, and the connection goes on.
        var remotePort = (int)remote.RemotePort;
        remote.Dispose();
        await OpenSshServerTests.CheckAsync(client);
        using var late = new TcpClient();
        await Assert.ThrowsAnyAsync<SocketException>(() => late.ConnectAsync(IPAddress.Loopback, remotePort));
    }

    // ---- SFTP ----

    [SkippableFact]
    public async Task Files()
    {
        using var server = await OpenSshServer.StartAsync();
        await using var client = await server.ConnectAsync();
        await using var sftp = await client.OpenSftpAsync();
        Assert.Equal(3u, sftp.Version);
        var root = server.GetPath("files");
        await sftp.CreateDirectoryAsync(root);
        string At(string name) => $"{root}/{name}";

        // Contents of awkward sizes, and names.
        foreach (var length in new[] { 0, 1, 32767, 32768, 32769, 261_120, 261_121, 7_000_001 })
        {
            var data = RandomNumberGenerator.GetBytes(length);
            await sftp.WriteFileAsync(At("données 文件"), data);
            Assert.Equal(data, await File.ReadAllBytesAsync(At("données 文件")));
            Assert.Equal(data, await sftp.ReadFileAsync(At("données 文件")));
        }

        // Names that are not UTF-8, used as they are listed: decoded as text, they would be one.
        await sftp.CreateDirectoryAsync(At("bytes"));
        await sftp.WriteFileAsync(At("bytes/caf\uDCE8"), [0xE8]);
        await sftp.WriteFileAsync(At("bytes/caf\uDCE9"), [0xE9]);
        var listed = await sftp.ListDirectoryAsync(At("bytes"));
        Assert.Equal([@"caf\xE8", @"caf\xE9"], listed.Select(entry => entry.DisplayName).Order());
        foreach (var entry in listed)
        {
            var path = At("bytes/" + entry.FileName);
            Assert.Equal([(byte)entry.FileName[^1]], await sftp.ReadFileAsync(path));
            Assert.Equal(path, await sftp.GetRealPathAsync(path));
            await sftp.RenameAsync(path, At("bytes/\uDCFF"));
            await sftp.CreateSymbolicLinkAsync(At("bytes/link"), At("bytes/\uDCFF"));
            Assert.Equal(At("bytes/\uDCFF"), await sftp.ReadLinkAsync(At("bytes/link")));
            await sftp.DeleteFileAsync(At("bytes/link"));
            await sftp.DeleteFileAsync(At("bytes/\uDCFF"));
        }

        await sftp.DeleteDirectoryAsync(At("bytes"));

        // A listing in many answers.
        await sftp.CreateDirectoryAsync(At("many"));
        var names = Enumerable.Range(0, 3000).Select(i => $"file-{i:D5}").ToArray();
        Array.ForEach(names, name => File.WriteAllText($"{root}/many/{name}", ""));
        Assert.Equal(names, (await sftp.ListDirectoryAsync(At("many"))).Select(entry => entry.FileName).Order());

        // Attributes.
        await File.WriteAllTextAsync(At("a"), "0123456789");
        await sftp.SetAttributesAsync(At("a"), new SftpAttributes { Permissions = 0x180, Times = (1_000_000_000, 1_100_000_000) });
        await sftp.SetAttributesAsync(At("a"), new SftpAttributes { Size = 4 });
        var attributes = await sftp.GetAttributesAsync(At("a"));
        Assert.Equal((4ul, 0x180u, true), (attributes.Size!.Value, attributes.Permissions!.Value & 0xFFF, attributes.IsRegularFile));
        Assert.Equal("0123", await File.ReadAllTextAsync(At("a")));

        // Links: the order of the arguments is OpenSSH's.
        await sftp.CreateSymbolicLinkAsync(At("link"), "a");
        Assert.Equal("a", new FileInfo(At("link")).LinkTarget);
        Assert.Equal("a", await sftp.ReadLinkAsync(At("link")));
        Assert.True((await sftp.GetLinkAttributesAsync(At("link"))).IsSymbolicLink);
        Assert.Equal(At("a"), await sftp.GetRealPathAsync(At("link")));
        await sftp.SetAttributesAsync(At("link"), new SftpAttributes { Times = (1, 2) }, followLink: false);
        Assert.Equal(2u, (await sftp.GetLinkAttributesAsync(At("link"))).Times!.Value.Modified);
        Assert.NotEqual(2u, (await sftp.GetAttributesAsync(At("link"))).Times!.Value.Modified);
        await sftp.CreateHardLinkAsync(At("a"), At("hard"));
        Assert.Equal("0123", await File.ReadAllTextAsync(At("hard")));

        // Names that exist.
        await sftp.WriteFileAsync(At("b"), "b"u8.ToArray());
        await FailsAsync(SftpStatus.Failure, () => sftp.RenameAsync(At("b"), At("a")));
        await sftp.RenameAsync(At("b"), At("a"), overwrite: true);
        Assert.Equal("b", await File.ReadAllTextAsync(At("a")));

        // One file, in place.
        using (var file = await sftp.OpenAsync(At("c"), SftpOpenFlags.Read | SftpOpenFlags.Write | SftpOpenFlags.Create))
        {
            await file.WriteAsync(100_000, "end"u8.ToArray());
            var buffer = new byte[10];
            Assert.Equal(10, await file.ReadAsync(5, buffer));
            Assert.Equal(new byte[10], buffer);
            Assert.Equal(3, await file.ReadAsync(100_000, buffer));
            Assert.Equal(0, await file.ReadAsync(200_000, buffer));
            await file.FlushAsync();
            Assert.NotEqual(0ul, (await file.GetStatisticsAsync()).BlockSize);
            Assert.Equal(100_003ul, (await file.GetAttributesAsync()).Size);
            using var copy = await sftp.OpenAsync(At("copy"), SftpOpenFlags.Write | SftpOpenFlags.Create);
            await sftp.CopyDataAsync(file, 99_999, 4, copy, 0);
            await copy.CloseAsync();
            Assert.Equal("\0end", await File.ReadAllTextAsync(At("copy")));
        }

        // The rest of the extensions.
        Assert.Equal(261_120ul, (await sftp.GetLimitsAsync()).MaxReadLength);
        Assert.NotEqual(0ul, (await sftp.GetStatisticsAsync(root)).Blocks);
        var home = Environment.GetEnvironmentVariable("HOME");
        Assert.Equal($"{home}/x", await sftp.ExpandPathAsync("~/x"));
        if (sftp.HasExtension(SftpExtensions.HomeDirectory))
        {
            Assert.Equal(home, await sftp.GetHomeDirectoryAsync(OpenSshServer.User));
        }

        // A file without a size, a full disk, and a file that grows while it is read.
        Assert.Equal(await File.ReadAllBytesAsync("/proc/filesystems"), await sftp.ReadFileAsync("/proc/filesystems"));
        await FailsAsync(SftpStatus.Failure, () => sftp.WriteFileAsync("/dev/full", new byte[3_000_000]));
        await File.WriteAllBytesAsync(At("log"), RandomNumberGenerator.GetBytes(1_000_000));
        var growing = Task.Run(() =>
        {
            using var log = new FileStream(At("log"), FileMode.Append, FileAccess.Write, FileShare.ReadWrite, 0);
            for (var i = 0; i < 2000; i++)
            {
                log.Write(new byte[777]);
            }
        });
        var seen = await sftp.ReadFileAsync(At("log"));
        await growing;
        Assert.True(seen.Length >= 1_000_000);
        Assert.Equal((await File.ReadAllBytesAsync(At("log")))[..seen.Length], seen);

        // Errors, after which the session goes on.
        await FailsAsync(SftpStatus.NoSuchFile, () => sftp.ReadFileAsync(At("missing")));
        await FailsAsync(SftpStatus.NoSuchFile, () => sftp.ListDirectoryAsync(At("missing")));
        await FailsAsync(SftpStatus.Failure, () => sftp.CreateDirectoryAsync(At("many")));
        await FailsAsync(SftpStatus.Failure, () => sftp.DeleteDirectoryAsync(At("many")));
        await FailsAsync(SftpStatus.PermissionDenied, () => sftp.WriteFileAsync("/ironssh-test", []));
        await FailsAsync(SftpStatus.Failure, () => sftp.ReadFileAsync(root));
        await sftp.DeleteFileAsync(At("a"));
        Assert.False(File.Exists(At("a")));
    }

    // ---- SCP ----

    /// <summary>Files and directories both ways, with OpenSSH's <c>scp</c> on the server.</summary>
    [SkippableFact]
    public async Task Scp()
    {
        using var server = await OpenSshServer.StartAsync();
        if (OperatingSystem.IsWindows())
        {
            return; // Its sshd needs an administrator, and has other file modes.
        }

        await using var client = await server.ConnectAsync();
        var all = new ScpOptions { Recursive = true, Preserve = true };
        Task Up(string from, string to, ScpOptions? options = null) =>
            client.UploadWithScpAsync(server.GetPath(from), server.GetPath(to), options).WaitAsync(Limit);
        Task Down(string from, string to, ScpOptions? options = null) =>
            client.DownloadWithScpAsync(server.GetPath(from), server.GetPath(to), options).WaitAsync(Limit);
        static async Task<string> FailsAsync(Task task)
        {
            var error = await Assert.ThrowsAsync<SshException>(() => task);
            Assert.Equal(SshError.Scp, error.Error);
            return error.Message;
        }

        // One file: its new name, a directory to put it in, a size of zero.
        var data = RandomNumberGenerator.GetBytes(1_000_003);
        await File.WriteAllBytesAsync(server.GetPath("a"), data);
        await File.WriteAllTextAsync(server.GetPath("empty"), "");
        Directory.CreateDirectory(server.GetPath("into"));
        foreach (var (from, to, result) in new[]
        {
            ("a", "it's a \"$HOME\" *;b é", "it's a \"$HOME\" *;b é"), ("a", "into", "into/a"), ("empty", "into", "into/empty"),
        })
        {
            await Up(from, to);
            await Down(result, "back");
            var contents = await File.ReadAllBytesAsync(server.GetPath(from));
            Assert.Equal(contents, await File.ReadAllBytesAsync(server.GetPath(result)));
            Assert.Equal(contents, await File.ReadAllBytesAsync(server.GetPath("back")));
        }

        // A tree, with names that the shell or the protocol could trip over.
        const string Odd = "sub dir/caf\u00E9 \\ -r";
        var old = DateTimeOffset.FromUnixTimeSeconds(1_000_000_000).UtcDateTime;
        Directory.CreateDirectory(server.GetPath("tree/empty"));
        Directory.CreateDirectory(server.GetPath("tree/sub dir"));
        await File.WriteAllBytesAsync(server.GetPath("tree/" + Odd), data);
        await File.WriteAllTextAsync(server.GetPath("tree/run"), "#!/bin/sh");
        const UnixFileMode Mode = (UnixFileMode)0x1E9; // 0751
        File.SetUnixFileMode(server.GetPath("tree/run"), Mode);
        File.CreateSymbolicLink(server.GetPath("tree/link"), "run");
        File.SetLastWriteTimeUtc(server.GetPath("tree/run"), old);
        File.SetLastWriteTimeUtc(server.GetPath("tree/" + Odd), old);
        Directory.SetLastWriteTimeUtc(server.GetPath("tree/sub dir"), old);
        await Up("tree", "sent", all);
        await Down("tree", "received", all);
        foreach (var copy in new[] { "sent/", "received/" }.Select(server.GetPath))
        {
            Assert.Equal(data, await File.ReadAllBytesAsync(copy + Odd));
            Assert.True(Directory.Exists(copy + "empty"));
            Assert.Equal(Mode, File.GetUnixFileMode(copy + "run"));
            Assert.Equal("#!/bin/sh", await File.ReadAllTextAsync(copy + "link"));
            Assert.Equal(old, File.GetLastWriteTimeUtc(copy + "run"));
            Assert.Equal(old, File.GetLastWriteTimeUtc(copy + Odd));
            Assert.Equal(old, Directory.GetLastWriteTimeUtc(copy + "sub dir"));
        }

        // A link to nothing and one in a circle: the others are copied.
        File.CreateSymbolicLink(server.GetPath("tree/sub dir/circle"), "..");
        File.CreateSymbolicLink(server.GetPath("tree/broken"), "nothing");
        var message = await FailsAsync(Up("tree", "partly", all));
        Assert.Contains("circle", message);
        Assert.Contains("broken", message);
        File.Delete(server.GetPath("tree/sub dir/circle"));
        message = await FailsAsync(Down("tree", "partly back", all));
        Assert.Contains("broken", message);
        Assert.DoesNotContain("run", message);
        foreach (var copy in new[] { "partly/", "partly back/" }.Select(server.GetPath))
        {
            Assert.Equal("#!/bin/sh", await File.ReadAllTextAsync(copy + "run"));
            Assert.Equal(data, await File.ReadAllBytesAsync(copy + Odd));
        }

        // What the server refuses, and what it should not send.
        Assert.Contains("No such file", await FailsAsync(Down("missing", "x")));
        Assert.Contains("No such file", await FailsAsync(Up("a", "missing/x")));
        Assert.Contains("No space left", await FailsAsync(client.UploadWithScpAsync(server.GetPath("a"), "/dev/full")));
        Assert.Contains("not a regular file", await FailsAsync(Down("tree", "x")));
        Assert.Contains("a directory", await FailsAsync(Up("tree", "x")));
        await Assert.ThrowsAsync<FileNotFoundException>(() => Up("nothing", "x"));
        Assert.Contains("no-such-scp", await FailsAsync(Down("a", "x", all with { Program = "no-such-scp" })));
        foreach (var (says, expected) in new[]
        {
            (@"D0755 0 d\nC0644 1 ../../escaped\n", "something else"), (@"D0755 0 d\nC0644 9 cut\nabc", "ended"),
            (@"Welcome!\n", "Welcome!"), ("", "ended"),
        })
        {
            Assert.Contains(expected, await FailsAsync(Down("a", "hostile", all with { Program = $"printf '{says}'; exit 3 #" })));
        }

        Assert.False(File.Exists(server.GetPath("escaped")));
        await CheckAsync(client);

        // One by one, without the disk.
        using (var sender = await ScpSender.StartAsync(client, server.GetPath("into")))
        {
            await FailsAsync(sender.SendFileAsync(new string('n', 300), 0x1A4, 1, new MemoryStream([1])));
            Assert.True(sender.IsUsable);
            await sender.SendFileAsync("one", 0x180, 3, new MemoryStream([1, 2, 3]));
            await FailsAsync(sender.FinishAsync());
        }

        using var receiver = await ScpReceiver.StartAsync(client, server.GetPath("into"), all);
        var names = new List<string>();
        while (await receiver.ReadEntryAsync().WaitAsync(Limit) is { } entry)
        {
            if (entry is ScpEntry.File file)
            {
                names.Add(file.Name);

                // The contents of the others are skipped.
                if (file.Size == 3)
                {
                    using var contents = new MemoryStream();
                    await receiver.CopyToAsync(contents);
                    Assert.Equal([1, 2, 3], contents.ToArray());
                }
            }
        }

        Assert.Equal(["a", "empty", "one"], names.Order());
    }

    private static async Task FailsAsync(SftpStatus status, Func<Task> action) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<SshException>(action)).SftpStatus);

    // ---- Sessions ----

    [SkippableFact]
    public async Task Sessions()
    {
        using var server = await OpenSshServer.StartAsync(
            "AcceptEnv IRONSSH_*\nBanner {0}/banner\nMaxSessions 3\nClientAliveInterval 1\nClientAliveCountMax 2", ("banner", "Bonjour à tous\n"));
        var banners = new List<string>();
        await using var client = await server.ConnectAsync(new SshClientOptions(server.Config()) { BannerCallback = banners.Add });
        Assert.Equal(["Bonjour à tous\n"], banners);
        using (var session = await client.OpenSessionAsync())
        {
            Assert.True(await session.SetEnvironmentAsync("IRONSSH_X", "é 1"));
            Assert.False(await session.SetEnvironmentAsync("OTHER", "x"));
            await session.ExecuteAsync("printf '%s' \"$IRONSSH_X\"; echo err >&2; kill -TERM $$");
            var (output, error) = (session.StandardOutput.ReadToEndAsync(), session.StandardError.ReadToEndAsync());
            Assert.Equal(("é 1", "err\n"), (await output.WaitAsync(Limit), await error.WaitAsync(Limit)));
            Assert.Equal((null, "TERM"), ((await session.WaitForExitAsync()).Status, (await session.WaitForExitAsync()).Signal));
        }

        using (var session = await client.OpenSessionAsync())
        {
            await session.RequestTerminalAsync(new SshTerminal("xterm", 101, 33));
            await session.ExecuteAsync("stty size; read x; stty size; echo $TERM; sleep 60");
            var expect = new SshExpect(session.AsStream());
            Assert.NotNull(await expect.ExpectAsync("33 101", Limit));
            session.Resize(90, 20);
            await expect.SendAsync("\r");
            Assert.NotNull(await expect.ExpectAsync("20 90", Limit));
            Assert.NotNull(await expect.ExpectAsync("xterm", Limit));
            session.SendSignal("INT");
            Assert.Equal("INT", (await session.WaitForExitAsync().WaitAsync(Limit)).Signal);
        }

        // More sessions than the server allows: the others go on.
        var sessions = new List<SshChannel>();
        for (var i = 0; i < 3; i++)
        {
            sessions.Add(await client.StartAsync("cat"));
        }

        var refused = await Assert.ThrowsAsync<SshException>(() => client.OpenSessionAsync());
        Assert.Equal(SshError.ChannelRefused, refused.Error);
        foreach (var session in sessions)
        {
            session.EndInput();
            Assert.Equal(0u, (await session.WaitForExitAsync().WaitAsync(Limit)).Status);
            session.Dispose();
        }

        // The server asks whether an idle client is still there, and closes after 2 seconds without an answer.
        await Task.Delay(3500);
        await client.SendKeepaliveAsync().WaitAsync(Limit);
        await CheckAsync(client);
        for (var i = 0; i < 100; i++)
        {
            Assert.Equal($"{i}\n", Encoding.UTF8.GetString((await client.ExecuteAsync($"echo {i}")).Output));
        }
    }

    /// <summary>A server that loses its processes in the middle of a transfer, and one that has too many wrong keys.</summary>
    [SkippableFact]
    public async Task Ends()
    {
        using var server = await OpenSshServer.StartAsync("MaxAuthTries 3");
        var wrong = Enumerable.Range(0, 8).Select(_ => UserKey.Generate(NativeAlgorithms.Ed25519)).ToArray();
        await RefusedAsync(SshError.AuthenticationFailed, () => server.ConnectAsync(server.Config(wrong[0])));
        var error = await Record.ExceptionAsync(() => SshClient.ConnectAsync("127.0.0.1", server.Port, new SshClientOptions(server.Config(wrong))));
        Assert.Contains("Too many authentication failures", Assert.IsType<SshException>(error).Message);
        Array.ForEach(wrong, key => key.Dispose());

        await using var client = await server.ConnectAsync();
        using var channel = await client.StartAsync("kill -9 $PPID; cat /dev/zero");
        await Assert.ThrowsAsync<SshException>(() => channel.StandardOutput.CopyToAsync(Stream.Null).WaitAsync(Limit));
        Assert.NotNull(await client.Closed.WaitAsync(Limit));
    }

    /// <summary>The server proves the keys that it has besides the one of the connection.</summary>
    [SkippableFact]
    public async Task HostKeyRotation()
    {
        using var other = UserKey.Generate(KeyType.EcdsaNistP256);
        using var server = await OpenSshServer.StartAsync("HostKey {0}/host\nHostKey {0}/other", ("other", other.ExportOpenSsh()));
        await using var client = await server.ConnectAsync(server.Config() with { UpdateHostKeys = true });
        var keys = await client.GetHostKeysAsync().WaitAsync(Limit);
        Assert.Equal(2, keys!.Count);
        Assert.Contains(keys, key => key.AsSpan().SequenceEqual(other.PublicKeyBlob));
    }

    /// <summary>
    /// Commands that end before their input, output that nobody reads, and downloads that are given up, one after the other
    /// and at once: the connection goes on.
    /// </summary>
    [SkippableFact]
    public async Task UnfinishedTransfers()
    {
        using var server = await OpenSshServer.StartAsync("MaxSessions 120");
        await using var client = await server.ConnectAsync();
        var data = new byte[8 << 20];
        await File.WriteAllBytesAsync(server.GetPath("zeros"), data);
        using var unread = await client.StartAsync("head -c 20000000 /dev/zero");
        await Task.WhenAll(Enumerable.Range(0, 20).Select(async i =>
        {
            using (var early = await client.StartAsync("exit 5"))
            {
                // It fails once the server closed the channel, or it all went into the window.
                var error = await Record.ExceptionAsync(() => early.StandardInput.WriteAsync(data).AsTask().WaitAsync(Limit));
                Assert.True(error is null or SshException { Error: SshError.ChannelClosed }, $"{error}");
                Assert.Equal(5u, (await early.WaitForExitAsync().WaitAsync(Limit)).Status);
            }

            using (var abandoned = await client.StartAsync("cat /dev/zero"))
            {
                await abandoned.StandardOutput.ReadExactlyAsync(new byte[100_000 * i]);
            }

            await using var sftp = await client.OpenSftpAsync();
            using var stop = new CancellationTokenSource();
            var progress = new Stopping(stop);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => sftp.DownloadAsync(server.GetPath("zeros"), Stream.Null, progress, stop.Token).WaitAsync(Limit));
            Assert.Equal(data.Length, (await sftp.ReadFileAsync(server.GetPath("zeros")).WaitAsync(Limit)).Length);
        }));
        using var output = new MemoryStream();
        await unread.StandardOutput.CopyToAsync(output).WaitAsync(Limit);
        Assert.Equal(20_000_000, output.Length);
        var results = await Task.WhenAll(Enumerable.Range(0, 100).Select(i => client.ExecuteAsync($"sleep 0.3; echo {i}")));
        Assert.Equal(Enumerable.Range(0, 100).Select(i => $"{i}\n"), results.Select(result => Encoding.UTF8.GetString(result.Output)));
    }

    private sealed class Stopping(CancellationTokenSource stop) : IProgress<long>
    {
        public void Report(long value)
        {
            if (value > 1 << 20)
            {
                stop.Cancel();
            }
        }
    }

    // ---- The proxy, between OpenSSH's client and server ----

    [SkippableFact]
    public async Task TheProxy()
    {
        var tools = Path.GetDirectoryName(Live.Require("IRONSSH_TEST_SSH_KEYGEN"))!;
        using var server = await OpenSshServer.StartAsync("RekeyLimit 2M");
        using var clientKey = UserKey.Generate(NativeAlgorithms.Ed25519);
        OpenSshServer.Save(server.GetPath("id"), clientKey.ExportOpenSsh());
        using var proxy = new TcpServer(stream => new SshProxy(new ServerConfig(ClientFixture.HostKey)
        {
            Algorithms = NativeAlgorithms.Default,
        }).ServeAsync(stream, new PolicyFilter(ProxyPolicy.AllowAll, new Injecting(async token => new ProxyUpstream(
            (await TcpStreamConnector.Instance.ConnectAsync("127.0.0.1", server.Port, token)).Stream, server.Config())))));
        string[] options =
        [
            "-F", "none", "-i", server.GetPath("id"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", $"UserKnownHostsFile={server.GetPath("known")}", "-o", "RekeyLimit=3M",
        ];
        async Task<string> RunAsync(string program, string[] arguments, string input = "")
        {
            using var process = Process.Start(new ProcessStartInfo(Path.Combine(tools, program), [.. options, .. arguments])
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            })!;
            var (output, error) = (process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
            await process.StandardInput.WriteAsync(input);
            process.StandardInput.Close();
            await process.WaitForExitAsync().WaitAsync(Limit);
            Assert.True(process.ExitCode == 0, await error);
            return await output;
        }

        var data = RandomNumberGenerator.GetBytes(20_000_000);
        await File.WriteAllBytesAsync(server.GetPath("from"), data);
        await RunAsync(
            "sftp",
            ["-b", "-", "-P", $"{proxy.Port}", "anyone@127.0.0.1"],
            $"put {server.GetPath("from")} {server.GetPath("up")}\nget {server.GetPath("up")} {server.GetPath("down")}\nls -l {server.GetPath("up")}\n");
        Assert.Equal(data, await File.ReadAllBytesAsync(server.GetPath("down")));

        // Resumed, with large and small requests.
        foreach (var size in (string[])["261120", "1000"])
        {
            var (up, down) = (server.GetPath($"up{size}"), server.GetPath($"down{size}"));
            await File.WriteAllBytesAsync(up, data[..19_000_000]);
            await File.WriteAllBytesAsync(down, data[..19_000_000]);
            await RunAsync(
                "sftp",
                ["-B", size, "-R", "128", "-b", "-", "-P", $"{proxy.Port}", "anyone@127.0.0.1"],
                $"reput {server.GetPath("from")} {up}\nreget {up} {down}\n");
            Assert.Equal(data, await File.ReadAllBytesAsync(up));
            Assert.Equal(data, await File.ReadAllBytesAsync(down));
        }

        var text = string.Concat(Enumerable.Range(0, 300_000).Select(i => $"line {i}\n"));
        Assert.Equal(text, await RunAsync("ssh", ["-p", $"{proxy.Port}", "anyone@127.0.0.1", "cat"], text));

        // The server's own first line, through a forwarding of the client.
        Assert.StartsWith(
            "SSH-2.0-OpenSSH", await RunAsync("ssh", ["-p", $"{proxy.Port}", "-W", $"127.0.0.1:{server.Port}", "anyone@127.0.0.1"], "SSH-2.0-x\r\n"));
    }

    private sealed class Injecting(Func<CancellationToken, Task<ProxyUpstream>> connect) : ProxyFilter
    {
        public override async ValueTask<ProxyUpstream?> AuthenticateAsync(
            string userName, AuthAttempt attempt, CancellationToken cancellationToken) =>
            attempt is AuthAttempt.PublicKey ? await connect(cancellationToken) : null;
    }
}
