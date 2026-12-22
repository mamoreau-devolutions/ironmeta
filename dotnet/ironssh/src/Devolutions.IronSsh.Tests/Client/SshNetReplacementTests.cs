using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Server;
using Devolutions.IronSsh.Sftp;
using Devolutions.Picky;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>What programs written for SSH.NET do, in the way they do it: threads, blocking streams and prompts.</summary>
public class SshNetReplacementTests
{
    private const string Secret = "secret";

    /// <summary>
    /// A subsystem or a program that talks in lines, as PowerShell remoting does: a thread reads each output with a blocking
    /// reader, the caller writes, and another thread ends it all.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LinesOnThreads(bool dispose)
    {
        await using var client = await ScriptedServer.ConnectAsync((server, received) =>
        {
            switch (received)
            {
                case ServerEvent.ChannelData data:
                    server.SendStderr(data.Channel, "log\n"u8);
                    server.SendData(data.Channel, data.Data.Span);
                    server.Consume(data.Channel, data.Data.Length);
                    break;
                case ServerEvent.ChannelEof eof:
                    server.SendChannelRequest(eof.Channel, new ChannelRequestKind.ExitStatus(3));
                    server.CloseChannel(eof.Channel);
                    break;
            }

            return true;
        });
        var channel = await client.StartAsync("pwsh -sshs -NoLogo -NoProfile");
        using var lines = new BlockingCollection<string>();
        var threads = new[]
        {
            Read(channel.StandardOutput, lines.Add), Read(channel.StandardError, line => Assert.Equal("log", line)),
        };
        using var writer = new StreamWriter(channel.StandardInput) { AutoFlush = true };
        for (var i = 0; i < 200; i++)
        {
            var line = $"<Data Stream='Default' PSGuid='{Guid.NewGuid()}'>{new string('é', i * 50)}</Data>";
            writer.WriteLine(line);
            Assert.True(lines.TryTake(out var answer, ClientFixture.Limit));
            Assert.Equal(line, answer);
        }

        if (dispose)
        {
            await Task.Run(() =>
            {
                channel.Dispose();
                client.Dispose();
            }).WaitAsync(ClientFixture.Limit);
            await Task.WhenAll(threads).WaitAsync(ClientFixture.Limit);
        }
        else
        {
            writer.Dispose();
            Assert.Equal(3u, (await channel.WaitForExitAsync().WaitAsync(ClientFixture.Limit)).Status);
            await Task.WhenAll(threads).WaitAsync(ClientFixture.Limit);
            channel.Dispose();
        }

        static Task Read(Stream stream, Action<string> handle) => Task.Factory.StartNew(
            () =>
            {
                using var reader = new StreamReader(stream);
                try
                {
                    while (reader.ReadLine() is { } line)
                    {
                        handle(line);
                    }
                }
                catch (Exception e) when (e is IOException or ObjectDisposedException)
                {
                }
            },
            TaskCreationOptions.LongRunning);
    }

    /// <summary>What a gateway wants to read first goes out before anything of SSH, on a stream of the caller.</summary>
    [Fact]
    public async Task APrefaceBeforeTheConnection()
    {
        var blob = "a token for the gateway\n"u8.ToArray();
        var (stream, gateway) = DuplexStream.Create(256 * 1024);
        var serving = Task.Run(async () =>
        {
            var read = await gateway.ReadBytesAsync(blob.Length);
            await new SshServer(ClientFixture.ServerConfig()).ServeAsync(gateway);
            return read;
        });
        await stream.WriteAsync(blob);
        await using (var client = await SshClient.ConnectAsync(stream, ClientFixture.Options()).WaitAsync(ClientFixture.Limit))
        {
            Assert.Equal(("hello\n", 0u), await client.RunAsync("echo hello"));
        }

        Assert.Equal(blob, await serving.WaitAsync(ClientFixture.Limit));
    }

    /// <summary>
    /// One secret is the passphrase of the key and the password: the key goes first, and the password only when the server
    /// refuses the key.
    /// </summary>
    [Theory]
    [InlineData(true, "publickey")]
    [InlineData(false, "password")]
    public async Task AKeyThenThePassword(bool isKeyKnown, string expected)
    {
        using var key = UserKey.Parse(Encrypted(NativeAlgorithms.Ed25519), Secret, NativeAlgorithms.Default);
        var method = new TaskCompletionSource<string>();
        var (stream, _) = ScriptedServer.Start(
            (_, received) =>
            {
                if (received is ServerEvent.Authenticated authenticated)
                {
                    method.TrySetResult(authenticated.Method);
                }

                return Task.FromResult(true);
            },
            isKeyKnown ? ClientFixture.ServerConfig(key) : ClientFixture.ServerConfig());
        await using var client = await SshClient.ConnectAsync(stream, ClientFixture.Options(Secret, key))
            .WaitAsync(ClientFixture.Limit);
        Assert.Equal(expected, await method.Task.WaitAsync(ClientFixture.Limit));
    }

    /// <summary>Each type of key logs in from each form of file, without and with a passphrase.</summary>
    [Theory]
    [InlineData("ssh-ed25519")]
    [InlineData("ssh-rsa")]
    [InlineData("ecdsa-sha2-nistp256")]
    [InlineData("ecdsa-sha2-nistp384")]
    [InlineData("ecdsa-sha2-nistp521")]
    public async Task EveryKindOfKeyFileLogsIn(string name)
    {
        var type = NativeAlgorithms.Default.FindKeyType(name)!;
        using var key = new UserKey(type.Generate(), "a comment");
        foreach (var (form, text, passphrase) in Files(key))
        {
            using var read = UserKey.Parse(text, passphrase, NativeAlgorithms.Default);
            Assert.Equal(name, read.KeyType.Name);
            var config = ClientFixture.ServerConfig(read) with { Passwords = [] };
            try
            {
                await using var client = await ClientFixture.ConnectAsync(config, ClientFixture.Options(null, read));
                Assert.Equal(("in\n", 0u), await client.RunAsync("echo in"));
            }
            catch (SshException e)
            {
                Assert.Fail($"{form}: {e}");
            }

            if (passphrase is not null)
            {
                foreach (var wrong in new[] { "wrong", null })
                {
                    var error = Assert.Throws<SshCryptoException>(
                        () => UserKey.Parse(text, wrong, NativeAlgorithms.Default));
                    Assert.Equal(SshCryptoError.InvalidUserKey, error.Error);
                    Assert.Contains("passphrase", error.Message);
                }
            }
        }
    }

    /// <summary>
    /// A script that changes a password on a router or a switch, with the patterns that such scripts wait for: the prompts
    /// have no line end, lines are sent with a carriage return, and the device echoes. It only has old algorithms.
    /// </summary>
    [Theory]
    [InlineData("diffie-hellman-group14-sha1", "aes128-cbc", false, Secret, null)]
    [InlineData("diffie-hellman-group1-sha1", "3des-cbc", false, Secret, null)]
    [InlineData("diffie-hellman-group-exchange-sha1", "aes256-cbc", true, Secret, null)]
    [InlineData("diffie-hellman-group14-sha1", "aes128-cbc", false, "wrong", "enable")]
    [InlineData("diffie-hellman-group14-sha1", "aes128-cbc", true, "", "username")]
    public async Task AScriptForANetworkDevice(string kex, string cipher, bool isPrivileged, string enable, string? failure)
    {
        using var hostKey = UserKey.Generate(SshAlgorithms.Default.FindKeyType("ssh-rsa"));
        var legacy = NativeAlgorithms.Default.WithLegacy();
        var config = new ServerConfig(hostKey)
        {
            Algorithms = legacy with
            {
                KexMethods = [legacy.FindKexMethod(kex)!],
                Ciphers = [legacy.FindCipher(cipher)!],
                Macs = [legacy.FindMac("hmac-sha1")!],
            },
            HostKeyAlgorithms = ["ssh-rsa"],
            Passwords = [new UserSecret("user", Secret)],
        };
        var device = new Device(isPrivileged);
        var options = ClientFixture.Options();
        options = options with { Config = options.Config with { Algorithms = legacy } };
        var (stream, _) = ScriptedServer.Start(device.HandleAsync, config);
        await using var client = await SshClient.ConnectAsync(stream, options).WaitAsync(ClientFixture.Limit);
        await client.SendKeepaliveAsync().WaitAsync(ClientFixture.Limit);

        using var channel = await client.StartShellAsync(new SshTerminal(Columns: 80, Rows: 24));
        using var shell = channel.AsStream();
        using var writer = new StreamWriter(shell) { AutoFlush = true };
        var expect = new SshExpect(shell);
        Assert.NotNull(await expect.ExpectAsync(new Regex(@"(?:^|[\r\n])[^\r\n]*[>#]\s*$"), ClientFixture.Limit));
        Assert.Equal(failure, await ChangePasswordAsync(failure == "username" ? "not?valid" : "n3w"));
        if (failure is null)
        {
            writer.Write("exit\r");
            Assert.Equal(0u, (await channel.WaitForExitAsync().WaitAsync(ClientFixture.Limit)).Status);
            Assert.Equal(["config t", "username user password n3w", "exit", "wr mem", "exit"], device.Commands);
        }

        Assert.Equal((80u, 24u), device.Size);

        async Task<string?> ChangePasswordAsync(string password)
        {
            writer.Write("enable\r");
            var output = await WaitAsync("password:|[>#]");
            if (Regex.IsMatch(output, @"(?i)password:\s*$"))
            {
                writer.Write($"{enable}\r");
                output = await WaitAsync("password:|[>#]");
            }

            if (!Regex.IsMatch(output, @"#\s*$"))
            {
                return "enable";
            }

            foreach (var (label, text) in new[]
            {
                ("config t", "config t"), ("username", $"username user password {password}"), ("exit", "exit"),
                ("wr mem", "wr mem"),
            })
            {
                writer.Write($"{text}\r");
                if (Regex.IsMatch(await WaitAsync("#"), @"%\s*(Invalid input|Incomplete command)[^\r\n]*"))
                {
                    return label;
                }
            }

            return null;
        }

        async Task<string> WaitAsync(string pattern)
        {
            var output = await expect.ExpectAsync(new Regex($@"(?i)[\r\n][^\r\n]*(?:{pattern})\s*$"), ClientFixture.Limit);
            Assert.NotNull(output);
            return output;
        }
    }

    /// <summary>A device that says nothing more: the wait ends on time, and tells it from an answer.</summary>
    [Fact]
    public async Task ASilentDevice()
    {
        await using var client = await ScriptedServer.ConnectAsync((server, received) =>
        {
            if (received is ServerEvent.ChannelRequest { Request: ChannelRequestKind.Shell } request)
            {
                server.SendData(request.Channel, "Press RETURN to get started"u8);
            }

            return true;
        });
        using var channel = await client.StartShellAsync();
        var expect = new SshExpect(channel.AsStream());
        do
        {
            Assert.Null(await expect.ExpectAsync(new Regex(@"[>#]\s*$"), TimeSpan.FromMilliseconds(100)));
        }
        while (expect.PendingText.Length < 27);

        Assert.False(expect.IsEnded);
        Assert.Equal("Press RETURN to get started", expect.PendingText);
    }

    /// <summary>One connection for commands and another for files, as a test rig keeps them for its Docker host.</summary>
    [Fact]
    public async Task CommandsAndFiles()
    {
        var files = new MemoryFileSystem();
        bool Serve(string name, Stream stream)
        {
            if (name != "sftp")
            {
                return false;
            }

            _ = SftpClientTests.ServeAsync(stream, new SftpServer(files));
            return true;
        }

        var options = ClientFixture.Options();
        options = options with { Config = options.Config with { KeepaliveInterval = TimeSpan.FromSeconds(10) } };
        await using var client = await SshClient.ConnectAsync(ClientFixture.Serve(null, Serve), options);
        await using var sftp = await client.OpenSftpAsync();
        const string content = "services:\n  ünïcode\n";
        using (var source = new MemoryStream(Encoding.UTF8.GetBytes(content)))
        {
            await sftp.UploadAsync(source, ".upload");
        }

        // Commands run at the same time, on the same connection.
        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => client.RunAsync($"echo {i}")));
        Assert.Equal(Enumerable.Range(0, 20).Select(i => ($"{i}\n", (uint?)0)), results);
        Assert.Equal(content, Encoding.UTF8.GetString(await sftp.ReadFileAsync(".upload")));
        await sftp.DeleteFileAsync(".upload");
        var error = await Assert.ThrowsAsync<SshException>(() => sftp.ReadFileAsync(".upload"));
        Assert.Equal(SftpStatus.NoSuchFile, Assert.IsType<SftpException>(error.InnerException).Status);
    }

    private static string Encrypted(KeyType type)
    {
        using var key = new UserKey(type.Generate());
        return Files(key).Single(file => file.Form == "PPK, encrypted").Text;
    }

    private static IEnumerable<(string Form, string Text, string? Passphrase)> Files(UserKey key)
    {
        var plain = key.ExportOpenSsh();
        yield return ("OpenSSH", plain, null);
        using var pem = Pem.Parse(plain);
        using var openSsh = SshPrivateKey.FromPem(pem, "");
        using (var inner = openSsh.InnerKey())
        using (var pkcs8 = inner!.ToPem())
        {
            var text = pkcs8.ToRepr();
            yield return ("PEM", text, null);
            if (key.KeyType.Name != "ssh-ed25519")
            {
                using AsymmetricAlgorithm other = key.KeyType.Name == "ssh-rsa" ? RSA.Create() : ECDsa.Create();
                other.ImportFromPem(text);
                var encryption = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 2048);
                yield return ("PEM, encrypted", other.ExportEncryptedPkcs8PrivateKeyPem(Secret, encryption), Secret);
            }
        }

        // Picky only writes these for new keys.
        using var encrypted = key.KeyType.Name switch
        {
            "ssh-ed25519" => SshPrivateKey.GenerateEd25519(Secret, ""),
            "ssh-rsa" => SshPrivateKey.GenerateRsa(2048, Secret, ""),
            "ecdsa-sha2-nistp256" => SshPrivateKey.GenerateEc(EcCurve.NistP256, Secret, ""),
            "ecdsa-sha2-nistp384" => SshPrivateKey.GenerateEc(EcCurve.NistP384, Secret, ""),
            _ => SshPrivateKey.GenerateEc(EcCurve.NistP521, Secret, ""),
        };
        yield return ("OpenSSH, encrypted", encrypted.ToRepr(), Secret);

        using var putty = PuttyPpk.FromOpenssh(openSsh);
        yield return ("PPK", putty.ToRepr(), null);
        var builder = PuttyPpkEncryptionConfig.Builder();
        using var protectedPutty = putty.Encrypt(Secret, builder.Build());
        yield return ("PPK, encrypted", protectedPutty.ToRepr(), Secret);
    }

    /// <summary>The command line of a router: it echoes, and asks for a password to give more rights.</summary>
    private sealed class Device(bool isPrivileged)
    {
        private readonly StringBuilder _line = new();
        private bool _isPrivileged = isPrivileged;
        private bool _isConfiguring;
        private bool _asksPassword;
        private int _tries;

        public List<string> Commands { get; } = [];

        public (uint Columns, uint Rows) Size { get; private set; }

        private string Prompt => _isConfiguring ? "Router(config)#" : _isPrivileged ? "Router#" : "Router>";

        public Task<bool> HandleAsync(ServerConnector server, ServerEvent received)
        {
            switch (received)
            {
                case ServerEvent.ChannelRequest { Request: ChannelRequestKind.Pty pty }:
                    Size = (pty.WidthChars, pty.HeightRows);
                    break;
                case ServerEvent.ChannelRequest { Request: ChannelRequestKind.Shell } shell:
                    Say(server, shell.Channel, $"\r\nAuthorized access only\r\n\r\n{Prompt}");
                    break;
                case ServerEvent.ChannelData data:
                    server.Consume(data.Channel, data.Data.Length);
                    foreach (var typed in Encoding.ASCII.GetString(data.Data.Span))
                    {
                        if (typed != '\r')
                        {
                            _line.Append(typed);
                            Say(server, data.Channel, _asksPassword ? "" : typed.ToString());
                            continue;
                        }

                        var line = _line.ToString();
                        _line.Clear();
                        Run(server, data.Channel, line);
                    }

                    break;
            }

            return Task.FromResult(true);
        }

        private void Run(ServerConnector server, ChannelId channel, string line)
        {
            if (_asksPassword)
            {
                _isPrivileged = line == Secret;
                _asksPassword = !_isPrivileged && ++_tries < 3;
                Say(server, channel, _asksPassword ? "\r\nPassword: " : $"\r\n{(_isPrivileged ? "" : "% Bad secrets\r\n")}{Prompt}");
                return;
            }

            if (line == "enable")
            {
                _asksPassword = !_isPrivileged;
                Say(server, channel, _asksPassword ? "\r\nPassword: " : $"\r\n{Prompt}");
                return;
            }

            Commands.Add(line);
            if (line == "exit" && !_isConfiguring)
            {
                server.SendChannelRequest(channel, new ChannelRequestKind.ExitStatus(0));
                server.CloseChannel(channel);
                return;
            }

            _isConfiguring = line == "config t" || (_isConfiguring && line != "exit");
            var answer = line.Contains('?') ? "                ^\r\n% Invalid input detected at '^' marker.\r\n\r\n"
                : line == "wr mem" ? "Building configuration...\r\n[OK]\r\n" : "";
            Say(server, channel, $"\r\n{answer}{Prompt}");
        }

        private static void Say(ServerConnector server, ChannelId channel, string text) =>
            server.SendData(channel, Encoding.ASCII.GetBytes(text));
    }
}
