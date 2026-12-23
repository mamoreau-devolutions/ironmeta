using System.Text;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Sftp;
using Devolutions.IronSsh.Tests.Client;
using Xunit;

namespace Devolutions.IronSsh.Tests.Proxy;

/// <summary>SFTP through the proxy, which sees each request and answer.</summary>
public class SftpProxyTests
{
    private static ProxyFixture Before(Func<Stream, Task> serve, ProxyPolicy? policy = null) => new()
    {
        Policy = policy,
        Upstream = () => ProxyFixture.Inject(ClientFixture.Serve(subsystems: (name, stream) =>
        {
            if (name == "sftp")
            {
                _ = Task.Run(() => serve(stream));
            }

            return name == "sftp";
        })),
    };

    private static ProxyFixture Before(MemoryFileSystem files, ProxyPolicy? policy = null) => Before(
        stream => SftpClientTests.ServeAsync(stream, new SftpServer(files) { Extensions = [SftpExtensions.PosixRename] }),
        policy);

    private static ProxyPolicy OnlySftp(SftpPolicy policy) => ProxyPolicy.DenyAll with
    {
        Sessions = true,
        Subsystems = Allow.Only("sftp"),
        Sftp = policy,
    };

    private static async Task DeniedAsync(Func<Task> action)
    {
        var error = await Assert.ThrowsAsync<SshException>(action).WaitAsync(ClientFixture.Limit);
        Assert.Equal(SftpStatus.PermissionDenied, error.SftpStatus);
        Assert.Contains("refused by the proxy", error.Message);
    }

    [Fact]
    public async Task RequestsAndAnswers()
    {
        var proxy = Before(new MemoryFileSystem());
        await using var client = await proxy.ConnectAsync();
        await using var sftp = await client.OpenSftpAsync();
        var data = new byte[200_000];
        Random.Shared.NextBytes(data);
        await sftp.WriteFileAsync("/protected-data", data);
        await sftp.WriteFileAsync("/scratch", [1]);
        Assert.Equal(data, await sftp.ReadFileAsync("/protected-data"));
        await DeniedAsync(() => sftp.DeleteFileAsync("/protected-data"));
        await sftp.DeleteFileAsync("/scratch");

        // The server never heard of the first one.
        Assert.Equal(200_000ul, (await sftp.GetAttributesAsync("/protected-data")).Size);
        await proxy.ExpectAsync("refused sftp Remove");
        await proxy.ExpectAsync("sftp Remove");
        await proxy.ExpectAsync("answer", proxy.Count("sftp "));
    }

    /// <summary>
    /// Servers may keep the data that comes before the request for a subsystem, and give it to that subsystem: SFTP requests
    /// sent that way went past the filter.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RequestsAheadOfTheSubsystem(bool isEarly)
    {
        var proxy = Before(new MemoryFileSystem());
        await using var client = await proxy.ConnectAsync();
        await using var channel = await client.OpenSessionAsync();
        if (isEarly)
        {
            await channel.StandardInput.WriteAsync(new byte[] { 0, 0, 0, 5, 1, 0, 0, 0, 3 });
            await channel.StandardInput.FlushAsync();
        }

        var start = channel.StartSubsystemAsync("sftp").WaitAsync(ClientFixture.Limit);
        if (isEarly)
        {
            await Assert.ThrowsAsync<SshException>(() => start);
        }
        else
        {
            await start;
        }
    }

    [Fact]
    public async Task AReadOnlyPolicy()
    {
        var files = new MemoryFileSystem();
        files.CreateDirectory("/share", new SftpAttributes());
        files.AddFile("/share/report.txt", "quarterly"u8.ToArray());
        files.AddFile("/secret.txt", "keys"u8.ToArray());
        var proxy = Before(files, OnlySftp(new SftpPolicy { IsReadOnly = true, Roots = ["/share"] }));
        await using var client = await proxy.ConnectAsync();
        await using var sftp = await client.OpenSftpAsync();
        Assert.Equal("quarterly"u8.ToArray(), await sftp.ReadFileAsync("/share/report.txt"));
        Assert.Contains(await sftp.ListDirectoryAsync("/share"), entry => entry.FileName == "report.txt");
        await DeniedAsync(() => sftp.ReadFileAsync("/secret.txt"));
        await DeniedAsync(() => sftp.ReadFileAsync("/share/../secret.txt"));

        // Only the server knows where a `..` leads.
        await DeniedAsync(() => sftp.ReadFileAsync("/share/../share/report.txt"));
        Assert.Equal(
            "quarterly"u8.ToArray(),
            await sftp.ReadFileAsync(await sftp.GetRealPathAsync("/share/../share/report.txt")));
        await DeniedAsync(() => sftp.WriteFileAsync("/share/new.txt", [1]));
        await DeniedAsync(() => sftp.DeleteFileAsync("/share/report.txt"));
        await DeniedAsync(() => sftp.RenameAsync("/share/report.txt", "/share/r", overwrite: true));
        await DeniedAsync(() => sftp.CreateDirectoryAsync("/share/d"));

        // Nothing but SFTP.
        await Assert.ThrowsAsync<SshException>(() => client.RunAsync("echo hi"));
        await Assert.ThrowsAsync<SshException>(() => client.OpenDirectTcpAsync("echo", 7));
        Assert.All(
            [
                "policy sftp open /secret.txt", "policy sftp remove /share/report.txt", "policy exec echo hi",
                "policy channel direct-tcpip",
            ],
            line => Assert.Contains(line, proxy.Journal));
        Assert.DoesNotContain(
            proxy.Journal, line => line.StartsWith("sftp ", StringComparison.Ordinal) && line.Contains("secret"));
    }

    /// <summary>
    /// Names that are not UTF-8 keep their bytes through the proxy, both ways, and the rule on a path sees the same bytes: decoded
    /// as text, <c>caf\xE8</c> and <c>caf\xE9</c> would be one name.
    /// </summary>
    [Fact]
    public async Task NamesThatAreNotUtf8()
    {
        var files = new MemoryFileSystem();
        foreach (var directory in new[] { "/caf\uDCE8", "/caf\uDCE9" })
        {
            files.CreateDirectory(directory, SftpAttributes.None);
            files.AddFile(directory + "/\uDCFF", [0xFF]);
            files.AddFile(directory + "/\uDCFE", [0xFE]);
            files.AddFile(directory + "/\uFFFD", [0xFD]);
        }

        var proxy = Before(files, OnlySftp(new SftpPolicy { Roots = ["/caf\uDCE9"] }));
        await using var client = await proxy.ConnectAsync();
        await using var sftp = await client.OpenSftpAsync();
        const string Directory = "/caf\uDCE9/";
        var listed = await sftp.ListDirectoryAsync(Directory);
        Assert.Equal([@"\xFE", @"\xFF", "\uFFFD"], listed.Select(entry => entry.DisplayName).Order(StringComparer.Ordinal));
        foreach (var entry in listed)
        {
            var path = Directory + entry.FileName;
            var expected = entry.FileName == "\uFFFD" ? (byte)0xFD : (byte)entry.FileName[0];
            Assert.Equal([expected], await sftp.ReadFileAsync(path));
            await sftp.RenameAsync(path, Directory + "new\uDCF0" + entry.FileName);
            await sftp.RenameAsync(Directory + "new\uDCF0" + entry.FileName, path, overwrite: true);
            Assert.Equal(path, await sftp.GetRealPathAsync(path));
            await sftp.CreateSymbolicLinkAsync(Directory + "link", path);
            Assert.Equal(path, await sftp.ReadLinkAsync(Directory + "link"));
            await sftp.DeleteFileAsync(Directory + "link");
            await sftp.DeleteFileAsync(path);
        }

        Assert.Empty(await sftp.ListDirectoryAsync(Directory));
        await DeniedAsync(() => sftp.ListDirectoryAsync("/caf\uDCE8"));
        await DeniedAsync(() => sftp.ReadFileAsync("/caf\uDCE8/\uDCFF"));
        await DeniedAsync(() => sftp.RenameAsync("/caf\uDCE8/\uDCFF", Directory + "a"));
        await DeniedAsync(() => sftp.RenameAsync("/caf\uDCE8/\uDCFF", Directory + "a", overwrite: true));
        await DeniedAsync(() => sftp.ListDirectoryAsync("/caf\uFFFD"));
        Assert.Contains(@"policy sftp opendir /caf\xE8", proxy.Journal);
    }

    /// <summary>
    /// Rust, round 2: the first packet went through without a look at it, whatever it was, so a request in the place of the
    /// greeting got past a policy, with a server that does not insist on one.
    /// </summary>
    [Fact]
    public async Task AFirstPacketThatIsNoGreeting()
    {
        var received = 0;
        var proxy = Before(
            async stream =>
            {
                while (await stream.ReadAsync(new byte[1000]) is > 0 and var count)
                {
                    Interlocked.Add(ref received, count);
                }
            },
            OnlySftp(new SftpPolicy { IsReadOnly = true }));
        await using var client = await proxy.ConnectAsync();
        using var channel = await client.StartSubsystemAsync("sftp");
        await channel.StandardInput.WriteAsync(new SftpRequest.Remove("/keep.txt").EncodePacket(1));
        Assert.Equal("", await channel.StandardOutput.ReadToEndAsync());
        await proxy.ExpectAsync("closed");
        Assert.Equal(0, received);
    }

    /// <summary>
    /// Rust, round 3: a refusal was sent at once, even in the middle of an answer of the server, which broke the client's stream.
    /// Rust, round 7: the standard error of the server was read as a part of its answers.
    /// </summary>
    [Fact]
    public async Task ARefusalDoesNotSplitAnAnswer()
    {
        var proxy = new ProxyFixture
        {
            Policy = ProxyPolicy.AllowAll with { Sftp = new SftpPolicy { IsReadOnly = true } },
            Upstream = () => ProxyFixture.Inject(ScriptedServer.Start(
                (server, received) =>
                {
                    if (received is ServerEvent.AuthRequest)
                    {
                        server.AcceptAuth();
                    }
                    else if (received is ServerEvent.ChannelOpenRequest open)
                    {
                        server.AcceptChannel(open.Channel);
                    }
                    else if (received is ServerEvent.ChannelRequest request)
                    {
                        server.ReplyToRequest(request.Channel, true);
                        server.SendStderr(request.Channel, "debug1: start\n"u8);
                    }
                    else if (received is ServerEvent.ChannelData { Data: var data, Channel: var channel })
                    {
                        if (data.Span[4] == SftpPacketType.Init)
                        {
                            byte[] version = [0, 0, 0, 5, SftpPacketType.Version, 0, 0, 0, 3];
                            server.SendData(channel, version);
                        }
                        else
                        {
                            // The first half goes out when this returns, the other one with the next event.
                            var answer = new SftpResponse.Status(SftpStatus.NoSuchFile, "the first").EncodePacket(1);
                            var isFirst = data.Span[4] == SftpPacketType.Stat;
                            server.SendData(channel, isFirst ? answer.AsSpan(0, 10) : answer.AsSpan(10));
                        }
                    }


                    return Task.FromResult(true);
                },
                ClientFixture.ServerConfig() with { Delegate = true }).Client),
        };
        await using var client = await proxy.ConnectAsync();
        using var channel = await client.StartSubsystemAsync("sftp");
        await channel.StandardInput.WriteAsync(new byte[] { 0, 0, 0, 5, SftpPacketType.Init, 0, 0, 0, 3 });
        Assert.Equal(SftpPacketType.Version, (await channel.StandardOutput.ReadBytesAsync(9))[4]);
        await channel.StandardInput.WriteAsync(new SftpRequest.Stat("/x").EncodePacket(1));
        var start = await channel.StandardOutput.ReadBytesAsync(10);
        await channel.StandardInput.WriteAsync(new SftpRequest.Remove("/x").EncodePacket(2));
        await proxy.ExpectAsync("policy sftp remove /x");
        await Task.Delay(100);
        await channel.StandardInput.WriteAsync(new SftpRequest.Lstat("/x").EncodePacket(3));

        var reader = new SftpPacketReader();
        reader.Push(start);
        var answers = new List<(uint, SftpResponse)>();
        while (answers.Count < 2)
        {
            reader.Push(await channel.StandardOutput.ReadBytesAsync(1));
            while (reader.TryRead(out var packet))
            {
                answers.Add(SftpResponse.DecodePacket(packet));
            }
        }

        Assert.Equal(1u, answers[0].Item1);
        Assert.Equal(SftpStatus.NoSuchFile, Assert.IsType<SftpResponse.Status>(answers[0].Item2).Code);
        Assert.Equal(2u, answers[1].Item1);
        Assert.Equal(SftpStatus.PermissionDenied, Assert.IsType<SftpResponse.Status>(answers[1].Item2).Code);
        Assert.Equal("debug1: start\n", Encoding.UTF8.GetString(await channel.StandardError.ReadBytesAsync(14)));
        Assert.Equal(1, proxy.Count("answer"));
    }

    /// <summary>
    /// Round 13 bugs: a request of a type that the proxy does not know closed the channel, with everything in progress on it,
    /// where a server answers that it does not support it. And what the proxy answers itself came before the server's version
    /// when the client had not waited for that.
    /// </summary>
    [Fact]
    public async Task ARequestThatTheProxyDoesNotKnowIsAnswered()
    {
        var proxy = Before(
            stream => SftpClientTests.ServeAsync(stream, new SftpServer(new MemoryFileSystem()), reverses: false), ProxyPolicy.AllowAll);
        await using var client = await proxy.ConnectAsync();
        using var channel = await client.StartSubsystemAsync("sftp");
        byte[] sent =
        [
            .. SftpHello.Init.EncodePacket(SftpPacketType.Init),
            0, 0, 0, 5, SftpPacketType.Symlink + 1, 0, 0, 0, 8,
            .. new SftpRequest.Stat("/").EncodePacket(9),
        ];
        await channel.StandardInput.WriteAsync(sent);
        var reader = new SftpPacketReader();
        var packets = new List<byte[]>();
        var buffer = new byte[1000];
        while (packets.Count < 3)
        {
            var count = await channel.StandardOutput.ReadAsync(buffer).AsTask().WaitAsync(ClientFixture.Limit);
            Assert.NotEqual(0, count);
            reader.Push(buffer.AsSpan(0, count));
            while (reader.TryRead(out var packet))
            {
                packets.Add(packet);
            }
        }

        Assert.Equal(SftpPacketType.Version, packets[0][0]);
        var answers = packets.Skip(1).Select(packet => SftpResponse.DecodePacket(packet)).ToDictionary(answer => answer.Id, answer => answer.Response);
        Assert.Equal(SftpStatus.OpUnsupported, Assert.IsType<SftpResponse.Status>(answers[8]).Code);
        Assert.IsType<SftpResponse.Attributes>(answers[9]);
    }
}
