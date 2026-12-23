using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Server;
using Devolutions.IronSsh.Sftp;
using Xunit;
using Xunit.Abstractions;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>
/// How commands, copies and connections end with a real Windows server, straight and through the proxy; see <see cref="Live"/>.
/// What arrives is compared, not only the exit status.
/// </summary>
public class LiveEndingTests(ITestOutputHelper output)
{
    /// <summary>Some output goes in one burst, and some has to wait for the window, while nobody reads yet.</summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CommandsThatPrintMuchAndEndAtOnce(bool isProxy)
    {
        await using var connection = await LiveConnection.OpenAsync(isProxy);
        await using var folder = await LiveFolder.CreateAsync(connection.Client);
        foreach (var length in (int[])[1, 70_000, 2 << 20, 9_000_001])
        {
            var data = RandomNumberGenerator.GetBytes(length);
            var path = await folder.WriteAsync("out.bin", data);
            foreach (var delay in (int[])[0, 1500])
            {
                using var channel = await connection.Client.StartAsync(PowerShell(
                    $"$b=[IO.File]::ReadAllBytes('{path}');[Console]::OpenStandardOutput().Write($b,0,$b.Length);exit 3"));
                await Task.Delay(delay);
                var received = await ReadAsync(channel).WaitAsync(ClientFixture.Limit);
                Assert.Equal(Convert.ToHexString(SHA256.HashData(data)), Convert.ToHexString(SHA256.HashData(received)));
                Assert.Equal(3u, (await channel.WaitForExitAsync().WaitAsync(ClientFixture.Limit)).Status);
            }
        }

        // A program that is over within milliseconds, with a text just above the buffer of a pipe.
        var text = Encoding.ASCII.GetBytes(Convert.ToBase64String(RandomNumberGenerator.GetBytes(60_000)));
        var textPath = await folder.WriteAsync("out.txt", text);
        for (var i = 0; i < 10; i++)
        {
            var result = await connection.Client.ExecuteAsync($"type \"{textPath}\"").WaitAsync(ClientFixture.Limit);
            Assert.Equal(text, result.Output);
            Assert.Equal(0u, result.Exit.Status);
        }
    }

    /// <summary>Both ways over a client that reads slowly, with new keys again and again meanwhile.</summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LargeFilesWithASlowReader(bool isProxy)
    {
        await using var connection = await LiveConnection.OpenAsync(isProxy, stream => new SlowReader(stream), 1 << 20);
        await using var folder = await LiveFolder.CreateAsync(connection.Client);
        var data = RandomNumberGenerator.GetBytes((24 << 20) + 7);
        var path = await folder.WriteAsync("copy.bin", data);
        var hash = Convert.ToHexString(SHA256.HashData(data));
        var result = await connection.Client.ExecuteAsync(PowerShell($"(Get-FileHash '{path}' -Algorithm SHA256).Hash"));
        Assert.Equal(hash, Encoding.ASCII.GetString(result.Output).Trim());

        using var copy = new MemoryStream();
        await folder.Sftp.DownloadAsync("copy.bin".In(folder), copy).WaitAsync(ClientFixture.Limit);
        Assert.Equal(hash, Convert.ToHexString(SHA256.HashData(copy.ToArray())));
    }

    /// <summary>Input whose end the client announces before it leaves, once the command is over: all of it is there.</summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InputUpToItsEnd(bool isProxy)
    {
        await using var connection = await LiveConnection.OpenAsync(isProxy);
        await using var folder = await LiveFolder.CreateAsync(connection.Client);
        var data = Lines(80_000);
        using var channel = await connection.Client.StartAsync(Save(folder, "in.bin"));
        await channel.StandardInput.WriteAsync(data).AsTask().WaitAsync(ClientFixture.Limit);
        channel.EndInput();
        Assert.Equal(0u, (await channel.WaitForExitAsync().WaitAsync(ClientFixture.Limit)).Status);
        Assert.Equal(data, await folder.Sftp.ReadFileAsync("in.bin".In(folder)));
    }

    /// <summary>
    /// A client that leaves in the middle: what got there is the beginning of what it sent, the proxy ends, and the server keeps no
    /// command.
    /// </summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AClientThatLeavesInTheMiddle(bool isProxy)
    {
        await using var observer = await LiveConnection.OpenAsync(false);
        await using var folder = await LiveFolder.CreateAsync(observer.Client);
        var (data, input) = (RandomNumberGenerator.GetBytes(16 << 20), Lines(50_000));
        await folder.WriteAsync("big.bin", data);

        // Input for a command, all written, but not ended. At the goodbye, OpenSSH drops what it has not passed on, all of it if
        // the program had no time to start.
        await using (var leaving = await LiveConnection.OpenAsync(isProxy))
        {
            using var channel = await leaving.Client.StartAsync(Save(folder, "in.bin"));
            await channel.StandardInput.WriteAsync(input).AsTask().WaitAsync(ClientFixture.Limit);
            await leaving.LeaveAsync(output);
        }

        await folder.WaitUntilUnusedAsync();
        var received = await folder.Sftp.ReadFileAsync("in.bin".In(folder));
        output.WriteLine($"proxy {isProxy}: {received.Length} bytes of input of {input.Length}");

        // The program ends the line that it got in part.
        var same = received.AsSpan().CommonPrefixLength(input);
        Assert.Equal(same == received.Length ? "" : "\r\n", Encoding.ASCII.GetString(received.AsSpan(same)));

        // An upload, whose writes the server confirmed.
        await using (var leaving = await LiveConnection.OpenAsync(isProxy))
        {
            var sftp = await leaving.Client.OpenSftpAsync();
            var file = await sftp.OpenAsync("up.bin".In(folder), SftpOpenFlags.Write | SftpOpenFlags.Create);
            await file.WriteAsync(0, data.AsMemory(0, 5 << 20));
            await leaving.LeaveAsync(output);
        }

        Assert.Equal(data[..(5 << 20)], await folder.ReadReleasedAsync("up.bin"));

        // A download and a command's output, while both are on their way.
        await using (var leaving = await LiveConnection.OpenAsync(isProxy))
        {
            var sftp = await leaving.Client.OpenSftpAsync();
            using var copy = new MemoryStream();
            var some = new TaskCompletionSource();
            var downloading = sftp.DownloadAsync("big.bin".In(folder), copy, new Progress(some));
            using var channel = await leaving.Client.StartAsync(PowerShell(
                $"$b=[IO.File]::ReadAllBytes('{folder.Path("big.bin")}');[Console]::OpenStandardOutput().Write($b,0,$b.Length)"));
            var start = await channel.StandardOutput.ReadBytesAsync(100_000);
            await some.Task.WaitAsync(ClientFixture.Limit);
            await leaving.LeaveAsync(output);
            await Assert.ThrowsAnyAsync<Exception>(() => downloading.WaitAsync(ClientFixture.Limit));
            Assert.Equal(data[..start.Length], start);
            var copied = copy.ToArray();
            Assert.Equal(data[..copied.Length], copied);
        }

        await folder.WaitUntilUnusedAsync();
        await LiveClientTests.CheckAsync(observer.Client);
    }

    private static string PowerShell(string script) => $"powershell -NoProfile -Command \"{script}\"";

    /// <summary>
    /// A command that saves its lines of input as they come. Not one of PowerShell: OpenSSH for Windows (9.5) stops for good, for
    /// OpenSSH's own client too, when much input is there before the program reads.
    /// </summary>
    private static string Save(LiveFolder folder, string name) => $"findstr . > \"{folder.Path(name)}\"";

    /// <summary>Lines that are all different.</summary>
    private static byte[] Lines(int count) => Encoding.ASCII.GetBytes(string.Concat(
        Enumerable.Range(0, count).Select(i => $"{i} {Convert.ToBase64String(RandomNumberGenerator.GetBytes(45))}\r\n")));

    private static async Task<byte[]> ReadAsync(SshChannel channel)
    {
        using var copy = new MemoryStream();
        await channel.StandardOutput.CopyToAsync(copy);
        return copy.ToArray();
    }

    private sealed class Progress(TaskCompletionSource some) : IProgress<long>
    {
        public void Report(long value)
        {
            if (value > 1 << 20)
            {
                some.TrySetResult();
            }
        }
    }

    /// <summary>Reads at most a few packets at a time, and rests after each.</summary>
    private sealed class SlowReader(Stream inner) : StubbornStream(inner)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(1, CancellationToken.None);
            return await base.ReadAsync(buffer.Length > 60_000 ? buffer[..60_000] : buffer, cancellationToken);
        }
    }

    /// <summary>A connection to the server, straight or through the proxy.</summary>
    private sealed class LiveConnection : IAsyncDisposable
    {
        private Task? _proxy;

        public required SshClient Client { get; init; }

        public static async Task<LiveConnection> OpenAsync(
            bool isProxy, Func<Stream, Stream>? wrap = null, long? rekeyAfterBytes = null)
        {
            var (host, port) = Live.Server();
            var config = LiveClientTests.Config(LiveClientTests.PasswordOnly) with { RekeyAfterBytes = rekeyAfterBytes };
            if (!isProxy)
            {
                var stream = (await TcpStreamConnector.Instance.ConnectAsync(host, port)).Stream;
                return new() { Client = await SshClient.ConnectAsync(wrap?.Invoke(stream) ?? stream, new SshClientOptions(config)) };
            }

            var filter = new LiveClientTests.Injecting(async token => new ProxyUpstream(
                (await TcpStreamConnector.Instance.ConnectAsync(host, port, token)).Stream, config));
            var (near, far) = DuplexStream.Create(256 * 1024);
            var proxy = Task.Run(() => new SshProxy(new ServerConfig(ClientFixture.HostKey)
            {
                Algorithms = NativeAlgorithms.Default,
            }).ServeAsync(far, new PolicyFilter(ProxyPolicy.AllowAll, filter)));
            var options = new SshClientOptions(new ClientConfig(
                new ClientCredentials("anyone") { Password = "proxy-pass" }, new HostKeyPolicy.AcceptAny())
            {
                Algorithms = NativeAlgorithms.Default,
                RekeyAfterBytes = rekeyAfterBytes,
            });
            return new() { Client = await SshClient.ConnectAsync(wrap?.Invoke(near) ?? near, options), _proxy = proxy };
        }

        /// <summary>Leaves, and sees that nobody waits longer than the limits.</summary>
        public async Task LeaveAsync(ITestOutputHelper output)
        {
            var start = Stopwatch.StartNew();
            await Client.DisconnectAsync().WaitAsync(ClientFixture.Limit);
            var client = start.Elapsed;
            if (_proxy is { } proxy)
            {
                await proxy.WaitAsync(ClientFixture.Limit);
            }

            output.WriteLine($"the client left within {client.TotalSeconds:0.00} s, all within {start.Elapsed.TotalSeconds:0.00} s");
            Assert.InRange(start.Elapsed.TotalSeconds, 0, 20);
        }

        public async ValueTask DisposeAsync() => await Client.DisposeAsync();
    }
}

/// <summary>A temporary folder of the server.</summary>
internal sealed class LiveFolder : IAsyncDisposable
{
    private readonly SshClient _client;

    private LiveFolder(SshClient client, SftpClient sftp, string name) => (_client, Sftp, Name) = (client, sftp, name);

    public SftpClient Sftp { get; }

    /// <summary>As SFTP names it: <c>/C:/...</c>.</summary>
    public string Name { get; }

    public static async Task<LiveFolder> CreateAsync(SshClient client)
    {
        var sftp = await client.OpenSftpAsync();
        var name = $"{await sftp.GetRealPathAsync(".")}/ironssh-{Guid.NewGuid():N}";
        await sftp.CreateDirectoryAsync(name);
        return new(client, sftp, name);
    }

    /// <summary>A file, as Windows names it.</summary>
    public string Path(string name) => $"{Name}/{name}".TrimStart('/').Replace('/', '\\');

    public async Task<string> WriteAsync(string name, byte[] data)
    {
        await Sftp.WriteFileAsync($"{Name}/{name}", data);
        return Path(name);
    }

    /// <summary>A file that a program of a client that left may still hold for a moment.</summary>
    public async Task<byte[]> ReadReleasedAsync(string name)
    {
        for (var i = 0; ; i++)
        {
            try
            {
                return await Sftp.ReadFileAsync($"{Name}/{name}");
            }
            catch (SshException e) when (e.SftpStatus == SftpStatus.Failure && i < 20)
            {
                await Task.Delay(500);
            }
        }
    }

    /// <summary>Until no program of the server has the folder in its command line, but the one that looks.</summary>
    public async Task WaitUntilUnusedAsync()
    {
        var id = Name[^32..];
        var script =
            $"@(Get-CimInstance Win32_Process|?{{$_.CommandLine -like '*{id}*' -and $_.CommandLine -notlike '*Win32_Process*'}}).Count";
        for (var i = 0; ; i++)
        {
            var result = await _client.ExecuteAsync($"powershell -NoProfile -Command \"{script}\"").WaitAsync(ClientFixture.Limit);
            var count = Encoding.ASCII.GetString(result.Output).Trim();
            if (count == "0")
            {
                return;
            }

            Assert.True(i < 20, $"{count} programs of clients that left still run");
            await Task.Delay(500);
        }
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var entry in await Sftp.ListDirectoryAsync(Name))
        {
            await Sftp.DeleteFileAsync($"{Name}/{entry.FileName}");
        }

        await Sftp.DeleteDirectoryAsync(Name);
        await Sftp.DisposeAsync();
    }
}

file static class Names
{
    public static string In(this string name, LiveFolder folder) => $"{folder.Name}/{name}";
}
