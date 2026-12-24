using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Cli;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Server;
using Devolutions.IronSsh.Sftp;
using Devolutions.IronSsh.Tests.Client;
using Xunit;

namespace Devolutions.IronSsh.Tests.Cli;

/// <summary>The command-line tool against the test server, over TCP.</summary>
public sealed class ToolTests : IDisposable
{
    private readonly MemoryFileSystem _files = new();
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ironssh-tool-");
    private readonly TcpServer _server;
    private readonly string _fingerprint = ClientFixture.HostKey.Fingerprint;

    public ToolTests() => _server = new TcpServer(stream => new SshServer(ClientFixture.ServerConfig(), (name, channel) =>
    {
        if (name == "sftp")
        {
            _ = Task.Run(() => SftpClientTests.ServeAsync(channel, new SftpServer(_files)));
        }

        return name == "sftp";
    }).ServeAsync(stream));

    public void Dispose()
    {
        _server.Dispose();
        _directory.Delete(recursive: true);
    }

    private string Host => $"user@127.0.0.1:{_server.Port}";

    /// <summary>A run of the tool, with what it prints.</summary>
    private sealed class Run
    {
        public MemoryStream Output { get; } = new();

        public MemoryStream ErrorOutput { get; } = new();

        public ITerminal? Terminal { get; init; }

        public Dictionary<string, string> Variables { get; init; } = new() { ["IRONSSH_PASSWORD"] = "secret" };

        public string Text => Encoding.UTF8.GetString(Output.ToArray());

        public string Errors
        {
            get
            {
                lock (ErrorOutput)
                {
                    return Encoding.UTF8.GetString(ErrorOutput.ToArray());
                }
            }
        }

        public Task<int> StartAsync(string[] args, string input = "", CancellationToken cancellationToken = default) =>
            Task.Run(
                () => new Tool
                {
                    Input = new MemoryStream(Encoding.UTF8.GetBytes(input)),
                    Output = Output,
                    ErrorOutput = ErrorOutput,
                    Terminal = Terminal,
                    Variable = name => Variables.GetValueOrDefault(name),
                }.RunAsync(args, cancellationToken),
                CancellationToken.None);

        public async Task<Match> ExpectErrorAsync(string pattern)
        {
            for (var i = 0; i < 10_000; i++)
            {
                if (Regex.Match(Errors, pattern) is { Success: true } match)
                {
                    return match;
                }

                await Task.Delay(10);
            }

            throw new TimeoutException($"no {pattern} in: {Errors}");
        }
    }

    private async Task<Run> SucceedAsync(string[] args, string input = "")
    {
        var run = new Run();
        var code = await run.StartAsync(args, input).WaitAsync(ClientFixture.Limit);
        Assert.True(code == 0, $"{code}: {run.Errors}");
        return run;
    }

    private string[] Accepted(params string[] args) => ["--fingerprint", _fingerprint, .. args];

    /// <summary>A terminal whose user answers these, then types these keys.</summary>
    private sealed class FakeTerminal(string[] answers, params string[] keys) : ITerminal
    {
        private readonly Queue<string> _answers = new(answers);
        private readonly Queue<string> _keys = new(keys);

        public ConcurrentQueue<string> Prompts { get; } = [];

        public (uint Columns, uint Rows) Size { get; private set; } = (100, 30);

        public string Type => "vt100";

        public string? Ask(string prompt, bool echo)
        {
            Prompts.Enqueue($"{(echo ? "" : "hidden ")}{prompt}");
            return _answers.TryDequeue(out var answer) ? answer : null;
        }

        public IDisposable EnterRawMode() => new MemoryStream();

        public async ValueTask<byte[]> ReadKeysAsync(CancellationToken cancellationToken)
        {
            if (_keys.TryDequeue(out var keys))
            {
                if (keys == "resize")
                {
                    Size = (120, 40);
                    await Task.Delay(1500, cancellationToken);
                    return [];
                }

                return Encoding.UTF8.GetBytes(keys);
            }

            await Task.Delay(Timeout.Infinite, cancellationToken);
            return [];
        }
    }

    // ---- Sessions ----

    [Fact]
    public async Task Commands()
    {
        var run = new Run();
        Assert.Equal(3, await run.StartAsync(Accepted("exec", Host, "exit", "3")));
        Assert.Equal("hello -x\n", (await SucceedAsync(Accepted("exec", Host, "echo", "hello", "-x"))).Text);
        Assert.Equal("some input", (await SucceedAsync(Accepted("exec", Host, "cat"), "some input")).Text);
    }

    [Fact]
    public async Task AShellOnATerminal()
    {
        var run = new Run { Terminal = new FakeTerminal([], "pty\n", "resize", "pty\n", "exit 4\n") };
        Assert.Equal(4, await run.StartAsync(Accepted("shell", Host)).WaitAsync(ClientFixture.Limit));
        Assert.Equal("$ vt100 100x30\n$ vt100 120x40\n$ ", run.Text);
    }

    [Fact]
    public async Task Forwardings()
    {
        using var source = new CancellationTokenSource();
        var run = new Run();
        var running = run.StartAsync(Accepted("forward", Host, "-L", "0:echo:7", "-D", "0", "-R", "0:127.0.0.1:1"), "", source.Token);
        var local = await run.ExpectErrorAsync(@"127\.0\.0\.1:(\d+) goes to echo:7, from the server\n");
        await run.ExpectErrorAsync(@"is a SOCKS proxy, through the server\n");
        await run.ExpectErrorAsync(@"port \d+ of the server goes to 127\.0\.0\.1:1, from here\n");
        using (var socket = new TcpClient())
        {
            await socket.ConnectAsync(IPAddress.Loopback, int.Parse(local.Groups[1].Value));
            await socket.GetStream().WriteAsync("ping"u8.ToArray());
            Assert.Equal("ping"u8.ToArray(), await socket.GetStream().ReadBytesAsync(4));
        }

        await source.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running.WaitAsync(ClientFixture.Limit));
    }

    // ---- Files ----

    [Fact]
    public async Task Files()
    {
        var local = Path.Combine(_directory.FullName, "report.txt");
        await File.WriteAllTextAsync(local, "quarterly");
        await SucceedAsync(Accepted("sftp", Host, "mkdir", "/share"));
        await SucceedAsync(Accepted("sftp", Host, "put", local, "/share"));
        await SucceedAsync(Accepted("sftp", Host, "put", "-", "/share/input"), "typed");
        await SucceedAsync(Accepted("sftp", Host, "mv", "/share/input", "/share/a\u001b[2Jb"));

        // A name cannot steer the terminal.
        var list = await SucceedAsync(Accepted("sftp", Host, "ls", "/share"));
        Assert.Matches(@"^- +5 +\S* ?\S* a\?\[2Jb\n- +9 +\S* ?\S* report\.txt\n$", list.Text);

        await SucceedAsync(Accepted("sftp", Host, "get", "/share/report.txt", Path.Combine(_directory.FullName, "copy")));
        Assert.Equal("quarterly", await File.ReadAllTextAsync(Path.Combine(_directory.FullName, "copy")));
        Assert.Equal("quarterly", (await SucceedAsync(Accepted("sftp", Host, "get", "/share/report.txt", "-"))).Text);

        // What was there stays when the copy fails.
        var run = new Run();
        Assert.Equal(255, await run.StartAsync(Accepted("sftp", Host, "get", "/share/none", local)));
        Assert.Equal("quarterly", await File.ReadAllTextAsync(local));
        Assert.Equal(2, _directory.GetFiles().Length);
        Assert.StartsWith("error: ", run.Errors);

        await SucceedAsync(Accepted("sftp", Host, "rm", "/share/report.txt"));
        Assert.Equal(255, await new Run().StartAsync(Accepted("sftp", Host, "rmdir", "/share")));
    }

    // ---- Logins ----

    [Fact]
    public async Task HostKeys()
    {
        var known = Path.Combine(_directory.FullName, "known_hosts");
        await File.WriteAllTextAsync(known, "# no line end");
        string[] args = ["--known-hosts", known, "exec", Host, "echo", "in"];

        // Without a terminal, an unknown key is refused.
        var run = new Run();
        Assert.Equal(255, await run.StartAsync(args));
        Assert.Contains("host key", run.Errors);

        var terminal = new FakeTerminal(["no"]);
        Assert.Equal(255, await new Run { Terminal = terminal }.StartAsync(args));
        Assert.Contains("yes/no", Assert.Single(terminal.Prompts));
        Assert.Equal(0, await new Run { Terminal = new FakeTerminal(["yes"]) }.StartAsync(args));
        Assert.Equal(0, await new Run().StartAsync(args));
        Assert.Equal(2, (await File.ReadAllLinesAsync(known)).Length);

        // A key that changed is refused without a question.
        var other = HostKey.Parse(UserKey.Generate(NativeAlgorithms.Ed25519).PublicKeyBlob, NativeAlgorithms.Default);
        await File.WriteAllTextAsync(known, KnownHosts.FormatLine($"[127.0.0.1]:{_server.Port}", other));
        run = new Run { Terminal = terminal = new FakeTerminal(["yes"]) };
        Assert.Equal(255, await run.StartAsync(args));
        Assert.Empty(terminal.Prompts);
        Assert.Contains("may be another server", run.Errors);
        Assert.Equal(255, await new Run().StartAsync(["--fingerprint", other.Fingerprint, "exec", Host, "echo"]));

        var scan = await SucceedAsync(["keyscan", $"127.0.0.1:{_server.Port}"]);
        await File.WriteAllTextAsync(known, scan.Text);
        Assert.Equal(0, await new Run().StartAsync(args));
    }

    [Fact]
    public async Task Passwords()
    {
        // The environment first, then the terminal, up to three times.
        var terminal = new FakeTerminal(["wrong", "secret"]);
        var run = new Run { Terminal = terminal, Variables = [] };
        Assert.Equal(0, await run.StartAsync(Accepted("exec", Host, "exit", "0")).WaitAsync(ClientFixture.Limit));
        Assert.Equal(["hidden Password of user@127.0.0.1: ", "hidden Password of user@127.0.0.1: "], terminal.Prompts);

        run = new Run { Variables = new() { ["IRONSSH_PASSWORD"] = "hunter2" } };
        Assert.Equal(255, await run.StartAsync(Accepted("exec", Host, "echo")).WaitAsync(ClientFixture.Limit));
        Assert.DoesNotContain("hunter2", run.Errors);
    }

    /// <summary>The certificates for a KDC proxy: a file without one is an error, and not the system's trust alone.</summary>
    [Fact]
    public async Task TheAuthoritiesOfTheKdcProxy()
    {
        var file = Path.Combine(_directory.FullName, "ca.pem");
        await File.WriteAllTextAsync(file, "nothing");
        var run = new Run();
        await run.StartAsync(["exec", "--fingerprint", _fingerprint, "--kerberos", "--kdc-ca", file, Host, "echo", "x"])
            .WaitAsync(ClientFixture.Limit);
        Assert.Contains("no certificate", run.Errors, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, SecurityBackend.Auto)]
    [InlineData("auto", SecurityBackend.Auto)]
    [InlineData("sspi-rs", SecurityBackend.Portable)]
    [InlineData("SYSTEM", SecurityBackend.System)]
    public void ReadsTheSecurityLibrary(string? name, SecurityBackend expected)
    {
        string[] option = name is null ? [] : ["--sspi", name];
        Assert.Equal(expected, Arguments.Parse(["exec", "--kerberos", .. option, Host, "echo"]).Backend);
    }

    [Fact]
    public void DelegatesWhenAsked()
    {
        Assert.False(Arguments.Parse(["exec", "--current-user", Host, "echo"]).Delegates);
        var arguments = Arguments.Parse(["exec", "--delegate", Host, "echo"]);
        Assert.True(arguments is { Delegates: true, UsesKerberos: true, UsesCurrentUser: false });
    }

    /// <summary>The option reaches the login.</summary>
    [Fact]
    public async Task OnlyTheLibraryOfWindowsDelegates()
    {
        using var server = new TcpServer(
            stream => new SshServer(ClientFixture.ServerConfig() with { AcceptGssapi = true }).ServeAsync(stream));
        var run = new Run { Variables = new() { ["IRONSSH_PASSWORD"] = "other" } };
        await run.StartAsync(Accepted("exec", "--delegate", $"user@127.0.0.1:{server.Port}", "echo"))
            .WaitAsync(ClientFixture.Limit);
        Assert.Contains("only the SSPI of Windows can delegate", run.Errors, StringComparison.Ordinal);
    }

    [Fact]
    public void RefusesAnotherSecurityLibrary()
    {
        var error = Assert.Throws<UsageException>(() => Arguments.Parse(["exec", "--sspi", "windows", Host, "echo"]));
        Assert.Contains("auto, sspi-rs, system", error.Message);
    }

    /// <summary>What the library cannot do is an error, and the other one does not take over.</summary>
    [Fact]
    public async Task TheSecurityLibraryIsThatOfTheLogin()
    {
        using var server = new TcpServer(
            stream => new SshServer(ClientFixture.ServerConfig() with { AcceptGssapi = true }).ServeAsync(stream));
        // Not the password of the server, with which the login would go on.
        var run = new Run { Variables = new() { ["IRONSSH_PASSWORD"] = "other" } };
        await run.StartAsync(Accepted(
                "exec", "--kerberos", "--sspi", "system", "--kdc", "tcp://127.0.0.1:1", $"user@127.0.0.1:{server.Port}", "echo"))
            .WaitAsync(ClientFixture.Limit);
        Assert.Contains(
            OperatingSystem.IsWindows() ? "finds the KDC itself" : "only Windows has its SSPI",
            run.Errors,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task KeysAndConfiguration()
    {
        var key = UserKey.Generate(NativeAlgorithms.Ed25519);
        using var server = new TcpServer(stream => new SshServer(
            ClientFixture.ServerConfig(key) with { Passwords = [] }).ServeAsync(stream));
        var identity = Path.Combine(_directory.FullName, "id");
        await File.WriteAllTextAsync(identity, key.ExportOpenSsh());
        var host = $"user@127.0.0.1:{server.Port}";
        Assert.Equal("a\n", (await SucceedAsync(Accepted("-i", identity, "exec", host, "echo", "a"))).Text);

        var config = Path.Combine(_directory.FullName, "config");
        await File.WriteAllTextAsync(
            config, $"Host box\n  HostName 127.0.0.1\n  Port {server.Port}\n  User user\n  IdentityFile \"{identity}\"\n");
        Assert.Equal("b\n", (await SucceedAsync(Accepted("-F", config, "exec", "box", "echo", "b"))).Text);
    }

    /// <summary>A key is remembered in the file that the configuration reads, or it would be asked about each time.</summary>
    [Fact]
    public async Task TheKnownHostsOfTheConfiguration()
    {
        var known = Path.Combine(_directory.FullName, "configured");
        var config = Path.Combine(_directory.FullName, "config");
        string[] args = ["-F", config, "exec", "box", "echo"];
        async Task ConfigureAsync(string files) => await File.WriteAllTextAsync(
            config, $"Host box\n  HostName 127.0.0.1\n  Port {_server.Port}\n  User user\n  UserKnownHostsFile {files}\n");

        await ConfigureAsync($"\"{known}\" \"{known}2\"");
        Assert.Equal(0, await new Run { Terminal = new FakeTerminal(["yes"]) }.StartAsync(args));
        Assert.Single(await File.ReadAllLinesAsync(known));
        Assert.Equal(0, await new Run().StartAsync(args));
        Assert.False(File.Exists(known + "2"));

        // `none` keeps nothing: neither a file of that name nor the default one.
        await ConfigureAsync("none");
        var terminal = new FakeTerminal(["yes"]);
        Assert.Equal(0, await new Run { Terminal = terminal }.StartAsync(args));
        Assert.DoesNotContain("remember", Assert.Single(terminal.Prompts));
        Assert.False(File.Exists("none"));
    }

    /// <summary>A download that fails here leaves nothing that would stop the next one.</summary>
    [Fact]
    public async Task ADownloadThatCannotBeKept()
    {
        _files.AddFile("/f", "text"u8);
        var local = Path.Combine(_directory.FullName, "target");
        Directory.CreateDirectory(Path.Combine(local, "f"));
        Assert.Equal(255, await new Run().StartAsync(Accepted("sftp", Host, "get", "/f", local)));
        Assert.Empty(Directory.GetFiles(local));
        Directory.Delete(Path.Combine(local, "f"));
        await SucceedAsync(Accepted("sftp", Host, "get", "/f", local));
        Assert.Equal("text", await File.ReadAllTextAsync(Path.Combine(local, "f")));

        // The file of another download that still runs is not ours to delete.
        await File.WriteAllTextAsync(Path.Combine(local, "f.partial"), "other");
        Assert.Equal(255, await new Run().StartAsync(Accepted("sftp", Host, "get", "/f", local)));
        Assert.Equal("other", await File.ReadAllTextAsync(Path.Combine(local, "f.partial")));
    }

    // ---- The proxy ----

    [Fact]
    public async Task Proxy()
    {
        using var source = new CancellationTokenSource();
        var record = Path.Combine(_directory.FullName, "sessions");
        var proxy = new Run
        {
            Variables = new() { ["IRONSSH_PASSWORD"] = "secret", ["IRONSSH_PROXY_PASSWORD"] = "proxy-pass" },
        };
        var running = proxy.StartAsync(
            Accepted(
                "proxy", Host, "--listen", "127.0.0.1:0", "--deny", "rm ", "--record", record, "--read-only", "--no-forwarding"),
            "",
            source.Token);
        var listening = await proxy.ExpectErrorAsync(@"listening on 127\.0\.0\.1:(\d+), host key (\S+)\n");
        string[] through = ["--fingerprint", listening.Groups[2].Value];
        var host = $"anyone@127.0.0.1:{listening.Groups[1].Value}";

        async Task<(int Code, string Output)> UseAsync(string password, params string[] args)
        {
            var run = new Run { Variables = new() { ["IRONSSH_PASSWORD"] = password } };
            var code = await run.StartAsync([.. through, .. args]).WaitAsync(ClientFixture.Limit);
            return (code, run.Text);
        }

        Assert.Equal((0, "hi\n"), await UseAsync("proxy-pass", "exec", host, "echo", "hi"));
        Assert.Equal((255, ""), await UseAsync("secret", "exec", host, "echo", "hi"));
        Assert.Equal((255, ""), await UseAsync("proxy-pass", "exec", host, "rm", "x"));
        Assert.Equal((255, ""), await UseAsync("proxy-pass", "sftp", host, "mkdir", "/d"));
        Assert.Equal((0, ""), await UseAsync("proxy-pass", "sftp", host, "ls", "/"));
        Assert.Equal(255, (await UseAsync("proxy-pass", "forward", host, "-R", "0:127.0.0.1:1")).Code);
        await proxy.ExpectErrorAsync(@"\] refused: exec rm x\n");
        await proxy.ExpectErrorAsync(@"\] refused: sftp mkdir /d\n");
        await proxy.ExpectErrorAsync(@"\] refused: global request tcpip-forward\n");
        await proxy.ExpectErrorAsync(@"\] login as anyone: refused\n");
        await proxy.ExpectErrorAsync(@"(?s)(\] recorded .*){3}");
        await source.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running.WaitAsync(ClientFixture.Limit));
        Assert.DoesNotContain("secret", proxy.Errors);
        Assert.DoesNotContain("proxy-pass", proxy.Errors);
        Assert.Contains(Directory.GetFiles(record), file => File.ReadAllText(file).Contains("\"o\",\"hi\\n\""));
    }

    // ---- The command line ----

    [Theory]
    [InlineData("exec", "exec needs a host")]
    [InlineData("exec host", "exec needs a command")]
    [InlineData("nothing host", "unknown command")]
    [InlineData("shell host -x", "unknown option -x")]
    [InlineData("shell host:0", "not a number between 1 and 65535")]
    [InlineData("shell -p", "-p needs a value")]
    [InlineData("forward host", "forward needs -L, -R or -D")]
    [InlineData("forward host -L 1:2", "not a forwarding")]
    [InlineData("sftp host get", "wrong number of arguments")]
    [InlineData("sftp host what", "unknown command of sftp")]
    public async Task Mistakes(string line, string message)
    {
        var run = new Run();
        Assert.Equal(255, await run.StartAsync(line.Split(' ')));
        Assert.Contains(message, run.Errors);
        Assert.Contains("usage: ironssh", run.Errors);
    }

    /// <summary>What may be a password stays out of the error, which a script may log, and out of the command of the server.</summary>
    [Theory]
    [InlineData("exec --password=secret host id", "unknown option --password...")]
    [InlineData("exec -Psecret host id", "unknown option -P...")]
    [InlineData("exec -psecret host id", "unknown option -p...")]
    [InlineData("exec -p secret host id", "-p: not a number")]
    [InlineData("exec host -Psecret id", "the options come before the host")]
    [InlineData("exec host -p secret id", "the options come before the host")]
    [InlineData("sftp host -Psecret ls", "unknown command of sftp")]
    [InlineData("shell me:secret@host:secret", "the port: not a number")]
    [InlineData("shell ssh://me:secret@host", "the host is not a URL")]
    [InlineData("shell host --sspi secret", "--sspi is one of")]
    [InlineData("forward host -L secret", "-L: not a forwarding")]
    [InlineData("secret host", "unknown command")]
    public async Task ErrorsDoNotShowWhatMayBeAPassword(string line, string message)
    {
        var run = new Run();
        Assert.Equal(255, await run.StartAsync(line.Split(' ')));
        var error = run.Errors.Split('\n')[0];
        Assert.StartsWith($"error: {message}", error);
        Assert.DoesNotContain("secret", error);
    }

    [Fact]
    public void Hosts()
    {
        var args = Arguments.Parse(["-p", "2022", "exec", @"DOMAIN\me@corp@[::1]:22", "ls", "-l", "--", "-p"]);
        Assert.Equal((@"DOMAIN\me@corp", "::1", 2022), (args.User, args.Host, args.Port));
        Assert.Equal(["ls", "-l", "--", "-p"], args.Operands);
        args = Arguments.Parse(["shell", "fe80::1", "-L", "[::1]:80:[fe80::2]:443", "-D", "1080"]);
        Assert.Equal(("fe80::1", null), (args.Host, args.Port));
        Assert.Equal([new Arguments.Forwarding("::1", 80, "fe80::2", 443)], args.LocalForwardings);
        Assert.Equal([new Arguments.Forwarding("127.0.0.1", 1080, "", 0)], args.DynamicForwardings);
    }

    [Theory]
    [InlineData('a', ConsoleKey.A, ConsoleModifiers.None, "a")]
    [InlineData('\u0003', ConsoleKey.C, ConsoleModifiers.Control, "\u0003")]
    [InlineData('\r', ConsoleKey.Enter, ConsoleModifiers.None, "\r")]
    [InlineData('\b', ConsoleKey.Backspace, ConsoleModifiers.None, "\u007f")]
    [InlineData('\0', ConsoleKey.UpArrow, ConsoleModifiers.None, "\u001b[A")]
    [InlineData('\0', ConsoleKey.LeftArrow, ConsoleModifiers.Control, "\u001b[1;5D")]
    [InlineData('\0', ConsoleKey.Delete, ConsoleModifiers.None, "\u001b[3~")]
    [InlineData('\0', ConsoleKey.F1, ConsoleModifiers.None, "\u001bOP")]
    [InlineData('\0', ConsoleKey.F5, ConsoleModifiers.None, "\u001b[15~")]
    [InlineData('\0', ConsoleKey.F6, ConsoleModifiers.None, "\u001b[17~")]
    [InlineData('\0', ConsoleKey.F10, ConsoleModifiers.None, "\u001b[21~")]
    [InlineData('b', ConsoleKey.B, ConsoleModifiers.Alt, "\u001bb")]
    [InlineData('@', ConsoleKey.D2, ConsoleModifiers.Alt | ConsoleModifiers.Control, "@")]
    [InlineData('\0', ConsoleKey.LeftWindows, ConsoleModifiers.None, "")]
    public void Keys(char character, ConsoleKey key, ConsoleModifiers modifiers, string sent) => Assert.Equal(
        sent,
        SystemTerminal.Encode(new ConsoleKeyInfo(
            character,
            key,
            modifiers.HasFlag(ConsoleModifiers.Shift),
            modifiers.HasFlag(ConsoleModifiers.Alt),
            modifiers.HasFlag(ConsoleModifiers.Control))));
}
