using System.Diagnostics;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Xunit;

namespace Devolutions.IronSsh.Tests.Connector;

public class SshConfigTests
{
    private const string Text = """

        # Defaults first? No: OpenSSH takes the first value, so specific hosts come first.
        Host web-* !web-test
            HostName %h.example.com
            User deploy
            Port 2222
            IdentityFile ~/.ssh/id_%r_%h
            ProxyJump bastion,admin@gateway:2200

        Host web-test
            HostName test.example.com
            Ciphers -aes128*,chacha20*
            StrictHostKeyChecking accept-new

        Match exec "test -f x"
            User ignored

        Host *
            User nobody
            IdentityFile "~/.ssh/my key"
            UserKnownHostsFile ~/.ssh/known_hosts ~/.ssh/known_hosts2
            ServerAliveInterval=15
            ServerAliveCountMax 4
            RekeyLimit 512M 1h
            PreferredAuthentications publickey,keyboard-interactive,unknown
            Ciphers aes256-gcm@openssh.com,not-a-cipher
            MACs +hmac-sha2-512
            KexAlgorithms ^ecdh-sha2-nistp521
            ForwardAgent yes
            Include other.conf
            VisualHostKey yes
        """;

    private static readonly ClientConfig Defaults =
        new(new ClientCredentials("u") { Password = "p" }, new HostKeyPolicy.AcceptAny())
        {
            Algorithms = NativeAlgorithms.Default,
        };

    [Fact]
    public void ParsesAndResolves()
    {
        var config = SshConfig.Parse(Text, out var warnings);
        Assert.Equal(
            [
                new SshConfigWarning(15, "`Match exec` is not supported: section skipped"),
                new SshConfigWarning(30, "`Include` is not followed"),
                new SshConfigWarning(31, "`VisualHostKey` is not supported: ignored"),
            ],
            warnings);

        var web = config.Resolve("web-1");
        Assert.Equal(("web-1.example.com", 2222, "deploy"), (web.HostName, web.Port, web.User));

        // Accumulated in order, with tokens expanded; the quoted path keeps its space.
        Assert.Equal(["~/.ssh/id_deploy_web-1.example.com", "~/.ssh/my key"], web.IdentityFiles);
        Assert.Equal(["bastion", "admin@gateway:2200"], web.ProxyJump);
        Assert.Equal(["~/.ssh/known_hosts", "~/.ssh/known_hosts2"], web.UserKnownHostsFiles);
        Assert.Equal((15ul, 4u), (web.ServerAliveInterval, web.ServerAliveCountMax));
        Assert.Equal((512L << 20, true), (web.RekeyLimit, web.ForwardAgent));
        Assert.Null(web.StrictHostKeyChecking);

        // Negated out of the first section.
        var test = config.Resolve("web-test");
        Assert.Equal(("test.example.com", null, "nobody"), (test.HostName, test.Port, test.User));
        Assert.Equal(("-aes128*,chacha20*", "accept-new"), (test.Ciphers, test.StrictHostKeyChecking));
        Assert.Empty(test.ProxyJump);

        var other = config.Resolve("db");
        Assert.Equal("db", other.HostName);
        Assert.Equal(["~/.ssh/my key"], other.IdentityFiles);
        var none = Resolve("", "x");
        Assert.Equal(("x", null, null), (none.HostName, none.Port, none.User));
        Assert.Empty(none.IdentityFiles);
    }

    /// <summary>A byte order mark made the first line an unknown one: what is for one host then applied to all.</summary>
    [Fact]
    public void AByteOrderMarkHidesNoLine()
    {
        var config = SshConfig.Parse("\uFEFFHost one\n  User root\n  StrictHostKeyChecking no\n", out var warnings);
        Assert.Empty(warnings);
        Assert.Equal("root", config.Resolve("one").User);
        Assert.Null(config.Resolve("two").User);
        Assert.Null(config.Resolve("two").StrictHostKeyChecking);
    }

    [Fact]
    public void AppliesToAConfiguration()
    {
        var file = SshConfig.Parse(Text, out _);
        var config = file.Resolve("db").Apply(Defaults);

        // Unsupported names are dropped.
        Assert.Equal(["aes256-gcm@openssh.com"], config.Algorithms.Ciphers.Select(cipher => cipher.Name));

        // Already in the list: unchanged.
        Assert.Equal(Defaults.Algorithms.Macs, config.Algorithms.Macs);
        Assert.Equal("ecdh-sha2-nistp521", config.Algorithms.KexMethods[0].Name);
        Assert.Equal(Defaults.Algorithms.KexMethods.Count, config.Algorithms.KexMethods.Count);
        Assert.Null(config.HostKeyAlgorithms);
        Assert.Equal([AuthMethodKind.PublicKey, AuthMethodKind.KeyboardInteractive], config.AuthMethods);
        Assert.Equal((TimeSpan.FromSeconds(15), 4u), (config.KeepaliveInterval, config.KeepaliveCountMax));
        Assert.Equal(512 << 20, config.RekeyAfterBytes);

        // `-` removes from the current list (`Host web-test` comes before `Host *`).
        config = file.Resolve("web-test").Apply(Defaults);
        Assert.Equal(["aes256-gcm@openssh.com", "aes256-ctr"], config.Algorithms.Ciphers.Select(cipher => cipher.Name));

        var error = Assert.Throws<SshConnectionException>(() => Resolve("Ciphers 3des-cbc", "h").Apply(Defaults));
        Assert.Equal(SshConnectionError.NoCommonAlgorithm, error.Error);

        config = Resolve("GSSAPIAuthentication yes\nServerAliveInterval 0", "h").Apply(config);
        Assert.Equal(AuthMethodKind.GssapiWithMic, config.AuthMethods[0]);
        Assert.Null(config.KeepaliveInterval);
        config = Resolve("GSSAPIAuthentication no", "h").Apply(config);
        Assert.DoesNotContain(AuthMethodKind.GssapiWithMic, config.AuthMethods);

        Assert.Equal(
            [Compression.ZlibOpenSsh, Compression.None], Resolve("Compression yes", "h").Apply(config).Compression);
        Assert.Equal([Compression.None], Resolve("Compression no", "h").Apply(config).Compression);
    }

    [Fact]
    public void HostKeyAlgorithms()
    {
        Assert.Equal(["ssh-ed25519", "rsa-sha2-512"], Apply("ssh-ed25519,ssh-dss,rsa-sha2-512"));
        Assert.Equal("ssh-ed25519-cert-v01@openssh.com", Apply("^ssh-ed25519-cert*")[0]);
        Assert.DoesNotContain("ssh-ed25519", Apply("-ssh-ed25519"));

        static IReadOnlyList<string> Apply(string list) =>
            Resolve($"HostKeyAlgorithms {list}", "h").Apply(Defaults).HostKeyAlgorithms!.ToArray();
    }

    /// <summary>A list may add algorithms that the configuration leaves out, once the caller names them.</summary>
    [Fact]
    public void AddingToARestrictedConfiguration()
    {
        var restricted = Defaults with { Algorithms = Defaults.Algorithms with { Ciphers = [CipherAlgorithm.Gcm(256)] } };
        var host = Resolve("Ciphers +aes128-ctr", "h");
        Assert.Single(host.Apply(restricted).Algorithms.Ciphers);
        Assert.Equal(2, host.Apply(restricted, Defaults.Algorithms).Algorithms.Ciphers.Count);
    }

    [Fact]
    public void LinesAndTokens()
    {
        Assert.Equal(["a", "b c", "d"], SshConfig.SplitArguments("a \"b c\" d # comment")!);
        Assert.Null(SshConfig.SplitArguments("\"open"));
        var config = SshConfig.Parse("Host a\r\n  IdentityFile \"x\n  Port\nHost\n", out var warnings);
        Assert.Equal([2, 3, 4], warnings.Select(warning => warning.Line));
        Assert.Null(config.Resolve("a").Port);
        Assert.Equal("%h=h n:22 %r %x %", SshConfig.Expand("%%h=%h %n:%p %r %x %", "n", "h", null, null));
        SshConfig.Parse("Port,User 1\n5 1\n", out warnings);
        Assert.Equal(2, warnings.Count);
    }

    [Theory]
    [InlineData("1G", 1L << 30)]
    [InlineData("100", 100L)]
    [InlineData("1.5G", 1_610_612_736L)]
    [InlineData("1.234M", 1_293_942L)]
    [InlineData("1.05k", 1075L)]
    [InlineData("default", null)]
    [InlineData("0", null)]
    [InlineData("1.x", null)]
    [InlineData("1.5.2K", null)]
    [InlineData(".", null)]
    [InlineData("-1", null)]
    [InlineData("9999999999999999999G", null)]
    public void Sizes(string text, long? expected) => Assert.Equal(expected, SshConfig.ParseSize(text));

    [Theory]
    [InlineData("1m", 60ul)]
    [InlineData("1h30m5", 5405ul)]
    [InlineData("2M", 120ul)]
    [InlineData("1w2d", 777600ul)]
    [InlineData("", null)]
    [InlineData("m", null)]
    [InlineData("5x", null)]
    [InlineData("none", null)]
    [InlineData("99999999999999999w", null)]
    public void Times(string text, ulong? expected) => Assert.Equal(expected, SshConfig.ParseTime(text));

    [Fact]
    public void AlgorithmWildcardsNameSupportedAlgorithms()
    {
        var algorithms = Resolve("Ciphers aes*-gcm@openssh.com\nMACs ^hmac-sha2-512*", "h").Apply(Defaults).Algorithms;
        Assert.Equal(["aes256-gcm@openssh.com", "aes128-gcm@openssh.com"], algorithms.Ciphers.Select(c => c.Name));
        Assert.All(algorithms.Macs.Take(2), mac => Assert.StartsWith("hmac-sha2-512", mac.Name));
        Assert.Equal(4, algorithms.Macs.Count);
    }

    /// <summary>The post-quantum methods stay first unless the file names the methods itself.</summary>
    [Fact]
    public void KeyExchangeStaysPostQuantumFirst()
    {
        var all = Defaults.Algorithms.KexMethods.Select(method => method.Name).ToList();
        foreach (var line in new[] { "", "Compression yes", "KexAlgorithms +ecdh-sha2-nistp256", "KexAlgorithms *" })
        {
            Assert.Equal(all, Kex(line));
        }

        Assert.Equal(all.Where(name => !name.StartsWith("ecdh")), Kex("KexAlgorithms -ecdh-*"));
        Assert.Equal(
            ["ecdh-sha2-nistp384", "curve25519-sha256"], Kex("KexAlgorithms ecdh-sha2-nistp384,curve25519-sha256"));

        static IEnumerable<string> Kex(string line) =>
            Resolve(line, "h").Apply(Defaults).Algorithms.KexMethods.Select(method => method.Name);
    }

    [Fact]
    public void ARekeyLimitOfZeroIsTheDefault() =>
        Assert.Equal(Defaults.RekeyAfterBytes, Resolve("RekeyLimit 0", "h").Apply(Defaults).RekeyAfterBytes);

    [Fact]
    public void IncludesAreReadInPlace()
    {
        const string Main = "Include base.conf\nHost web\n  Include web.d/*\n  Port 2222\nHost *\n  User fallback\n";
        var config = SshConfig.Parse(Main, out var warnings, pattern => pattern switch
        {
            "base.conf" => [("base.conf", "User base\nBogus 1\n")],

            // The `Host` line of the second one opens a section of its own; `Port 2222` still belongs to `web`.
            "web.d/*" => [("web.d/a", "HostName web.example\n"), ("web.d/b", "Host db\n  Port 5432\n")],
            _ => [],
        });
        var web = config.Resolve("web");
        Assert.Equal(("web.example", 2222, "base"), (web.HostName, web.Port, web.User));

        // The file is included for `web` only, as `ssh -G` shows.
        Assert.Null(config.Resolve("db").Port);
        Assert.Null(config.Resolve("other").Port);
        Assert.Equal([new SshConfigWarning(2, "base.conf: `Bogus` is not supported: ignored")], warnings);

        // A loop stops at the depth limit.
        config = SshConfig.Parse("Include self\n", out warnings, _ => [("self", "Include self\nPort 1\n")]);
        Assert.Equal(1, config.Resolve("any").Port);
        Assert.Contains("nested more than 16", Assert.Single(warnings).Message);
    }

    /// <summary>
    /// Round 8 bugs: the sections of a file included from a <c>Host</c> applied to hosts that it does not, and the lines
    /// after an <c>Include</c> were matched again, against a <c>HostName</c> set since.
    /// </summary>
    [Fact]
    public void IncludesStayWithinTheirSection()
    {
        static IEnumerable<(string, string)> File(string pattern) => [("db", "Host db*\n  Port 5432\n")];
        var config = SshConfig.Parse(
            "Host *.lan\n  Include db\n  User lan\nHost *\n  User other\n", out _, File);
        foreach (var (host, port, user) in new (string, int?, string)[]
        {
            ("db.lan", 5432, "lan"), ("web.lan", null, "lan"), ("db.org", null, "other"),
        })
        {
            var resolved = config.Resolve(host);
            Assert.Equal((port, user), (resolved.Port, resolved.User));
        }

        config = SshConfig.Parse("Match host web\n  HostName 192.0.2.1\n  Include db\n  User www\n", out _, File);
        Assert.Equal("www", config.Resolve("web").User);
    }

    [Fact]
    public void MatchSections()
    {
        const string Sections = """
            Host short
              HostName short.example.org
            Match host *.example.org !originalhost bastion*
              User internal
            Match originalhost web,db
              Port 2222
            Match exec "true"
              Port 1
            Match all
              ConnectTimeout 5
            """;
        var config = SshConfig.Parse(Sections, out var warnings);
        Assert.Equal([new SshConfigWarning(7, "`Match exec` is not supported: section skipped")], warnings);
        var host = config.Resolve("short");
        Assert.Equal(("internal", null, 5ul), (host.User, host.Port, host.ConnectTimeout));
        Assert.Null(config.Resolve("bastion.example.org").User);
        Assert.Equal((2222, null), (config.Resolve("db").Port, config.Resolve("db").User));
    }

    [Fact]
    public void MatchUsers()
    {
        const string Sections = """
            Host jump
              User admin
            Match user admin
              Port 2200
            Match localuser alice,!bob
              ConnectTimeout 7
            Match !user adm*
              ForwardAgent yes
            """;
        var config = SshConfig.Parse(Sections, out var warnings);
        Assert.Empty(warnings);

        // The remote user from `User`.
        Check("jump", null, 2200, null, null);

        // Unknown users match nothing; negated criteria then hold.
        Check("other", null, null, null, true);

        // The caller's user wins; without a remote user, the local one is the remote one.
        Check("jump", new MatchContext { User = "guest", LocalUser = "alice" }, null, 7, true);
        Check("other", new MatchContext { LocalUser = "admin" }, 2200, null, null);
        Check("other", new MatchContext { LocalUser = "bob" }, null, null, true);

        // User names are case-sensitive.
        Check("other", new MatchContext { User = "Admin" }, null, null, true);

        void Check(string host, MatchContext? context, int? port, ulong? timeout, bool? agent)
        {
            var resolved = config.Resolve(host, context);
            Assert.Equal((port, timeout, agent), (resolved.Port, resolved.ConnectTimeout, resolved.ForwardAgent));
        }
    }

    [Fact]
    public void MatchFinalAndTagged()
    {
        const string Sections = """
            Match final host *.corp
              User finaluser
              Port 1
            Host web
              HostName web.corp
              Port 2200
              Tag prod
            Match tagged prod
              ConnectTimeout 3
            Match !final
              ForwardAgent yes
            Match canonical originalhost web
              IdentitiesOnly yes
            Match tagged dev
              ServerAliveInterval 9
            """;
        var config = SshConfig.Parse(Sections, out var warnings);
        Assert.Empty(warnings);

        // The first pass set the port; the second one matched `*.corp` against the host name.
        var web = config.Resolve("web");
        Assert.Equal((2200, "finaluser", 3ul), (web.Port, web.User, web.ConnectTimeout));
        Assert.Equal((true, true, null), (web.ForwardAgent, web.IdentitiesOnly, web.ServerAliveInterval));

        var other = config.Resolve("db.corp");
        Assert.Equal((1, "finaluser", null, null), (other.Port, other.User, other.ConnectTimeout, other.IdentitiesOnly));
        Assert.Equal(9ul, config.Resolve("db.corp", new MatchContext { Tag = "dev" }).ServerAliveInterval);
    }

    /// <summary>
    /// Round 14 bug: <c>IdentityFile none</c> read as no <c>IdentityFile</c>, which stands for the default files. Round 8 bug:
    /// with a <c>Match final</c> anywhere, every file was listed, and tried, twice.
    /// </summary>
    [Fact]
    public void IdentityFiles()
    {
        Assert.Empty(Resolve("Port 22", "h").IdentityFiles);
        Assert.Equal(["none"], Resolve("IdentityFile None", "h").IdentityFiles);
        Assert.Equal(["/k/a"], Resolve("IdentityFile none\nIdentityFile /k/a", "h").IdentityFiles);
        Assert.Equal(
            ["/a", "/b", "/c"],
            Resolve("IdentityFile /a\nIdentityFile /b\nMatch final\n  IdentityFile /c", "h").IdentityFiles);
    }

    // Round 10 bugs, found by comparing random files with `ssh -G`.

    [Theory]
    [InlineData("/k/\"in the\"/middle", "/k/in the/middle")]
    [InlineData("'/k/single quotes'", "/k/single quotes")]
    [InlineData(@"/k/escaped\ space", "/k/escaped space")]
    [InlineData("\"/k/a \\\"b\\\"\"", "/k/a \"b\"")]
    [InlineData(@"C:\keys\id", @"C:\keys\id")]
    [InlineData("\"it's\"", "it's")]
    [InlineData("/k/a#b # comment", "/k/a#b")]
    public void QuotesAndEscapesAnywhereInAnArgument(string written, string path) =>
        Assert.Equal([path], Resolve($"IdentityFile {written}", "h").IdentityFiles);

    [Theory]
    [InlineData("Tag file\nMatch tagged cli\n Port 1\nMatch tagged file\n Port 2", "h", 2)]
    [InlineData("Match tagged *\n Port 1", "h", null)]
    [InlineData("Match !tagged *\n Port 1", "h", 1)]
    [InlineData("Match tagged \"\"\n Port 1", "h", 1)]
    [InlineData("Tag x\nMatch tagged \"\"\n Port 1", "h", null)]
    [InlineData("Host web-*\n Port 1", "Web-1", null)]
    [InlineData("Match host web-*\n Port 1", "Web-1", 1)]
    [InlineData("HostName DB\nMatch final\nHost DB\n Port 1\nHost db\n Port 2", "h", 2)]
    [InlineData("Match canonical\n Port 1", "h", null)]
    [InlineData("Match canonical\n Port 1\nMatch final", "h", 1)]
    [InlineData("Match !final\nHost web\n Port 1", "Web", null)]
    [InlineData("Match host=web,!db originalhost=*\n Port 1", "web", 1)]
    [InlineData("Match host=web,!db originalhost=*\n Port 1", "db", null)]
    [InlineData("Match all=x\n Port 1", "h", null)]
    [InlineData("Match host\n Port 1", "h", null)]
    [InlineData("Match\n Port 1", "h", null)]
    [InlineData("Port 65536", "h", null)]
    public void MatchingAgainstOpenSsh(string text, string host, int? port) => Assert.Equal(port, Resolve(text, host).Port);

    [Fact]
    public void NamesToConnectTo()
    {
        var tagged = SshConfig.Parse("Tag file\nMatch tagged cli\n Port 1", out _);
        Assert.Equal(1, tagged.Resolve("h", new MatchContext { Tag = "cli" }).Port);

        // In lower case, `%n` as given.
        var resolved = Resolve("HostName %h.Example\nIdentityFile /k/%h/%n", "Web");
        Assert.Equal("web.example", resolved.HostName);
        Assert.Equal(["/k/web.example/Web"], resolved.IdentityFiles);

        // The final pass does not change the host name.
        resolved = Resolve("Match final\n HostName other\n Port 1", "h");
        Assert.Equal(("h", 1), (resolved.HostName, resolved.Port));
    }

    [Fact]
    public void ProxyJumpUrisAndProxyCommand()
    {
        Assert.Equal(["a@b:23", "c", "d"], Resolve("ProxyJump ssh://a@b:23,c,SSH://d/", "h").ProxyJump);

        // A jump host reached directly, although the rule for every host comes later.
        const string Direct = "Host jump\n ProxyCommand none\nHost *\n ProxyJump jump";
        Assert.Empty(Resolve(Direct, "jump").ProxyJump);
        Assert.Equal(["jump"], Resolve(Direct, "h").ProxyJump);
        SshConfig.Parse(Direct, out var warnings);
        Assert.Empty(warnings);
        var config = SshConfig.Parse("ProxyJump jump\nProxyCommand nc %h %p", out warnings);
        Assert.Equal(["jump"], config.Resolve("h").ProxyJump);
        Assert.Single(warnings);
    }

    /// <summary>
    /// Our reading of random files against OpenSSH's own, <c>ssh -G</c>, whose path is in <c>IRONSSH_TEST_OPENSSH</c>.
    /// <c>IRONSSH_SSH_CONFIGS</c> sets how many files, and <c>IRONSSH_SSH_CONFIG_SEED</c> the first one's seed.
    /// </summary>
    [SkippableFact]
    public void RandomFilesReadAsOpenSshDoes()
    {
        var program = Live.Require("IRONSSH_TEST_OPENSSH");
        var count = Number("IRONSSH_SSH_CONFIGS", 60);
        var first = Number("IRONSSH_SSH_CONFIG_SEED", 1);
        var directory = Directory.CreateTempSubdirectory("ironssh-config-");
        try
        {
            var defaults = Run(directory.FullName, "", [], "host")!;
            var localUser = defaults["user"][0];
            var failures = new System.Collections.Concurrent.ConcurrentBag<string>();
            var compared = 0;
            Parallel.For(first, first + count, new ParallelOptions { MaxDegreeOfParallelism = 4 }, seed =>
            {
                var files = new SshConfigFiles(seed);
                var folder = directory.CreateSubdirectory($"{seed}").FullName;

                // `C:/...` is a relative path to Git for Windows' `ssh`: `/c/...` is absolute.
                var prefix = folder.Replace('\\', '/');
                prefix = prefix.IndexOf(":/", StringComparison.Ordinal) == 1
                    ? $"/{char.ToLowerInvariant(prefix[0])}/{prefix[3..]}/"
                    : prefix + "/";
                var parts = files.Parts.ToDictionary(part => prefix + part.Key, part => part.Value);
                foreach (var (name, content) in files.Parts)
                {
                    File.WriteAllText(Path.Combine(folder, name), content);
                }

                var text = files.Text.Replace("part-", prefix + "part-").Replace("missing", prefix + "missing");
                var context = files.Context with { LocalUser = localUser };

                // Files that OpenSSH refuses are not compared: we warn and go on, by design.
                if (Run(folder, text, files.Arguments, files.Host) is not { } theirs)
                {
                    return;
                }

                Interlocked.Increment(ref compared);
                var config = SshConfig.Parse(
                    text, out _, name => parts.TryGetValue(name, out var part) ? [(name, part)] : []);
                foreach (var (name, ours) in SshConfigFiles.Describe(config.Resolve(files.Host, context), defaults))
                {
                    var other = SshConfigFiles.Normalize(name, theirs.GetValueOrDefault(name) ?? [], ours);
                    if (!ours.SequenceEqual(other))
                    {
                        failures.Add($"seed {seed}, {name}: ours [{string.Join(" | ", ours)}], "
                            + $"OpenSSH [{string.Join(" | ", other)}]\n{text}");
                    }
                }
            });
            Assert.True(failures.IsEmpty, string.Join('\n', failures.OrderBy(failure => failure.Length).Take(3)));
            Assert.True(compared > count / 3, $"only {compared} of {count} files compared");
        }
        finally
        {
            directory.Delete(true);
        }

        static int Number(string name, int value) =>
            int.TryParse(Environment.GetEnvironmentVariable(name), out var number) ? number : value;

        Dictionary<string, List<string>>? Run(string folder, string text, string[] arguments, string host)
        {
            var path = Path.Combine(folder, "config");
            File.WriteAllText(path, text);
            using var process = Process.Start(new ProcessStartInfo(program, ["-G", "-F", path, .. arguments, host])
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            })!;
            var error = process.StandardError.ReadToEndAsync();
            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            _ = error.Result;
            return process.ExitCode != 0 ? null : output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(line => line.TrimEnd('\r').Split(' ', 2))
                .Where(line => line.Length == 2)
                .GroupBy(line => line[0], line => line[1])
                .ToDictionary(group => group.Key, group => group.ToList());
        }
    }

    private static HostConfig Resolve(string text, string host) => SshConfig.Parse(text, out _).Resolve(host);
}
