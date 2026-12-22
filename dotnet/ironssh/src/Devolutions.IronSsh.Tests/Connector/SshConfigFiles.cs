using System.Globalization;
using System.Text;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;

namespace Devolutions.IronSsh.Tests.Connector;

/// <summary>Random configuration files, for <see cref="SshConfigTests.RandomFilesReadAsOpenSshDoes"/>.</summary>
internal sealed class SshConfigFiles
{
    private static readonly string[] Hosts = ["web-1", "db", "Web-1", "db.example.com", "10.0.0.7"];

    private static readonly string[] Patterns =
    [
        "*", "web-*", "web-?", "db", "DB*", "!db", "!web-1", "*.example.com", "10.0.0.*", "\"db\"", "zzz", "W*",
    ];

    private static readonly string[] Lists =
        ["*", "web-*,db", "!db,*", "db*", "alice", "ali*,!alice", "blue", "b*,!blue", "10.*", "WEB-1"];

    private static readonly (string Keyword, string[] Values)[] Options =
    [
        ("HostName", ["%h.example.com", "real.example.com", "10.0.0.7", "%n-%%x", "DB.Example.com", "db"]),
        ("Port", ["22", "2222", "65535", "0022"]),
        ("User", ["alice", "bob", "\"carol d\"", "Alice"]),
        ("IdentityFile",
        [
            "/k/a", "/k/b", "\"/k/with space\"", "/k/\"in the\"/mid", "'/k/single q'", "/k/esc\\ aped", "/k/a#b",
            "none", "\"/k/quo\\\"te\"", "/k/back\\slash", "\"/k/two\\\\back\"",
        ]),
        ("CertificateFile", ["/c/a", "/c/b", "\"/c/a\""]),
        ("IdentitiesOnly", ["yes", "no", "true", "False", "YES"]),
        ("ProxyJump", ["none", "jump", "a@jump:23,b", "bob@[::1]:24", "ssh://a@b:23", "a,ssh://b"]),
        ("UserKnownHostsFile", ["/h/a", "/h/a /h/b", "\"/h/a b\" /h/c", "none"]),
        ("StrictHostKeyChecking", ["yes", "no", "ask", "accept-new", "off", "true", "YES"]),
        ("ServerAliveInterval", ["0", "15", "1m", "1h30m", "2M"]),
        ("ServerAliveCountMax", ["0", "3", "7"]),
        ("Ciphers", ["aes256-ctr", "+aes128-ctr", "-aes*", "^aes256-ctr,aes128-ctr", "aes256-ctr,aes128-ctr"]),
        ("ForwardAgent", ["yes", "no"]),
        ("RekeyLimit", ["1G", "128K", "500M 1h", "default", "default none", "4096", "20m"]),
        ("ConnectTimeout", ["10", "1m", "none"]),
        ("GSSAPIAuthentication", ["yes", "no"]),
        ("Compression", ["yes", "no"]),
        ("PreferredAuthentications", ["publickey", "password,publickey", "keyboard-interactive"]),
        ("KexAlgorithms",
        [
            "-ecdh*,curve*", "^ecdh-sha2-nistp521", "+diffie-hellman-group14-sha256",
            "ecdh-sha2-nistp384,ecdh-sha2-nistp256", "-*",
        ]),
        ("MACs", ["-*etm*", "^hmac-sha2-512", "hmac-sha2-256,hmac-sha2-512", "+hmac-sha2-256"]),
        ("Include", ["part-0", "part-1", "part-0 part-1", "missing", "\"part-1\""]),
        ("ProxyCommand", ["none", "nc %h %p"]),
        ("Tag", ["blue", "red"]),
    ];

    private readonly Random _random;

    public SshConfigFiles(int seed)
    {
        _random = new Random(seed);
        Text = CreateFile();
        Host = Pick(Hosts);
        Context = new MatchContext
        {
            User = _random.Next(3) == 0 ? "alice" : null,
            Tag = _random.Next(3) == 0 ? "blue" : null,
        };

        // Without a tag, `Match tagged *` holds up to OpenSSH 9 and not after: always set one.
        Text = Context.Tag is null ? "Tag red\n" + Text : Text;
        Parts = new[] { "part-0", "part-1" }.ToDictionary(name => name, _ => CreateFile().Replace("part-", "missing-"));
    }

    public string Text { get; }

    public string Host { get; }

    public MatchContext Context { get; }

    /// <summary>The files that it includes.</summary>
    public Dictionary<string, string> Parts { get; }

    public string[] Arguments =>
        [.. Context.User is null ? [] : new[] { "-l", Context.User }, .. Context.Tag is null ? [] : new[] { "-P", Context.Tag }];

    /// <summary>What we resolved, in the words of <c>ssh -G</c>. An option that is not set is left out.</summary>
    public static IEnumerable<(string Name, List<string> Values)> Describe(
        HostConfig host, Dictionary<string, List<string>> defaults)
    {
        var strict = host.StrictHostKeyChecking?.ToLowerInvariant();
        var values = new List<(string Name, IEnumerable<string?> Values)>
        {
            ("hostname", [host.HostName]),
            ("port", [$"{host.Port ?? 22}"]),
            ("user", [host.User]),
            ("identitiesonly", [Flag(host.IdentitiesOnly)]),
            ("forwardagent", [Flag(host.ForwardAgent)]),
            ("gssapiauthentication", [Flag(host.GssapiAuthentication)]),
            ("compression", [Flag(host.Compression)]),
            ("stricthostkeychecking", [strict switch { "yes" => "true", "no" or "off" => "false", _ => strict }]),
            ("serveraliveinterval", [host.ServerAliveInterval?.ToString(CultureInfo.InvariantCulture)]),
            ("serveralivecountmax", [host.ServerAliveCountMax?.ToString(CultureInfo.InvariantCulture)]),
            ("connecttimeout", [host.ConnectTimeout?.ToString(CultureInfo.InvariantCulture)]),
            ("rekeylimit", [$"{host.RekeyLimit ?? 0}"]),
            ("preferredauthentications",
                [host.PreferredAuthentications is null ? null : string.Join(',', host.PreferredAuthentications)]),
            ("proxyjump", [host.ProxyJump.Count == 0 ? null : string.Join(',', host.ProxyJump)]),
            ("identityfile", host.IdentityFiles),
            ("certificatefile", host.CertificateFiles),
            ("userknownhostsfile", [host.UserKnownHostsFiles.Count == 0 ? null : string.Join(' ', host.UserKnownHostsFiles)]),
        };

        // Start from the algorithms that both sides have, in OpenSSH's default order.
        var all = NativeAlgorithms.Default;
        var common = all with
        {
            Ciphers = Common("ciphers", all.Ciphers, cipher => cipher.Name),
            KexMethods = Common("kexalgorithms", all.KexMethods, method => method.Name),
            Macs = Common("macs", all.Macs, mac => mac.Name),
        };
        var config = new ClientConfig(new ClientCredentials("u"), new HostKeyPolicy.AcceptAny()) { Algorithms = common };
        try
        {
            var applied = host.Apply(config, all).Algorithms;
            values.Add(("ciphers", [string.Join(',', applied.Ciphers.Select(cipher => cipher.Name))]));
            values.Add(("kexalgorithms", [string.Join(',', applied.KexMethods.Select(method => method.Name))]));
            values.Add(("macs", [string.Join(',', applied.Macs.Select(mac => mac.Name))]));
        }
        catch (SshConnectionException)
        {
            // A list that leaves nothing: OpenSSH refuses it when it connects.
        }

        return values.Select(option => (option.Name, option.Values.OfType<string>().ToList()))
            .Where(option => option.Item2.Count != 0);

        static string? Flag(bool? value) => value switch { true => "yes", false => "no", null => null };

        List<T> Common<T>(string name, IReadOnlyList<T> known, Func<T, string> getName) =>
            [.. defaults[name][0].Split(',').SelectMany(item => known.Where(k => getName(k) == item))];
    }

    /// <summary>What OpenSSH resolved, without what is not comparable.</summary>
    public static List<string> Normalize(string name, List<string> theirs, List<string> ours)
    {
        var all = NativeAlgorithms.Default;
        return name switch
        {
            // Next to other files, `none` means nothing.
            "identityfile" when ours is not ["none"] => [.. theirs.Where(value => value != "none")],
            "rekeylimit" => [.. theirs.Select(value => value.Split(' ')[0])],
            "ciphers" => Known(all.Ciphers.Select(cipher => cipher.Name)),
            "kexalgorithms" => Known(all.KexMethods.Select(method => method.Name)),
            "macs" => Known(all.Macs.Select(mac => mac.Name)),
            _ => theirs,
        };

        List<string> Known(IEnumerable<string> names) => [string.Join(',', theirs[0].Split(',').Where(names.Contains))];
    }

    private string Pick(string[] items) => items[_random.Next(items.Length)];

    private string CreateOption()
    {
        var (keyword, values) = Options[_random.Next(Options.Length)];
        keyword = _random.Next(6) == 0 ? keyword.ToUpperInvariant() : keyword;
        return $"{Pick(["", "  ", "\t"])}{keyword}{Pick([" ", " ", "=", " = ", "\t", "  "])}{Pick(values)}"
            + $"{Pick(["", "", "", " ", " # comment"])}\n";
    }

    private string CreateFile()
    {
        var text = new StringBuilder();
        AddOptions();
        for (var sections = _random.Next(7); sections > 0; sections--)
        {
            if (_random.Next(2) == 0)
            {
                text.Append("Host ").AppendJoin(' ', Enumerable.Range(0, 1 + _random.Next(3)).Select(_ => Pick(Patterns)));
            }
            else if (_random.Next(6) == 0)
            {
                text.Append("Match all");
            }
            else
            {
                text.Append("Match");
                for (var criteria = 1 + _random.Next(2); criteria > 0; criteria--)
                {
                    var criterion = Pick(["host", "originalhost", "user", "localuser", "tagged", "canonical", "final"]);

                    // `!final` alone brings about a second pass up to OpenSSH 9 and not after.
                    text.Append(criterion == "final" ? " " : Pick([" ", " ", " !"])).Append(criterion);
                    if (criterion is not ("canonical" or "final"))
                    {
                        text.Append(' ').Append(Pick(Lists));
                    }
                }
            }

            text.Append('\n');
            AddOptions();
        }

        return text.ToString();

        void AddOptions()
        {
            for (var options = _random.Next(5); options > 0; options--)
            {
                text.Append(CreateOption());
            }
        }
    }
}
