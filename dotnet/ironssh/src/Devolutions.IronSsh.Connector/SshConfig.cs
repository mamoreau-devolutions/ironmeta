using System.Globalization;
using System.Text;

namespace Devolutions.IronSsh.Connector;

/// <summary>A line that the parser did not take into account.</summary>
/// <param name="Line">The number of the line, from 1.</param>
/// <param name="Message">Why, starting with the name of the file for an included one.</param>
public sealed record SshConfigWarning(int Line, string Message);

/// <summary>
/// What <c>Match user</c>, <c>localuser</c> and <c>tagged</c> are checked against. Unknown names match no pattern, and
/// negated criteria then hold.
/// </summary>
public sealed record MatchContext
{
    /// <summary>The remote user of the command line, which wins over <c>User</c>.</summary>
    public string? User { get; init; }

    public string? LocalUser { get; init; }

    /// <summary>The tag of the command line, which wins over <c>Tag</c>.</summary>
    public string? Tag { get; init; }
}

/// <summary>
/// An OpenSSH client configuration file (<c>~/.ssh/config</c>, <c>ssh_config(5)</c>), which gives the options of a host.
/// </summary>
/// <remarks>
/// Supported are <c>Host</c> with wildcards and negation; <c>Match</c> with <c>all</c>, <c>host</c>, <c>originalhost</c>,
/// <c>user</c>, <c>localuser</c>, <c>tagged</c>, <c>final</c> and <c>canonical</c>; quotes, escapes and comments; and the
/// tokens <c>%h %n %p %r %%</c>. A leading <c>~</c> is left to the caller, which knows the home directory. The first value of
/// an option wins. A <c>Match</c> section with another criterion, such as <c>exec</c>, is skipped with a warning, and so are
/// other options.
/// </remarks>
public sealed class SshConfig
{
    private const int MaxIncludeDepth = 16;

    private static readonly Dictionary<string, Keyword> Keywords =
        Enum.GetValues<Keyword>().ToDictionary(keyword => keyword.ToString(), StringComparer.OrdinalIgnoreCase);

    private readonly List<Section> _sections = [new Section(null, null, null)];

    private SshConfig()
    {
    }

    private enum Keyword
    {
        HostName,
        Port,
        User,
        IdentityFile,
        CertificateFile,
        IdentitiesOnly,
        ProxyJump,
        ProxyCommand,
        UserKnownHostsFile,
        StrictHostKeyChecking,
        ServerAliveInterval,
        ServerAliveCountMax,
        Ciphers,
        Macs,
        KexAlgorithms,
        HostKeyAlgorithms,
        PreferredAuthentications,
        ForwardAgent,
        RekeyLimit,
        ConnectTimeout,
        GssapiAuthentication,
        Compression,
        Tag,
    }

    private enum CriterionKind
    {
        All,

        /// <summary>Against the host name: <c>HostName</c> from the sections before, or the name as given.</summary>
        Host,

        /// <summary>Against the name as given.</summary>
        OriginalHost,

        /// <summary>Against the remote user, which is the local one when none is set.</summary>
        User,
        LocalUser,
        Tagged,

        /// <summary>
        /// Holds in the second pass only, which it does not bring about: OpenSSH makes one after it canonicalized the host
        /// name, which this class does not do.
        /// </summary>
        Canonical,

        /// <summary>Holds in the second pass only, which it brings about unless negated.</summary>
        Final,
    }

    /// <summary>
    /// Parses a file. Malformed and unsupported lines are skipped, each with a warning.
    /// </summary>
    /// <param name="text">The text of the file.</param>
    /// <param name="warnings">The lines not taken into account.</param>
    /// <param name="include">
    /// Gets each argument of <c>Include</c> as written, and returns the files that it names, in order: none for a pattern that
    /// matches nothing, null when includes are not followed. A file is read in place, as OpenSSH does: it applies where the
    /// section of the <c>Include</c> does, and the next lines belong to that section again.
    /// </param>
    public static SshConfig Parse(
        string text,
        out IReadOnlyList<SshConfigWarning> warnings,
        Func<string, IEnumerable<(string Name, string Text)>?>? include = null)
    {
        var config = new SshConfig();
        var list = new List<SshConfigWarning>();
        config.Parse(text, null, 0, null, list, include ?? (_ => null));
        warnings = list;
        return config;
    }

    /// <summary>
    /// The options for a host, by the name given on the command line, from every section that matches it.
    /// </summary>
    public HostConfig Resolve(string host, MatchContext? context = null)
    {
        context ??= new MatchContext();
        var values = new List<Option>();
        Apply(host, host, context, false, values);

        // `Match final` asks for a second pass over every section. It matches `Host` against the host name that the first
        // pass found, whose values stay first.
        if (_sections.Any(section => section.Criteria?.Any(c => c is { Kind: CriterionKind.Final, IsNegated: false }) == true))
        {
            Apply(GetHostName(values, host).ToLowerInvariant(), host, context, true, values);
        }

        // In lower case, as OpenSSH connects to it and expands `%h`; `%n` stays as given.
        var hostName = GetHostName(values, host).ToLowerInvariant();
        int? port = ushort.TryParse(Word(Keyword.Port), NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            ? number
            : null;
        var user = context.User ?? Word(Keyword.User);
        var identityFiles = Files(Keyword.IdentityFile);
        if (identityFiles.Count == 0 && First(Keyword.IdentityFile) is not null)
        {
            identityFiles.Add("none");
        }

        // `ProxyJump` and `ProxyCommand` exclude each other: the first one set wins.
        var proxy = values.Find(option => option.Keyword is Keyword.ProxyJump or Keyword.ProxyCommand);
        var jump = proxy?.Keyword == Keyword.ProxyJump && !IsNone(proxy.Arguments[0]) ? proxy.Arguments[0] : null;
        return new HostConfig
        {
            HostName = hostName,
            Port = port,
            User = user,
            IdentityFiles = identityFiles,
            CertificateFiles = Files(Keyword.CertificateFile),
            IdentitiesOnly = Flag(Keyword.IdentitiesOnly),
            ProxyJump = jump is null ? [] : [.. jump.Split(',').Select(ParseJumpHost)],
            UserKnownHostsFiles = [.. (First(Keyword.UserKnownHostsFile) ?? []).Select(ExpandPath)],
            StrictHostKeyChecking = Word(Keyword.StrictHostKeyChecking),
            ServerAliveInterval = ParseTime(Word(Keyword.ServerAliveInterval)),
            ServerAliveCountMax = uint.TryParse(
                Word(Keyword.ServerAliveCountMax), NumberStyles.None, CultureInfo.InvariantCulture, out var count)
                ? count
                : null,
            Ciphers = Word(Keyword.Ciphers),
            Macs = Word(Keyword.Macs),
            KexAlgorithms = Word(Keyword.KexAlgorithms),
            HostKeyAlgorithms = Word(Keyword.HostKeyAlgorithms),
            PreferredAuthentications = Word(Keyword.PreferredAuthentications)?.Split(','),
            ForwardAgent = Flag(Keyword.ForwardAgent),
            GssapiAuthentication = Flag(Keyword.GssapiAuthentication),
            Compression = Flag(Keyword.Compression),
            RekeyLimit = ParseSize(Word(Keyword.RekeyLimit)),
            ConnectTimeout = ParseTime(Word(Keyword.ConnectTimeout)),
        };

        string[]? First(Keyword keyword) => values.Find(option => option.Keyword == keyword)?.Arguments;

        string? Word(Keyword keyword) => First(keyword)?[0];

        bool? Flag(Keyword keyword) => Word(keyword)?.ToLowerInvariant() switch
        {
            "yes" or "true" => true,
            "no" or "false" => false,
            _ => null,
        };

        string ExpandPath(string path) => Expand(path, host, hostName, port, user);

        // Each file once: the second pass meets the same lines again, and a server counts a key tried twice as two attempts.
        List<string> Files(Keyword keyword) =>
        [
            .. values.Where(option => option.Keyword == keyword)
                .SelectMany(option => option.Arguments)
                .Where(path => !IsNone(path))
                .Select(ExpandPath)
                .Distinct(),
        ];
    }

    /// <summary>
    /// Expands <c>%%</c>, <c>%n</c> (the host as given), <c>%h</c> (the host name), <c>%p</c> (the port, 22 by default) and
    /// <c>%r</c> (the remote user, when set). Others are kept as written.
    /// </summary>
    internal static string Expand(string text, string original, string hostName, int? port, string? user)
    {
        var expanded = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] != '%' || i + 1 == text.Length)
            {
                expanded.Append(text[i]);
                continue;
            }

            var token = text[++i];
            var value = token switch
            {
                '%' => "%",
                'n' => original,
                'h' => hostName,
                'p' => (port ?? 22).ToString(CultureInfo.InvariantCulture),
                'r' => user,
                _ => null,
            };
            expanded.Append(value ?? $"%{token}");
        }

        return expanded.ToString();
    }

    /// <summary>
    /// The arguments of a line, split as OpenSSH does: quotes anywhere in an argument keep its spaces, <c>\</c> takes a
    /// following quote or backslash literally (and a space outside of quotes) and stands for itself otherwise, and <c>#</c>
    /// at the start of an argument begins a comment. Null for a quote that is not closed.
    /// </summary>
    internal static List<string>? SplitArguments(ReadOnlySpan<char> text)
    {
        var arguments = new List<string>();
        while (true)
        {
            text = text.TrimStart();
            if (text.IsEmpty || text[0] == '#')
            {
                return arguments;
            }

            var argument = new StringBuilder();
            char? quote = null;
            var i = 0;
            for (; i < text.Length && (quote is not null || !char.IsWhiteSpace(text[i])); i++)
            {
                var c = text[i];
                if (c == '\\')
                {
                    if (i + 1 < text.Length
                        && (text[i + 1] is '\'' or '"' or '\\' || (quote is null && text[i + 1] == ' ')))
                    {
                        c = text[++i];
                    }

                    argument.Append(c);
                }
                else if (quote is null && (c is '\'' or '"'))
                {
                    quote = c;
                }
                else if (quote == c)
                {
                    quote = null;
                }
                else
                {
                    argument.Append(c);
                }
            }

            if (quote is not null)
            {
                return null;
            }

            arguments.Add(argument.ToString());
            text = text[i..];
        }
    }

    /// <summary>
    /// <c>RekeyLimit</c>'s first argument: bytes, possibly with a fraction and with <c>K</c>, <c>M</c> or <c>G</c>. Null for
    /// <c>default</c>, and for 0, which OpenSSH reads as such.
    /// </summary>
    internal static long? ParseSize(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        var multiplier = char.ToUpperInvariant(value[^1]) switch
        {
            'K' => 1L << 10,
            'M' => 1L << 20,
            'G' => 1L << 30,
            _ => 1,
        };
        var digits = multiplier == 1 ? value : value[..^1];
        var point = digits.IndexOf('.');
        var fraction = point < 0 ? "" : digits[(point + 1)..];
        if (!long.TryParse(point < 0 ? digits : digits[..point], NumberStyles.None, CultureInfo.InvariantCulture, out var whole)
            || !fraction.All(char.IsAsciiDigit)
            || whole > long.MaxValue / multiplier - 1)
        {
            return null;
        }

        // Truncated to whole bytes; the digits past the tenth would not change the result.
        var part = fraction.Length == 0
            ? 0
            : (long)(decimal.Parse("0." + fraction[..Math.Min(fraction.Length, 10)], CultureInfo.InvariantCulture) * multiplier);
        var size = whole * multiplier + part;
        return size > 0 ? size : null;
    }

    /// <summary>
    /// A time in seconds: a number, or several with a unit each (<c>1h30m</c>), as in <c>sshd_config(5)</c>.
    /// </summary>
    internal static ulong? ParseTime(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        UInt128 total = 0;
        for (var i = 0; i < value.Length; i++)
        {
            var start = i;
            while (i < value.Length && char.IsAsciiDigit(value[i]))
            {
                i++;
            }

            uint? unit = i == value.Length ? 1u : char.ToLowerInvariant(value[i]) switch
            {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 24 * 3600,
                'w' => 7 * 24 * 3600,
                _ => null,
            };
            if (unit is null
                || !ulong.TryParse(value.AsSpan(start, i - start), NumberStyles.None, CultureInfo.InvariantCulture, out var n))
            {
                return null;
            }

            total += (UInt128)n * unit.Value;
            if (total > ulong.MaxValue)
            {
                return null;
            }
        }

        return (ulong)total;
    }

    private static bool IsNone(string value) => value.Equals("none", StringComparison.OrdinalIgnoreCase);

    /// <summary>One host of <c>ProxyJump</c>: <c>[user@]host[:port]</c>, also as an <c>ssh://</c> URI.</summary>
    private static string ParseJumpHost(string jump)
    {
        const string Scheme = "ssh://";
        if (!jump.StartsWith(Scheme, StringComparison.OrdinalIgnoreCase))
        {
            return jump;
        }

        jump = jump[Scheme.Length..];
        return jump.EndsWith('/') ? jump[..^1] : jump;
    }

    /// <summary>The <c>HostName</c> set so far, with its tokens expanded, or the host as given.</summary>
    private static string GetHostName(List<Option> values, string host) =>
        values.Find(option => option.Keyword == Keyword.HostName) is { } option
            ? Expand(option.Arguments[0], host, host, null, null)
            : host;

    /// <summary>One positive pattern matches, and no negated one does.</summary>
    private static bool Matches(IEnumerable<string> patterns, string? name)
    {
        var matched = false;
        foreach (var pattern in name is null ? [] : patterns)
        {
            if (!pattern.StartsWith('!'))
            {
                matched |= KnownHosts.WildcardMatch(pattern, name!);
            }
            else if (KnownHosts.WildcardMatch(pattern[1..], name!))
            {
                return false;
            }
        }

        return matched;
    }

    /// <summary><c>Match host</c> and <c>originalhost</c> ignore the case, unlike <c>Host</c>, users and tags.</summary>
    private static bool MatchesIgnoringCase(IEnumerable<string> patterns, string name) =>
        Matches(patterns.Select(pattern => pattern.ToLowerInvariant()), name.ToLowerInvariant());

    /// <summary>The criteria of a <c>Match</c>, or why it is skipped.</summary>
    private static (List<Criterion>? Criteria, string? Error) ParseCriteria(List<string> arguments)
    {
        var criteria = new List<Criterion>();
        for (var i = 0; i < arguments.Count; i++)
        {
            var name = arguments[i];
            var isNegated = name.StartsWith('!');
            name = isNegated ? name[1..] : name;

            // The patterns are the next argument, or follow a `=`.
            var equals = name.IndexOf('=');
            var inline = equals < 0 ? null : name[(equals + 1)..];
            name = equals < 0 ? name : name[..equals];
            CriterionKind? kind = name.ToLowerInvariant() switch
            {
                "all" => CriterionKind.All,
                "host" => CriterionKind.Host,
                "originalhost" => CriterionKind.OriginalHost,
                "user" => CriterionKind.User,
                "localuser" => CriterionKind.LocalUser,
                "tagged" => CriterionKind.Tagged,
                "canonical" => CriterionKind.Canonical,
                "final" => CriterionKind.Final,
                _ => null,
            };
            string[] patterns = [];
            switch (kind)
            {
                case null:
                    return (null, $"`Match {name.ToLowerInvariant()}` is not supported: section skipped");
                case CriterionKind.All or CriterionKind.Canonical or CriterionKind.Final:
                    if (inline is not null)
                    {
                        return (null, $"`Match {name}` takes no argument: section skipped");
                    }

                    break;
                default:
                    if (inline is null && ++i == arguments.Count)
                    {
                        return (null, $"`Match {name}` without patterns");
                    }

                    patterns = (inline ?? arguments[i]).Split(',');
                    break;
            }

            criteria.Add(new Criterion(kind.Value, isNegated, patterns));
        }

        return criteria.Count == 0 ? (null, "`Match` without criteria: section skipped") : (criteria, null);
    }

    /// <summary>Makes the next lines belong to a section, unless they do already.</summary>
    private void ContinueSection(int section)
    {
        if (_sections.Count != section + 1)
        {
            _sections.Add(new Section(null, null, section));
        }
    }

    private void Parse(
        string text,
        string? file,
        int depth,
        int? within,
        List<SshConfigWarning> warnings,
        Func<string, IEnumerable<(string Name, string Text)>?> include)
    {
        var number = 0;
        var isSkipped = false;
        foreach (var raw in KnownHosts.WithoutMark(text).Split('\n'))
        {
            number++;
            var line = raw.AsSpan().Trim();
            if (line.IsEmpty || line[0] == '#')
            {
                continue;
            }

            var end = 0;
            while (end < line.Length && line[end] != '=' && !char.IsWhiteSpace(line[end]))
            {
                end++;
            }

            var name = line[..end].ToString();
            var rest = line[end..].TrimStart();
            if (rest is ['=', ..])
            {
                rest = rest[1..];
            }

            if (SplitArguments(rest) is not { } arguments)
            {
                Warn("unterminated quote");
                continue;
            }

            switch (name.ToLowerInvariant())
            {
                case "host":
                    isSkipped = false;
                    if (arguments.Count == 0)
                    {
                        Warn("`Host` without patterns");
                    }

                    _sections.Add(new Section([.. arguments], null, within));
                    break;
                case "match":
                    var (criteria, error) = ParseCriteria(arguments);
                    isSkipped = criteria is null;
                    if (criteria is null)
                    {
                        Warn(error!);
                    }
                    else
                    {
                        _sections.Add(new Section(null, criteria, within));
                    }

                    break;
                case var _ when isSkipped:
                    break;
                case "include":
                    Include(arguments);
                    break;
                case var _ when !Keywords.ContainsKey(name):
                    Warn($"`{name}` is not supported: ignored");
                    break;
                case var _ when arguments.Count == 0:
                    Warn($"`{name}` without a value");
                    break;
                default:
                    var keyword = Keywords[name];
                    if (keyword == Keyword.ProxyCommand && !IsNone(arguments[0]))
                    {
                        Warn("`ProxyCommand` is not supported: no command runs");
                    }

                    _sections[^1].Options.Add(new Option(keyword, [.. arguments]));
                    break;
            }
        }

        void Warn(string message) =>
            warnings.Add(new SshConfigWarning(number, file is null ? message : $"{file}: {message}"));

        void Include(List<string> patterns)
        {
            if (patterns.Count == 0)
            {
                Warn("`Include` without a value");
                return;
            }

            if (depth >= MaxIncludeDepth)
            {
                Warn($"`Include` nested more than {MaxIncludeDepth} deep: skipped");
                return;
            }

            var files = new List<(string Name, string Text)>();
            foreach (var pattern in patterns)
            {
                if (include(pattern) is not { } found)
                {
                    Warn("`Include` is not followed");
                    break;
                }

                files.AddRange(found);
            }

            // Each file starts in the section of the `Include`, and so do the next lines of this one: they apply where that
            // section did, whatever `Host` lines the files hold.
            var current = _sections.Count - 1;
            foreach (var (name, text) in files)
            {
                ContinueSection(current);
                Parse(text, name, depth + 1, current, warnings, include);
            }

            ContinueSection(current);
        }
    }

    /// <summary>Adds the options of the sections that apply. <paramref name="host"/> is what <c>Host</c> sees.</summary>
    private void Apply(string host, string original, MatchContext context, bool isFinal, List<Option> values)
    {
        var applies = new bool[_sections.Count];
        for (var i = 0; i < applies.Length; i++)
        {
            var section = _sections[i];
            if ((section.Within is { } within && !applies[within])
                || (section.Patterns is not null && !Matches(section.Patterns, host))
                || section.Criteria?.All(criterion => Holds(criterion) != criterion.IsNegated) == false)
            {
                continue;
            }

            applies[i] = true;
            foreach (var option in section.Options)
            {
                // The first pass settled the host name.
                var isTaken = option.Keyword is not (Keyword.IdentityFile or Keyword.CertificateFile)
                    && ((isFinal && option.Keyword == Keyword.HostName) || values.Exists(v => v.Keyword == option.Keyword));
                if (!isTaken)
                {
                    values.Add(option);
                }
            }
        }

        string? Get(Keyword keyword) => values.Find(option => option.Keyword == keyword)?.Arguments[0];

        bool Holds(Criterion criterion) => criterion.Kind switch
        {
            CriterionKind.All => true,

            // `Match host` sees the `HostName` set so far.
            CriterionKind.Host => MatchesIgnoringCase(criterion.Patterns, GetHostName(values, original)),
            CriterionKind.OriginalHost => MatchesIgnoringCase(criterion.Patterns, original),
            CriterionKind.User => Matches(criterion.Patterns, context.User ?? Get(Keyword.User) ?? context.LocalUser),
            CriterionKind.LocalUser => Matches(criterion.Patterns, context.LocalUser),

            // `Match tagged ""` holds without a tag, and no pattern does (OpenSSH 10).
            CriterionKind.Tagged => (context.Tag ?? Get(Keyword.Tag)) is { Length: > 0 } tag
                ? Matches(criterion.Patterns, tag)
                : criterion.Patterns.All(string.IsNullOrEmpty),
            _ => isFinal,
        };
    }

    private sealed record Option(Keyword Keyword, string[] Arguments);

    private sealed record Criterion(CriterionKind Kind, bool IsNegated, string[] Patterns);

    /// <param name="Patterns">Of <c>Host</c>; null for the options before the first one, and for <c>Match</c>.</param>
    /// <param name="Criteria">Of <c>Match</c>, all of which must hold.</param>
    /// <param name="Within">
    /// The section that must apply too: for those of an included file, the one of the <c>Include</c>, and for the lines after
    /// it, the section that it interrupted.
    /// </param>
    private sealed record Section(string[]? Patterns, List<Criterion>? Criteria, int? Within)
    {
        public List<Option> Options { get; } = [];
    }
}
