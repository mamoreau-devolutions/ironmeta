using System.Text;
using Devolutions.IronSsh.Connector;

namespace Devolutions.IronSsh;

/// <summary>Loads the configuration files of the OpenSSH client.</summary>
public static class SshConfigFile
{
    /// <summary>The configuration file of the user, <c>~/.ssh/config</c>.</summary>
    public static string DefaultPath => ExpandHome("~/.ssh/config");

    /// <summary>The name of the local user, for <c>Match localuser</c>.</summary>
    public static string LocalUser => Environment.UserName;

    /// <summary>Reads and parses a file, and the ones that it includes.</summary>
    /// <param name="path">The file, such as <see cref="DefaultPath"/>.</param>
    /// <param name="warnings">What was ignored in it.</param>
    /// <exception cref="IOException">The file cannot be read. An included one is skipped, as OpenSSH does.</exception>
    public static SshConfig Load(string path, out IReadOnlyList<SshConfigWarning> warnings) =>
        SshConfig.Parse(Read(path), out warnings, ReadIncludes);

    /// <summary>Replaces a leading <c>~</c> with the home directory, if it is known.</summary>
    public static string ExpandHome(string path) =>
        Home is { } home && path is ['~'] or ['~', '/' or '\\', ..] ? Path.Join(Home, path.AsSpan(1)) : path;

    private static string? Home
    {
        get
        {
            // First what OpenSSH and Git for Windows go by.
            var home = Environment.GetEnvironmentVariable("HOME");
            home = string.IsNullOrEmpty(home) ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) : home;
            return home.Length == 0 ? null : home;
        }
    }

    /// <summary>OpenSSH reads bytes: a comment in Latin-1, say, does not matter.</summary>
    private static string Read(string path) => Encoding.UTF8.GetString(File.ReadAllBytes(path));

    /// <summary>
    /// The files that an <c>Include</c> names: relative to <c>~/.ssh</c>, and in order when there are wildcards.
    /// </summary>
    private static List<(string Name, string Text)> ReadIncludes(string pattern)
    {
        var path = ExpandHome(pattern);
        if (!Path.IsPathRooted(path) && Home is { } home)
        {
            path = Path.Join(home, ".ssh", path);
        }

        var files = new List<(string, string)>();
        foreach (var file in FindFiles(path))
        {
            try
            {
                files.Add((file, Read(file)));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
            {
            }
        }

        return files;
    }

    /// <summary>
    /// The paths that match, sorted. As in a shell, a wildcard does not match a leading dot: <c>conf.d/*</c> leaves
    /// <c>.10-web.conf.swp</c>, the backup of an editor, out.
    /// </summary>
    internal static IReadOnlyList<string> FindFiles(string pattern)
    {
        var root = Path.GetPathRoot(pattern) ?? "";
        IEnumerable<string> paths = [root];
        char[] separators = [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar];
        foreach (var name in pattern[root.Length..].Split(separators, StringSplitOptions.RemoveEmptyEntries))
        {
            paths = name.AsSpan().IndexOfAny("*?[") < 0
                ? paths.Select(path => Path.Join(path, name))
                : paths.SelectMany(path => GetEntries(path).Where(entry => Matches(name, entry))
                    .Select(entry => Path.Join(path, entry)));
        }

        return [.. paths.Order(StringComparer.Ordinal)];
    }

    private static IEnumerable<string> GetEntries(string directory)
    {
        try
        {
            return [.. Directory.EnumerateFileSystemEntries(directory.Length == 0 ? "." : directory).Select(e => Path.GetFileName(e))];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    private static bool Matches(string pattern, string name) =>
        (pattern[0] == '.' || name[0] != '.') && MatchesWildcard(pattern, name);

    /// <summary><c>*</c>, <c>?</c> and <c>[...]</c> over a whole name, as <c>glob(3)</c>.</summary>
    internal static bool MatchesWildcard(ReadOnlySpan<char> pattern, ReadOnlySpan<char> name)
    {
        for (; !pattern.IsEmpty; name = name[1..])
        {
            if (pattern[0] == '*')
            {
                pattern = pattern[1..];
                for (var skip = 0; skip <= name.Length; skip++)
                {
                    if (MatchesWildcard(pattern, name[skip..]))
                    {
                        return true;
                    }
                }

                return false;
            }

            if (name.IsEmpty)
            {
                return false;
            }

            var length = 1;
            if (pattern[0] == '[' && TryMatchSet(pattern[1..], name[0], out var isMember, out var setLength))
            {
                if (!isMember)
                {
                    return false;
                }

                length += setLength;
            }
            else if (pattern[0] != '?' && pattern[0] != name[0])
            {
                return false;
            }

            pattern = pattern[length..];
        }

        return name.IsEmpty;
    }

    /// <summary>
    /// Whether a character is in the set at the start of the pattern, after its <c>[</c>. False when the set is never closed:
    /// the bracket then stands for itself.
    /// </summary>
    private static bool TryMatchSet(ReadOnlySpan<char> pattern, char c, out bool isMember, out int length)
    {
        (isMember, length) = (false, 0);
        var isNegated = pattern is ['!' or '^', ..];
        var set = isNegated ? pattern[1..] : pattern;

        // A `]` right at the start is one of the set.
        var end = set.IsEmpty ? -1 : set[1..].IndexOf(']');
        if (end < 0)
        {
            return false;
        }

        end++;
        length = end + 1 + (isNegated ? 1 : 0);
        for (var i = 0; i < end;)
        {
            if (i + 2 < end && set[i + 1] == '-')
            {
                isMember |= set[i] <= c && c <= set[i + 2];
                i += 3;
            }
            else
            {
                isMember |= set[i++] == c;
            }
        }

        isMember ^= isNegated;
        return true;
    }
}
