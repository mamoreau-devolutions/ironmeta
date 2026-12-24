namespace Devolutions.IronSspi.Kdc;

/// <summary>
/// What <c>krb5.conf</c> says about realms, the configuration file of the Kerberos of MIT and Heimdal.
/// </summary>
internal static class Krb5Config
{
    private const string Variable = "KRB5_CONFIG";

    /// <summary>
    /// The files. On Windows, only those that the variable names: any user may create the others there.
    /// </summary>
    private static string[] Paths =>
        Environment.GetEnvironmentVariable(Variable) is { Length: > 0 } paths ? paths.Split(Path.PathSeparator)
        : OperatingSystem.IsWindows() ? []
        : ["/etc/krb5.conf", "/usr/local/etc/krb5.conf"];

    /// <summary>The realm of a domain, from <c>[domain_realm]</c>.</summary>
    internal static string? FindRealm(string domain)
    {
        foreach (var path in Paths)
        {
            if (FindRealm(ReadFile(path), domain) is { } realm)
            {
                return realm;
            }
        }

        return null;
    }

    /// <summary>The <c>kdc</c> lines of a realm, from the first file that has some.</summary>
    internal static IReadOnlyList<string> FindKdcs(string realm)
    {
        foreach (var path in Paths)
        {
            if (FindKdcs(ReadFile(path), realm) is { Count: > 0 } kdcs)
            {
                return kdcs;
            }
        }

        return [];
    }

    /// <summary>
    /// The first entry that matches: <c>.example.com</c> is for what is below that domain, and <c>example.com</c> for
    /// the domain itself too.
    /// </summary>
    internal static string? FindRealm(IEnumerable<Entry> entries, string domain)
    {
        foreach (var entry in entries)
        {
            if (entry.Section.Equals("domain_realm", StringComparison.OrdinalIgnoreCase) && entry.Group.Length == 0)
            {
                var name = entry.Name.TrimStart('.');
                var isBelow = domain.Length > name.Length
                    && domain.EndsWith(name, StringComparison.OrdinalIgnoreCase)
                    && domain[^(name.Length + 1)] == '.';
                if (isBelow || domain.Equals(entry.Name, StringComparison.OrdinalIgnoreCase))
                {
                    return entry.Value;
                }
            }
        }

        return null;
    }

    internal static List<string> FindKdcs(IEnumerable<Entry> entries, string realm) =>
    [
        .. entries
            .Where(entry => entry.Section.Equals("realms", StringComparison.OrdinalIgnoreCase)
                && entry.Group.Equals(realm, StringComparison.OrdinalIgnoreCase)
                && entry.Name.Equals("kdc", StringComparison.OrdinalIgnoreCase))
            .Select(static entry => entry.Value),
    ];

    /// <summary>Reads what it understands. Groups within groups are left out.</summary>
    internal static List<Entry> Parse(IEnumerable<string> lines)
    {
        var entries = new List<Entry>();
        var section = string.Empty;
        var group = string.Empty;
        var depth = 0;
        foreach (var line in lines.Select(static line => line.Trim()))
        {
            if (line.Length == 0 || line[0] is '#' or ';')
            {
                continue;
            }

            if (line[0] == '[' && line.IndexOf(']', StringComparison.Ordinal) is var end and > 0)
            {
                (section, group, depth) = (line[1..end].Trim(), string.Empty, 0);
            }
            else if (line[0] == '}')
            {
                depth = Math.Max(0, depth - 1);
                group = depth == 0 ? string.Empty : group;
            }
            else if (line.IndexOf('=', StringComparison.Ordinal) is var equals and > 0)
            {
                var name = line[..equals].Trim();
                var value = line[(equals + 1)..].Trim();
                if (value.StartsWith('{'))
                {
                    group = depth == 0 ? name : group;
                    depth++;
                }
                else if (depth <= 1 && value.Length != 0)
                {
                    entries.Add(new Entry(section, group, name, value));
                }
            }
        }

        return entries;
    }

    private static List<Entry> ReadFile(string path)
    {
        try
        {
            return Parse(File.ReadLines(path));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // Not there, or not for this user.
            return [];
        }
    }

    /// <param name="Group">The name before the braces that the entry is in; empty for none.</param>
    internal readonly record struct Entry(string Section, string Group, string Name, string Value);
}
