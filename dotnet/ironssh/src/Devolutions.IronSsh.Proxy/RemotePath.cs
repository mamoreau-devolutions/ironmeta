namespace Devolutions.IronSsh.Proxy;

/// <summary>The paths of a server, compared as text: nothing here knows its links.</summary>
internal static class RemotePath
{
    private static readonly char[] Separators = ['/', '\\'];

    /// <summary>Whether a component is <c>..</c>, on Unix or Windows.</summary>
    public static bool HasParent(string path) => path.Split(Separators).Contains("..");

    /// <summary>
    /// Every path that a server may take <paramref name="path"/> for, normalized; none when it is relative without a
    /// <paramref name="home"/>. A backslash separates names on Windows and is part of one elsewhere
    /// (<c>/etc/x\..\..\srv\f</c> is a file of <c>/etc</c> on Unix), so a path with one counts as both, unless it is on a drive.
    /// </summary>
    public static IReadOnlyList<string> GetReadings(string path, string? home)
    {
        if (Normalize(path, home) is not { } windows)
        {
            return [];
        }

        var isOnDrive = windows.Length >= 3 && char.IsAsciiLetter(windows[1]) && windows[2] == ':';
        return !isOnDrive && path.Contains('\\', StringComparison.Ordinal) && MakeAbsolute(path, home) is { } unix
            ? [windows, Collapse(unix)]
            : [windows];
    }

    /// <summary>
    /// The path as an absolute one, without <c>.</c>, <c>..</c> and needless separators; null for a relative one without a
    /// <paramref name="home"/>. Backslashes are separators, and a drive (<c>C:/x</c>) gets the leading slash that Windows servers
    /// write (<c>/C:/x</c>).
    /// </summary>
    public static string? Normalize(string path, string? home) =>
        MakeAbsolute(path.Replace('\\', '/'), home) is { } full ? Collapse(full) : null;

    private static string? MakeAbsolute(string path, string? home) =>
        path.StartsWith('/') ? path
        : path.Length >= 2 && char.IsAsciiLetter(path[0]) && path[1] == ':' ? "/" + path
        : home is null ? null
        : $"{home}/{path}";

    private static string Collapse(string full)
    {
        var parts = new List<string>();
        foreach (var part in full.Split('/'))
        {
            if (part == "..")
            {
                parts.RemoveRange(Math.Max(parts.Count - 1, 0), Math.Min(parts.Count, 1));
            }
            else if (part is not ("" or "."))
            {
                parts.Add(part);
            }
        }

        return "/" + string.Join('/', parts);
    }
}
