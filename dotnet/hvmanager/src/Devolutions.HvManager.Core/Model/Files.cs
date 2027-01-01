namespace Devolutions.HvManager.Core;

// Drives, folders and files of a host, as its file browser shows them: the Rust model/files.rs.

/// <summary>A drive of a host (<c>Win32_LogicalDisk</c>).</summary>
public sealed record HostDrive
{
    /// <summary>Drive letter with its colon, such as <c>C:</c>.</summary>
    public string Name { get; init; } = "";

    public string Label { get; init; } = "";

    public ulong FreeBytes { get; init; }

    public ulong SizeBytes { get; init; }
}

/// <summary>An entry of a folder on a host.</summary>
public sealed record HostFile
{
    public string Path { get; init; } = "";

    public bool IsFolder { get; init; }

    public ulong SizeBytes { get; init; }

    public string Modified { get; init; } = "";

    public string Name => HostPaths.HostFileName(Path);
}

/// <summary>Windows paths of a host, whatever the system this runs on: the free functions of the Rust model/files.rs.</summary>
public static class HostPaths
{
    private static readonly char[] Separators = ['\\', '/'];

    /// <summary>The last component of a Windows path.</summary>
    public static string HostFileName(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        path = path.TrimEnd(Separators);
        var index = path.LastIndexOfAny(Separators);
        return index >= 0 ? path[(index + 1)..] : path;
    }

    /// <summary>The folder of a Windows path; null for the root of a drive or of a network share.</summary>
    public static string? HostParentFolder(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        path = path.TrimEnd(Separators);
        var index = path.LastIndexOfAny(Separators);
        if (index < 0)
        {
            return null;
        }

        var parent = path[..index];
        if (parent.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return parent[2..].Contains('\\', StringComparison.Ordinal) ? parent : null;
        }

        if (parent.Length == 0)
        {
            return null;
        }

        // `C:` alone is the current folder of the drive, not its root.
        if (parent.EndsWith(':'))
        {
            return path[..(parent.Length + 1)];
        }

        return parent;
    }

    /// <summary>Join a folder of a host and a file name.</summary>
    public static string HostJoin(string folder, string name)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(name);
        return $"{folder.Trim().TrimEnd(Separators)}\\{name.TrimStart(Separators)}";
    }
}
