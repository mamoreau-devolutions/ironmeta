using System.Text;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>Between SMB paths and errors and those of the local file system.</summary>
internal static class FileSystem
{
    /// <summary>The allocation unit reported to clients.</summary>
    public const uint ClusterSize = 4096;

    /// <summary>Paths that differ only in case are one file on Windows.</summary>
    public static StringComparison PathComparison { get; } =
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    public static StringComparer PathComparer { get; } = StringComparer.FromComparison(PathComparison);

    /// <summary>
    /// Splits an SMB path (<c>dir\file</c>) into components, refusing anything that could leave the share.
    /// </summary>
    public static string[] Components(string name)
    {
        var parts = name.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
        {
            // Windows drops the trailing dots and spaces of a component: `.. ` and `...` would be `..` there.
            if (part.AsSpan().TrimEnd(". ").IsEmpty)
            {
                throw new StatusException(NtStatus.ObjectPathSyntaxBad);
            }

            // `CON`, `NUL`, `COM1.txt`, ... name devices, not files in the share.
            if (part.AsSpan().ContainsAny(":*?\"<>|") || part.Any(char.IsControl)
                || (OperatingSystem.IsWindows() && IsDeviceName(part)))
            {
                throw new StatusException(NtStatus.ObjectNameInvalid);
            }
        }

        return parts;
    }

    /// <summary>
    /// Whether Windows takes <paramref name="part"/> for a device (<c>CON</c>, <c>NUL</c>, <c>COM1.txt</c>, ...)
    /// wherever it is in a path.
    /// </summary>
    public static bool IsDeviceName(string part)
    {
        var name = part.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
        return name is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"
            || (name.Length == 4 && name[..3] is "COM" or "LPT" && name[3] is (>= '0' and <= '9') or '¹' or '²' or '³');
    }

    /// <summary>
    /// The local path of <paramref name="name"/>, relative to the root of a share, and its name in SMB terms.
    /// </summary>
    public static (string Path, string Relative) Resolve(string root, string name)
    {
        var parts = Components(name);
        return (Path.Join([root, .. parts]), string.Join('\\', parts));
    }

    /// <summary>
    /// The SMB name of <paramref name="path"/> in the share of <paramref name="root"/>; null outside of it.
    /// </summary>
    public static string? RelativeTo(string root, string path) =>
        Below(path, root)?.Replace(Path.DirectorySeparatorChar, '\\');

    /// <summary>
    /// Where <paramref name="path"/> is once <paramref name="source"/> was renamed to <paramref name="target"/>; null
    /// when it is neither the source nor below it.
    /// </summary>
    public static string? RenamedPath(string path, string source, string target) => Below(path, source) switch
    {
        null => null,
        "" => target,
        var below => Path.Join(target, below),
    };

    /// <summary>
    /// The path of an existing file with its name as the directory spells it, which may differ in case.
    /// </summary>
    public static string? NameOnDisk(string path)
    {
        var parent = Path.GetDirectoryName(path);
        if (parent is null || !Directory.Exists(parent))
        {
            return null;
        }

        string? found = null;
        foreach (var entry in Directory.EnumerateFileSystemEntries(parent))
        {
            if (entry == path)
            {
                return entry;
            }

            if (entry.Equals(path, PathComparison))
            {
                found = entry;
            }
        }

        return found;
    }

    /// <summary>
    /// Sets or clears <c>FILE_ATTRIBUTE_READONLY</c>: on Unix, whether anybody or just the owner may write.
    /// </summary>
    public static void SetReadOnly(string path, bool readOnly)
    {
        if (OperatingSystem.IsWindows())
        {
            var attributes = File.GetAttributes(path);
            File.SetAttributes(
                path, readOnly ? attributes | FileAttributes.ReadOnly : attributes & ~FileAttributes.ReadOnly);
            return;
        }

        const UnixFileMode Writers = UnixFileMode.UserWrite | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
        var mode = File.GetUnixFileMode(path);
        File.SetUnixFileMode(path, readOnly ? mode & ~Writers : mode | UnixFileMode.UserWrite);
    }

    /// <summary>Whether <paramref name="exception"/> is a failure of the file system, for its status.</summary>
    public static bool IsFailure(Exception exception) => exception
        is IOException and not SmbDisconnectException or UnauthorizedAccessException or NotSupportedException;

    /// <summary>The status closest to a failure of the file system.</summary>
    public static NtStatus StatusOf(Exception exception) => exception switch
    {
        FileNotFoundException or DirectoryNotFoundException => NtStatus.ObjectNameNotFound,
        UnauthorizedAccessException => NtStatus.AccessDenied,
        PathTooLongException or NotSupportedException => NtStatus.ObjectNameInvalid,
        IOException e when OperatingSystem.IsWindows() => (e.HResult & 0xFFFF) switch
        {
            19 => NtStatus.MediaWriteProtected,
            32 => NtStatus.SharingViolation,
            33 => NtStatus.FileLockConflict,
            39 or 112 => NtStatus.DiskFull,
            80 or 183 => NtStatus.ObjectNameCollision,
            123 => NtStatus.ObjectNameInvalid,
            145 => NtStatus.DirectoryNotEmpty,
            267 => NtStatus.NotADirectory,
            _ => NtStatus.Unsuccessful,
        },

        // .NET leaves errno in the result: ENOTEMPTY is 39 on Linux and 66 on macOS and iOS.
        IOException e => e.HResult switch
        {
            17 => NtStatus.ObjectNameCollision,
            20 => NtStatus.NotADirectory,
            21 => NtStatus.FileIsADirectory,
            28 => NtStatus.DiskFull,
            30 => NtStatus.MediaWriteProtected,
            39 or 66 => NtStatus.DirectoryNotEmpty,
            _ => NtStatus.Unsuccessful,
        },
        _ => NtStatus.Unsuccessful,
    };

    /// <summary>Whether <paramref name="name"/> matches a search pattern, in any case.</summary>
    /// <remarks>
    /// Supports <c>*</c>, <c>?</c> and the DOS wildcards <c>&lt;</c>, <c>&gt;</c> and <c>"</c> (as <c>*</c>, <c>?</c>
    /// and
    /// <c>.</c>).
    /// </remarks>
    public static bool Matches(string pattern, string name)
    {
        if (pattern is "" or "*" or "*.*")
        {
            return true;
        }

        pattern = pattern.Replace('<', '*').Replace('>', '?').Replace('"', '.');

        // Goes back to the last `*` when the rest does not match.
        var (p, n) = (0, 0);
        var (starPattern, starName) = (-1, 0);
        while (n < name.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                (starPattern, starName) = (p++, n);
            }
            else if (p < pattern.Length
                && (pattern[p] == '?' || char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(name[n])))
            {
                p++;
                n++;
            }
            else if (starPattern >= 0)
            {
                p = starPattern + 1;
                n = ++starName;
            }
            else
            {
                return false;
            }
        }

        return pattern.AsSpan(p).TrimStart('*').IsEmpty;
    }

    /// <summary>
    /// The part of <paramref name="path"/> below <paramref name="root"/>, empty for the root itself; null elsewhere.
    /// </summary>
    private static string? Below(string path, string root)
    {
        if (!path.StartsWith(root, PathComparison))
        {
            return null;
        }

        var below = path[root.Length..];
        return below.Length == 0 || Path.EndsInDirectorySeparator(root) ? below
            : below[0] == Path.DirectorySeparatorChar ? below[1..]
            : null;
    }
}

/// <summary>The attributes and times of a file or directory, in SMB terms.</summary>
internal sealed record FileMetadata
{
    public FileTime CreationTime { get; init; }

    public FileTime LastAccessTime { get; init; }

    public FileTime LastWriteTime { get; init; }

    public ulong EndOfFile { get; init; }

    public ulong AllocationSize => (EndOfFile + FileSystem.ClusterSize - 1) / FileSystem.ClusterSize
        * FileSystem.ClusterSize;

    public bool IsDirectory { get; init; }

    public bool IsReadOnly { get; init; }

    public FileAttributes Attributes => (IsDirectory ? FileAttributes.Directory : FileAttributes.Archive)
        | (IsReadOnly ? FileAttributes.ReadOnly : 0);

    /// <summary>The metadata of <paramref name="path"/>, or of what it links to; null when it does not exist.</summary>
    public static FileMetadata? Find(string path)
    {
        try
        {
            FileSystemInfo info = (File.GetAttributes(path) & FileAttributes.Directory) != 0
                ? new DirectoryInfo(path)
                : new FileInfo(path);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0
                && info.ResolveLinkTarget(returnFinalTarget: true) is { } target)
            {
                return target.Exists ? Of(target) : null;
            }

            return Of(info);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
        catch (Exception e) when (FileSystem.IsFailure(e))
        {
            throw new StatusException(FileSystem.StatusOf(e));
        }
    }

    /// <exception cref="StatusException">It does not exist, or cannot be read.</exception>
    public static FileMetadata Get(string path) =>
        Find(path) ?? throw new StatusException(NtStatus.ObjectNameNotFound);

    public static FileMetadata Of(FileSystemInfo info) => new()
    {
        CreationTime = FileTime.FromDateTimeOffset(info.CreationTimeUtc),
        LastAccessTime = FileTime.FromDateTimeOffset(info.LastAccessTimeUtc),
        LastWriteTime = FileTime.FromDateTimeOffset(info.LastWriteTimeUtc),
        EndOfFile = info is FileInfo file ? (ulong)file.Length : 0,
        IsDirectory = info is DirectoryInfo,
        IsReadOnly = (info.Attributes & FileAttributes.ReadOnly) != 0,
    };

    /// <summary>A stable identifier for a path of a share (<c>FileId</c>, <c>IndexNumber</c>).</summary>
    public static ulong FileIdOf(string relative)
    {
        // FNV-1a.
        var hash = 0xCBF2_9CE4_8422_2325;
        foreach (var value in Encoding.UTF8.GetBytes(relative.ToLowerInvariant()))
        {
            hash = (hash ^ value) * 0x100_0000_01B3;
        }

        // Zero means "no identifier" to some clients.
        return Math.Max(hash, 1);
    }

    public FileBasicInformation Basic() => new()
    {
        CreationTime = CreationTime,
        LastAccessTime = LastAccessTime,
        LastWriteTime = LastWriteTime,
        ChangeTime = LastWriteTime,
        FileAttributes = Attributes,
    };

    public FileStandardInformation Standard(bool deletePending) => new()
    {
        AllocationSize = AllocationSize,
        EndOfFile = EndOfFile,
        NumberOfLinks = 1,
        DeletePending = deletePending,
        Directory = IsDirectory,
    };

    public FileNetworkOpenInformation NetworkOpen() => new()
    {
        CreationTime = CreationTime,
        LastAccessTime = LastAccessTime,
        LastWriteTime = LastWriteTime,
        ChangeTime = LastWriteTime,
        AllocationSize = AllocationSize,
        EndOfFile = EndOfFile,
        FileAttributes = Attributes,
    };

    public DirectoryEntry Entry(string name, string relative) => new()
    {
        CreationTime = CreationTime,
        LastAccessTime = LastAccessTime,
        LastWriteTime = LastWriteTime,
        ChangeTime = LastWriteTime,
        EndOfFile = EndOfFile,
        AllocationSize = AllocationSize,
        FileAttributes = Attributes,
        FileId = FileIdOf(relative),
        FileName = name,
    };
}
