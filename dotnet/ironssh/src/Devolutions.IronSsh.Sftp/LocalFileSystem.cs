using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Devolutions.IronSsh.Sftp;

/// <summary>
/// A local directory served as <c>/</c>. Every path the client names, relative ones from <c>/</c>, is resolved under
/// it: <c>..</c> stops at it, and a path that leads out of it through a symbolic link is refused. Links are followed
/// but not created.
/// </summary>
/// <remarks>
/// The checks run before each operation, so a process changing the directory meanwhile (replacing a directory with a
/// link) can race them: serve a directory only this server writes to, or run it as a user confined by the operating
/// system. Calls block: run the server on a thread that may.
/// </remarks>
public sealed class LocalFileSystem : SftpFileSystem
{
    /// <summary>The entries returned at a time.</summary>
    private const int DirectoryBatch = 100;

    /// <summary>The symbolic links followed in a path, as in Linux.</summary>
    private const int MaxLinks = 40;

    private const uint PermissionBits = 0xFFF; // 07777

    private static readonly char[] Separators = [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar];

    /// <summary>The root as given, and without symbolic links.</summary>
    private readonly string _givenRoot;
    private readonly string _root;

    /// <summary>Serves the directory <paramref name="root"/>, which must exist.</summary>
    public LocalFileSystem(string root)
    {
        _givenRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        var drive = Path.GetPathRoot(_givenRoot)!;
        _root = Walk(drive, SplitLocal(_givenRoot[drive.Length..]), out var missing);
        if (missing.Count > 0 || Find(_root) is not DirectoryInfo)
        {
            throw new DirectoryNotFoundException("the SFTP root is not a directory");
        }

        if (OperatingSystem.IsWindows())
        {
            _root = CorrectCase(_root);
        }
    }

    public override SftpFile Open(string path, SftpOpenFlags flags, SftpAttributes attributes)
    {
        var local = Resolve(path);
        var append = flags.HasFlag(SftpOpenFlags.Append);
        var write = append || flags.HasFlag(SftpOpenFlags.Write);
        var read = flags.HasFlag(SftpOpenFlags.Read) || !write;
        var create = flags.HasFlag(SftpOpenFlags.Create);
        var mode = !create ? FileMode.Open
            : flags.HasFlag(SftpOpenFlags.Exclusive) ? FileMode.CreateNew
            : FileMode.OpenOrCreate;
        var existed = Find(local) is not null;
        if (mode == FileMode.CreateNew && !write)
        {
            // .NET only creates new files it opens for writing.
            OpenHandle(local, mode, FileAccess.Write).Dispose();
            mode = FileMode.Open;
        }

        var access = (read ? FileAccess.Read : 0) | (write ? FileAccess.Write : 0);
        var handle = OpenHandle(local, mode, access);
        try
        {
            if (write && flags.HasFlag(SftpOpenFlags.Truncate))
            {
                RandomAccess.SetLength(handle, 0);
            }

            if (!existed && attributes.Permissions is { } permissions)
            {
                SetPermissions(local, permissions);
            }
        }
        catch
        {
            handle.Dispose();
            throw;
        }

        return new OpenFile(handle, access, append);
    }

    public override SftpDirectory OpenDirectory(string path)
    {
        var directory = new DirectoryInfo(Resolve(path));
        var own = AttributesOf(Require(directory.FullName));
        var entries = new List<SftpName> { NameOf(".", own), NameOf("..", own) };
        foreach (var info in directory.EnumerateFileSystemInfos())
        {
            SftpAttributes attributes;
            try
            {
                attributes = AttributesOf(info);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Removed since, or a name that is not UTF-8, which .NET cannot open.
                continue;
            }

            entries.Add(NameOf(ToValidUnicode(info.Name), attributes));
        }

        return new OpenDirectoryListing(entries);
    }

    public override SftpAttributes GetAttributes(string path) => AttributesOf(Require(Resolve(path)));

    public override SftpAttributes GetLinkAttributes(string path) => AttributesOf(Require(ResolveLink(path)));

    public override void SetAttributes(string path, SftpAttributes attributes)
    {
        var local = Resolve(path);
        var isDirectory = Require(local) is DirectoryInfo;
        if (attributes.Size is { } size)
        {
            using var handle = OpenHandle(local, FileMode.Open, FileAccess.Write);
            RandomAccess.SetLength(handle, ToOffset(size));
        }

        // Times before permissions: a mode without write access set first could make the times fail half-way.
        if (attributes.Times is { } times)
        {
            var (accessed, modified) = (ToDateTime(times.Accessed), ToDateTime(times.Modified));
            if (isDirectory)
            {
                Directory.SetLastAccessTimeUtc(local, accessed);
                Directory.SetLastWriteTimeUtc(local, modified);
            }
            else
            {
                File.SetLastAccessTimeUtc(local, accessed);
                File.SetLastWriteTimeUtc(local, modified);
            }
        }

        if (attributes.Permissions is { } permissions)
        {
            SetPermissions(local, permissions);
        }

        RequireNoOwner(attributes);
    }

    public override void RemoveFile(string path)
    {
        var local = ResolveLink(path);
        if (IsRealDirectory(Require(local)))
        {
            throw new SftpException(SftpStatus.Failure);
        }

        File.Delete(local);
    }

    public override void CreateDirectory(string path, SftpAttributes attributes)
    {
        // Directory.CreateDirectory accepts an existing directory, and creates missing parents.
        var local = Resolve(path);
        if (Find(local) is not null)
        {
            throw new SftpException(SftpStatus.Failure);
        }

        Require(Path.GetDirectoryName(local)!);
        Directory.CreateDirectory(local);
        if (attributes.Permissions is { } permissions)
        {
            SetPermissions(local, permissions);
        }
    }

    public override void RemoveDirectory(string path)
    {
        // The served root stays, even empty: without it every later request would fail.
        if (Resolve(path) == _root)
        {
            throw new SftpException(SftpStatus.Failure);
        }

        // .NET would remove a link to a directory: only Windows itself does.
        var local = ResolveLink(path);
        if (Require(local) is not DirectoryInfo info || (IsLink(info) && !OperatingSystem.IsWindows()))
        {
            throw new SftpException(SftpStatus.NoSuchFile);
        }

        Directory.Delete(local);
    }

    /// <summary>The path under the root, whether it exists or not; links are left as they are.</summary>
    public override string GetRealPath(string path) => "/" + string.Join('/', SplitVirtual(path));

    public override void Rename(string from, string to, bool overwrite)
    {
        var (source, target) = (ResolveLink(from), ResolveLink(to));
        var sourceInfo = Require(source);
        var targetInfo = Find(target);
        if (source == _root || target == _root || (targetInfo is not null && !overwrite))
        {
            throw new SftpException(SftpStatus.Failure);
        }

        if (source == target)
        {
            return;
        }

        // As in rename(2), a directory replaces only an empty directory, and anything else only what is not a
        // directory.
        if (targetInfo is not null && IsRealDirectory(sourceInfo) != IsRealDirectory(targetInfo))
        {
            throw new SftpException(SftpStatus.Failure);
        }

        if (sourceInfo is not DirectoryInfo)
        {
            File.Move(source, target, overwrite);
            return;
        }

        // Directory.Move refuses this too, but only once the target below is gone.
        if (IsRealDirectory(sourceInfo) && target.StartsWith(
            source + Path.DirectorySeparatorChar,
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
        {
            throw new SftpException(SftpStatus.Failure);
        }

        // Directory.Move replaces nothing: the target goes first, so this is not atomic. Names that differ only by
        // their case may be one directory, which must not be deleted.
        if (targetInfo is not null && !source.Equals(target, StringComparison.OrdinalIgnoreCase))
        {
            targetInfo.Delete();
        }

        Directory.Move(source, target);
    }

    /// <summary>
    /// The target as stored when it is relative; an absolute one is given as a path under the root, and refused if it
    /// is not under it, as it tells about the server.
    /// </summary>
    public override string ReadLink(string path)
    {
        var target = Require(ResolveLink(path)).LinkTarget ?? throw new SftpException(SftpStatus.Failure);
        if (Path.IsPathFullyQualified(target))
        {
            var root = IsUnder(target, _root) ? _root
                : IsUnder(target, _givenRoot) ? _givenRoot
                : throw new SftpException(SftpStatus.PermissionDenied);
            target = "/" + target[root.Length..].Trim(Separators);
        }

        return ToValidUnicode(OperatingSystem.IsWindows() ? target.Replace('\\', '/') : target);
    }

    public override void CreateSymbolicLink(string link, string target) =>
        throw new SftpException(SftpStatus.OpUnsupported);

    /// <summary><c>/</c> for any user: the one directory this file system serves.</summary>
    public override string GetHomeDirectory(string user) => "/";

    /// <summary>
    /// Everything but what .NET cannot do without native calls: <c>statvfs</c>, <c>fstatvfs</c>, and hard links, which
    /// .NET 8 and 10 have no API to create.
    /// </summary>
    public override bool Serves(string extension) =>
        extension is not (SftpExtensions.Statvfs or SftpExtensions.Fstatvfs or SftpExtensions.Hardlink);

    /// <summary>
    /// The components of a client's path without <c>.</c> and <c>..</c>, which stops at the root.
    /// </summary>
    private static List<string> SplitVirtual(string path)
    {
        var parts = new List<string>();
        foreach (var part in path.Split('/'))
        {
            if (part == "..")
            {
                if (parts.Count > 0)
                {
                    parts.RemoveAt(parts.Count - 1);
                }
            }
            else if (part.Contains('\0') || (OperatingSystem.IsWindows() && part.AsSpan().ContainsAny('\\', ':')))
            {
                // A backslash or a drive letter would leave the root on Windows; NUL is never valid.
                throw new SftpException(SftpStatus.PermissionDenied);
            }
            else if (part is not ("" or "."))
            {
                parts.Add(part);
            }
        }

        return parts;
    }

    /// <summary>
    /// The names of a path to open. One that is not UTF-8 does not exist: Windows has no such names, and .NET cannot open those of
    /// Unix, but would open the file that has U+FFFD instead.
    /// </summary>
    private static List<string> SplitExisting(string path)
    {
        var names = SplitVirtual(path);
        return names.TrueForAll(SftpPath.IsUtf8) ? names : throw new SftpException(SftpStatus.NoSuchFile);
    }

    private static IReadOnlyList<string> SplitLocal(string path) =>
        path.Split(Separators, StringSplitOptions.RemoveEmptyEntries);

    /// <summary><paramref name="directory"/> and a name in it.</summary>
    private static string Append(string directory, string name)
    {
        var path = Path.Combine(directory, name);
        if (!OperatingSystem.IsWindows())
        {
            return path;
        }

        // Windows drops dots and spaces at the end of a name, so that `...` is the directory itself, and has names for
        // devices, such as NUL. Only what stays a name in the directory is one.
        path = Path.GetFullPath(path);
        return Path.GetDirectoryName(path) == directory && Path.GetFileName(path).Length > 0
            ? path
            : throw new SftpException(SftpStatus.PermissionDenied);
    }

    /// <summary>
    /// Follows <paramref name="names"/> from <paramref name="start"/>, itself without links, through every symbolic
    /// link. .NET has no <c>realpath</c>: it resolves only the last component of a path.
    /// </summary>
    /// <param name="start">Where to start.</param>
    /// <param name="names">The components to follow.</param>
    /// <param name="missing">The last components of <paramref name="names"/>, from the first that does not
    /// exist.</param>
    /// <returns>The path of what exists, without any link.</returns>
    private static string Walk(string start, IReadOnlyList<string> names, out List<string> missing)
    {
        missing = [];
        var current = start;
        var links = 0;
        var pending = new Stack<(string Name, bool FromLink)>(names.Reverse().Select(name => (name, false)));
        while (pending.TryPop(out var next))
        {
            if (next.Name == ".")
            {
                continue;
            }

            if (next.Name == "..")
            {
                current = Path.GetDirectoryName(current) ?? current;
                continue;
            }

            var path = Append(current, next.Name);
            var info = Find(path);
            if (info is null)
            {
                // A dangling link: creating it would create its target, possibly out of the root.
                if (next.FromLink)
                {
                    throw new SftpException(SftpStatus.PermissionDenied);
                }

                missing.Add(next.Name);
                missing.AddRange(pending.Select(component => component.Name));
                return current;
            }

            if (TargetOf(info) is not { } target)
            {
                current = path;
                continue;
            }

            if (++links > MaxLinks)
            {
                throw new SftpException(SftpStatus.PermissionDenied);
            }

            if (Path.IsPathRooted(target))
            {
                // On Windows, a target may be rooted without a drive: it is on the drive of the link.
                var root = Path.GetPathRoot(target)!;
                current = Path.IsPathFullyQualified(target) ? root : Path.GetPathRoot(current)!;
                target = target[root.Length..];
            }

            foreach (var name in SplitLocal(target).Reverse())
            {
                pending.Push((name, true));
            }
        }

        return current;
    }

    /// <summary>Where a link leads; null when <paramref name="info"/> is not one.</summary>
    private static string? TargetOf(FileSystemInfo info)
    {
        if (!info.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            return null;
        }

        try
        {
            // On Windows the system resolves the link, in its own way for junctions; other reparse points, such as
            // files kept in the cloud, give null. On Unix, .NET resolves `..` in a target without following links:
            // only read it.
            return OperatingSystem.IsWindows()
                ? info.ResolveLinkTarget(returnFinalTarget: true)?.FullName
                : info.LinkTarget ?? throw new SftpException(SftpStatus.PermissionDenied);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new SftpException(SftpStatus.PermissionDenied, null, e);
        }
    }

    /// <summary>
    /// The path with the case its names have on disk, as the targets of links are compared with it. Windows only.
    /// </summary>
    private static string CorrectCase(string path)
    {
        if (Path.GetDirectoryName(path) is not { } parent)
        {
            return path.ToUpperInvariant();
        }

        parent = CorrectCase(parent);
        var name = Path.GetFileName(path);
        try
        {
            return Directory.EnumerateDirectories(parent, name).FirstOrDefault() ?? Path.Combine(parent, name);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A parent that this user may not list.
            return Path.Combine(parent, name);
        }
    }

    private static bool IsUnder(string path, string root) =>
        path == root
        || path.StartsWith(
            Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar,
            StringComparison.Ordinal);

    /// <summary>What a path holds, not following a final link; null when it does not exist.</summary>
    private static FileSystemInfo? Find(string path)
    {
        var info = new FileInfo(path);
        var attributes = info.Attributes;
        return (int)attributes == -1 ? null
            : attributes.HasFlag(FileAttributes.Directory) ? new DirectoryInfo(path)
            : info;
    }

    private static FileSystemInfo Require(string path) =>
        Find(path) ?? throw new SftpException(SftpStatus.NoSuchFile);

    private static bool IsLink(FileSystemInfo info) =>
        info.Attributes.HasFlag(FileAttributes.ReparsePoint) && info.LinkTarget is not null;

    private static bool IsRealDirectory(FileSystemInfo info) => info is DirectoryInfo && !IsLink(info);

    private static SafeFileHandle OpenHandle(string path, FileMode mode, FileAccess access) =>
        File.OpenHandle(path, mode, access, FileShare.ReadWrite | FileShare.Delete);

    private static long ToOffset(ulong offset) =>
        offset <= long.MaxValue ? (long)offset : throw new SftpException(SftpStatus.Failure);

    private static DateTime ToDateTime(uint seconds) => DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime;

    private static uint ToUnixSeconds(DateTime time) =>
        (uint)Math.Clamp(new DateTimeOffset(time).ToUnixTimeSeconds(), 0, uint.MaxValue);

    /// <summary>Windows names may hold half of a surrogate pair, which UTF-8 cannot encode.</summary>
    private static string ToValidUnicode(string text) => Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(text));

    private static void SetPermissions(string path, uint permissions)
    {
        if (OperatingSystem.IsWindows())
        {
            File.SetAttributes(path, WithReadOnly(File.GetAttributes(path), permissions));
        }
        else
        {
            File.SetUnixFileMode(path, (UnixFileMode)(permissions & PermissionBits));
        }
    }

    /// <summary>
    /// .NET cannot change the owner: such a request fails, once its other attributes are applied, rather than succeed without
    /// having done it.
    /// </summary>
    private static void RequireNoOwner(SftpAttributes attributes)
    {
        if (attributes.Owner is not null)
        {
            throw new SftpException(SftpStatus.OpUnsupported);
        }
    }

    /// <summary>Windows has a read-only attribute: set when nobody may write.</summary>
    private static FileAttributes WithReadOnly(FileAttributes attributes, uint permissions)
    {
        attributes = (permissions & 0x92) == 0 // 0222
            ? attributes | FileAttributes.ReadOnly
            : attributes & ~FileAttributes.ReadOnly;
        // No attribute at all would mean no change.
        return attributes == 0 ? FileAttributes.Normal : attributes;
    }

    private static SftpAttributes AttributesOf(FileSystemInfo info)
    {
        // .NET tells directories and links from the rest, but not devices, sockets and pipes, which come out as files;
        // nor does it give the owner.
        var (type, size) = IsLink(info)
            ? (SftpAttributes.LinkType, Encoding.UTF8.GetByteCount(info.LinkTarget!))
            : info is FileInfo file ? (SftpAttributes.RegularType, file.Length)
            : (SftpAttributes.DirectoryType, 0);
        // Of a link, .NET gives the mode of the target, or -1 without one: that of the link itself is always 0777.
        UnixFileMode? mode = OperatingSystem.IsWindows() ? null
            : type == SftpAttributes.LinkType ? (UnixFileMode)0x1FF
            : info.UnixFileMode;
        return CreateAttributes(
            type,
            size,
            info.Attributes,
            mode,
            info.LastAccessTimeUtc,
            info.LastWriteTimeUtc);
    }

    private static SftpAttributes CreateAttributes(
        uint type,
        long size,
        FileAttributes attributes,
        UnixFileMode? mode,
        DateTime accessed,
        DateTime modified)
    {
        var permissions = mode is { } bits ? (uint)bits
            : type == SftpAttributes.DirectoryType ? 0x1EDu // 0755
            : attributes.HasFlag(FileAttributes.ReadOnly) ? 0x124u // 0444
            : 0x1A4u; // 0644
        return new SftpAttributes
        {
            Size = (ulong)size,
            Permissions = type | permissions,
            Times = (ToUnixSeconds(accessed), ToUnixSeconds(modified)),
        };
    }

    /// <summary>An entry with a line in the style of <c>ls -l</c>.</summary>
    private static SftpName NameOf(string name, SftpAttributes attributes)
    {
        var line = new StringBuilder();
        line.Append(attributes.IsDirectory ? 'd' : attributes.IsSymbolicLink ? 'l' : '-');
        for (var i = 0; i < 9; i++)
        {
            line.Append((attributes.Permissions & (0x100 >> i)) == 0 ? '-' : "rwx"[i % 3]);
        }

        line.Append(" 1 owner group ").Append($"{attributes.Size,8}").Append(' ').Append(name);
        return new SftpName(name, line.ToString(), attributes);
    }

    /// <summary>
    /// The local path of a client's path, without any link: what exists of it must be under the root. As the operation
    /// gets the path that was checked, it follows no link itself.
    /// </summary>
    private string Resolve(string path)
    {
        var existing = Walk(_root, SplitExisting(path), out var missing);
        if (!IsUnder(existing, _root))
        {
            throw new SftpException(SftpStatus.PermissionDenied);
        }

        // A path below a file does not exist either, as OpenSSH answers.
        if (missing.Count > 0 && Find(existing) is not DirectoryInfo)
        {
            throw new SftpException(SftpStatus.NoSuchFile);
        }

        return missing.Aggregate(existing, Append);
    }

    /// <summary>
    /// The local path for an operation on a final symbolic link itself: its parent is resolved and checked, the last
    /// name is not followed.
    /// </summary>
    private string ResolveLink(string path)
    {
        var names = SplitExisting(path);
        return names.Count == 0 ? _root : Append(Resolve(string.Join('/', names[..^1])), names[^1]);
    }

    private sealed class OpenFile(SafeFileHandle handle, FileAccess access, bool append) : SftpFile
    {
        public override byte[] Read(ulong offset, int length)
        {
            Require(FileAccess.Read);
            var position = ToOffset(offset);
            var data = new byte[Math.Min(length, SftpServer.MaxReadLength)];
            var total = 0;
            while (total < data.Length && position <= long.MaxValue - total)
            {
                var read = RandomAccess.Read(handle, data.AsSpan(total), position + total);
                if (read == 0)
                {
                    break;
                }

                total += read;
            }

            return total == data.Length ? data : data[..total];
        }

        public override void Write(ulong offset, ReadOnlySpan<byte> data)
        {
            Require(FileAccess.Write);
            RandomAccess.Write(handle, data, append ? RandomAccess.GetLength(handle) : ToOffset(offset));
        }

        public override SftpAttributes GetAttributes() => CreateAttributes(
            SftpAttributes.RegularType,
            RandomAccess.GetLength(handle),
            File.GetAttributes(handle),
            OperatingSystem.IsWindows() ? null : File.GetUnixFileMode(handle),
            File.GetLastAccessTimeUtc(handle),
            File.GetLastWriteTimeUtc(handle));

        public override void SetAttributes(SftpAttributes attributes)
        {
            if (attributes.Size is { } size)
            {
                Require(FileAccess.Write);
                RandomAccess.SetLength(handle, ToOffset(size));
            }

            if (attributes.Times is { } times)
            {
                File.SetLastAccessTimeUtc(handle, ToDateTime(times.Accessed));
                File.SetLastWriteTimeUtc(handle, ToDateTime(times.Modified));
            }

            if (attributes.Permissions is { } permissions)
            {
                if (OperatingSystem.IsWindows())
                {
                    File.SetAttributes(handle, WithReadOnly(File.GetAttributes(handle), permissions));
                }
                else
                {
                    File.SetUnixFileMode(handle, (UnixFileMode)(permissions & PermissionBits));
                }
            }

            RequireNoOwner(attributes);
        }

        public override void Flush() => RandomAccess.FlushToDisk(handle);

        public override void Close() => handle.Dispose();

        /// <summary>Fails unless the file was opened for <paramref name="needed"/>.</summary>
        private void Require(FileAccess needed)
        {
            if (!access.HasFlag(needed))
            {
                throw new SftpException(SftpStatus.PermissionDenied);
            }
        }
    }

    /// <summary>The entries are listed when the directory is opened, and handed out in batches.</summary>
    private sealed class OpenDirectoryListing(List<SftpName> entries) : SftpDirectory
    {
        private int _next;

        public override IReadOnlyList<SftpName> ReadEntries()
        {
            var batch = entries.GetRange(_next, Math.Min(entries.Count - _next, DirectoryBatch));
            _next += batch.Count;
            return batch;
        }
    }
}
