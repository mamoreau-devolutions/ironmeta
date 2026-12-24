using Devolutions.IronSsh.Sftp;

namespace Devolutions.IronSsh;

/// <summary>Files and directories of the local disk, to and from the server's <c>scp</c>.</summary>
internal static class ScpTree
{
    /// <summary>The failures that an error of a whole tree tells one by one.</summary>
    private const int MaxFailures = 10;

    /// <summary>Deeper than any real directory: what is there comes from links in a circle.</summary>
    private const int MaxDepth = 256;

    public static async Task UploadAsync(
        SshClient client, string local, string remote, ScpOptions options, CancellationToken cancellationToken)
    {
        local = Path.TrimEndingDirectorySeparator(Path.GetFullPath(local));
        if (Directory.Exists(local))
        {
            if (!options.Recursive)
            {
                throw ScpLink.Failed($"{local}: a directory");
            }
        }
        else if (!File.Exists(local))
        {
            throw new FileNotFoundException($"{local}: no such file", local);
        }

        using var sender = await ScpSender.StartAsync(client, remote, options, cancellationToken).ConfigureAwait(false);
        var failures = new Failures();

        // Null leaves the current directory.
        var steps = new Stack<string?>([local]);

        // The directories around the current one, without links: a link to one of them would never end.
        var parents = new Stack<string>();
        while (steps.TryPop(out var path))
        {
            if (path is null)
            {
                parents.Pop();
                await failures.KeepAsync(() => sender.LeaveDirectoryAsync(cancellationToken), () => sender.IsUsable).ConfigureAwait(false);
                continue;
            }

            var name = Path.GetFileName(path);
            if (!ScpMessage.IsName(name))
            {
                failures.Add($"{path}: this name cannot be sent");
                continue;
            }

            if (Directory.Exists(path))
            {
                string[] entries;
                string real;
                ScpTimes? times;
                uint mode;
                try
                {
                    entries = Directory.GetFileSystemEntries(path);
                    real = GetRealPath(path, parents);
                    times = GetTimes(new DirectoryInfo(real), options);
                    mode = GetMode(path, 0x1ED); // 0755
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    failures.Add($"{path}: {e.Message}");
                    continue;
                }

                if (parents.Contains(real) || parents.Count == MaxDepth)
                {
                    failures.Add($"{path}: a link to a directory it is in");
                    continue;
                }

                if (await failures.KeepAsync(
                    () => sender.EnterDirectoryAsync(name, mode, times, cancellationToken), () => sender.IsUsable).ConfigureAwait(false))
                {
                    parents.Push(real);
                    steps.Push(null);
                    Array.ForEach(entries, steps.Push);
                }

                continue;
            }

            FileStream file;
            try
            {
                file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                failures.Add($"{path}: {e.Message}");
                continue;
            }

            await using (file.ConfigureAwait(false))
            {
                await failures.KeepAsync(
                    () => sender.SendFileAsync(
                        name, GetMode(path, 0x1A4), file.Length, file, GetTimes(file, options), cancellationToken), // 0644
                    () => sender.IsUsable).ConfigureAwait(false);
            }
        }

        SshException? end = null;
        try
        {
            await sender.FinishAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (SshException e) when (e.Error == SshError.Scp)
        {
            end = e;
        }

        failures.ThrowIfAny();
        if (end is not null)
        {
            throw end;
        }
    }

    public static async Task DownloadAsync(
        SshClient client, string remote, string local, ScpOptions options, CancellationToken cancellationToken)
    {
        local = Path.TrimEndingDirectorySeparator(Path.GetFullPath(local));
        using var receiver = await ScpReceiver.StartAsync(client, remote, options, cancellationToken).ConfigureAwait(false);
        var failures = new Failures();

        // With what to give each once its files are in it.
        var directories = new Stack<(string Path, uint Mode, ScpTimes? Times)>();
        while (true)
        {
            ScpEntry? entry = null;
            try
            {
                if (!await failures.KeepAsync(
                    async () => entry = await receiver.ReadEntryAsync(cancellationToken).ConfigureAwait(false),
                    () => receiver.IsUsable).ConfigureAwait(false))
                {
                    continue;
                }
            }
            catch (SshException e) when (e.Error == SshError.Scp && failures.Count > 0 && receiver.HasExited)
            {
                // The end of a program whose complaints came before.
            }

            switch (entry)
            {
                case ScpEntry.File(var name, var mode, _, var times):
                    var path = GetPlace(name);
                    var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read, 1, true);
                    await using (file.ConfigureAwait(false))
                    {
                        await failures.KeepAsync(() => receiver.CopyToAsync(file, cancellationToken), () => receiver.IsUsable)
                            .ConfigureAwait(false);
                    }

                    if (options.Preserve || (mode & 0x49) != 0) // 0111
                    {
                        SetMode(path, mode, options.Preserve);
                    }

                    if (options.Preserve && times is { } value)
                    {
                        File.SetLastWriteTimeUtc(path, value.Modified.UtcDateTime);
                        File.SetLastAccessTimeUtc(path, value.Accessed.UtcDateTime);
                    }

                    break;
                case ScpEntry.Directory(var name, var mode, var times):
                    if (!options.Recursive)
                    {
                        throw ScpLink.Failed("the server sent a directory");
                    }

                    directories.Push((GetPlace(name), mode, times));
                    Directory.CreateDirectory(directories.Peek().Path);
                    break;
                case ScpEntry.EndDirectory:
                    var directory = directories.Pop();
                    if (options.Preserve)
                    {
                        if (directory.Times is { } value2)
                        {
                            Directory.SetLastWriteTimeUtc(directory.Path, value2.Modified.UtcDateTime);
                            Directory.SetLastAccessTimeUtc(directory.Path, value2.Accessed.UtcDateTime);
                        }

                        SetMode(directory.Path, directory.Mode, true);
                    }

                    break;
                default:
                    failures.ThrowIfAny();
                    return;
            }
        }

        string GetPlace(string name) =>
            directories.TryPeek(out var directory) ? GetLocalPath(directory.Path, name) : local;
    }

    /// <summary>
    /// A name in a directory here. Windows gives some names another meaning: a stream of a file, a device, a path. And .NET knows
    /// UTF-8 only.
    /// </summary>
    internal static string GetLocalPath(string directory, string name)
    {
        var path = Path.Combine(directory, name);
        return SftpPath.IsUtf8(name)
            && (!OperatingSystem.IsWindows()
                || (name.AsSpan().IndexOfAny(Path.GetInvalidFileNameChars()) < 0
                    && Path.GetFullPath(path) is var full
                    && Path.GetDirectoryName(full) == Path.TrimEndingDirectorySeparator(directory)
                    && Path.GetFileName(full) == name))
            ? path
            : throw ScpLink.Failed($"{SftpPath.ToDisplay(name)}: no name for a file on this system");
    }

    /// <summary>The path of a directory, without links. .NET resolves only the last component of one.</summary>
    private static string GetRealPath(string path, Stack<string> parents)
    {
        if (parents.TryPeek(out var parent))
        {
            path = Path.Combine(parent, Path.GetFileName(path));
        }

        return Path.TrimEndingDirectorySeparator(Directory.ResolveLinkTarget(path, true)?.FullName ?? path);
    }

    private static ScpTimes? GetTimes(DirectoryInfo directory, ScpOptions options) =>
        options.Preserve ? new ScpTimes(directory.LastWriteTimeUtc, directory.LastAccessTimeUtc) : null;

    private static ScpTimes? GetTimes(FileStream file, ScpOptions options) => options.Preserve
        ? new ScpTimes(File.GetLastWriteTimeUtc(file.SafeFileHandle), File.GetLastAccessTimeUtc(file.SafeFileHandle))
        : null;

    private static uint GetMode(string path, uint fallback) => OperatingSystem.IsWindows()
        ? fallback
        : (uint)(Directory.ResolveLinkTarget(path, true) ?? new FileInfo(path)).UnixFileMode & 0xFFF;

    private static void SetMode(string path, uint mode, bool preserve)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // Without `preserve`, whoever may read it, as the umask has it, may run it.
        var current = (uint)File.GetUnixFileMode(path);
        File.SetUnixFileMode(path, (UnixFileMode)(preserve ? mode & 0x1FF : current | (mode & 0x49 & (current >> 2))));
    }

    /// <summary>What went wrong with files of a tree, whose others are copied nevertheless.</summary>
    private sealed class Failures
    {
        private readonly List<string> _messages = [];

        public int Count { get; private set; }

        public void Add(string message)
        {
            if (Count++ < MaxFailures)
            {
                _messages.Add(message);
            }
        }

        /// <summary>
        /// Whether <paramref name="action"/> worked. Keeps the failure of one file, and throws one that ends the transfer.
        /// </summary>
        public async Task<bool> KeepAsync(Func<Task> action, Func<bool> isUsable)
        {
            try
            {
                await action().ConfigureAwait(false);
                return true;
            }
            catch (SshException e) when (e.Error == SshError.Scp && isUsable())
            {
                Add(e.Message["scp: ".Length..]);
                return false;
            }
        }

        public void ThrowIfAny()
        {
            if (Count > 0)
            {
                var more = Count > MaxFailures ? $"; and {Count - MaxFailures} more" : "";
                throw ScpLink.Failed(string.Join("; ", _messages) + more);
            }
        }
    }
}
