using Devolutions.IronGpo.Pdu;

namespace Devolutions.IronGpo;

/// <summary>Backups of policies in folders.</summary>
public static class BackupFolder
{
    private const int MaxFiles = 50_000;

    /// <summary>
    /// Writes a backup into a new folder, whose parent must exist. When it fails, the folder may have a part of the files, and no
    /// index: <see cref="ReadAsync"/> does not take it for a backup.
    /// </summary>
    /// <exception cref="IOException">The folder is there already, or a file cannot be written.</exception>
    public static async Task WriteAsync(
        PolicyBackup backup, string folder, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(backup);
        var files = backup.ToFiles();
        folder = Path.GetFullPath(folder);
        if (Path.Exists(folder))
        {
            throw new IOException($"'{folder}' is there already.");
        }

        if (!Directory.Exists(Path.GetDirectoryName(folder)))
        {
            throw new DirectoryNotFoundException($"There is no folder for '{folder}'.");
        }

        Directory.CreateDirectory(folder);
        foreach (var file in files)
        {
            var path = Path.Combine([folder, .. file.Path.Split('\\')]);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var target = new FileStream(path, FileMode.CreateNew, FileAccess.Write);
            await using (target.ConfigureAwait(false))
            {
                await target.WriteAsync(file.Data, cancellationToken).ConfigureAwait(false);
                target.Flush(flushToDisk: true);
            }
        }
    }

    /// <summary>Reads what <see cref="WriteAsync"/> wrote.</summary>
    /// <exception cref="IronMeta.Core.WireFormatException">It is no backup, or was changed.</exception>
    public static async Task<PolicyBackup> ReadAsync(string folder, CancellationToken cancellationToken = default)
    {
        var files = new List<PolicyFile>();
        await ReadAsync(new DirectoryInfo(folder), "", files, cancellationToken).ConfigureAwait(false);
        return PolicyBackup.FromFiles(files);
    }

    private static async Task ReadAsync(
        DirectoryInfo folder, string within, List<PolicyFile> files, CancellationToken cancellationToken)
    {
        foreach (var item in folder.EnumerateFileSystemInfos())
        {
            var path = within + item.Name;
            if (item.LinkTarget is not null)
            {
                // A link may lead out of the folder.
                throw new IOException($"'{path}' of the backup is a link.");
            }

            if (item is DirectoryInfo below)
            {
                await ReadAsync(below, path + '\\', files, cancellationToken).ConfigureAwait(false);
                continue;
            }

            if (files.Count >= MaxFiles || ((FileInfo)item).Length > FileText.MaxFile)
            {
                throw new GroupPolicyException(GroupPolicyError.TooLarge, $"Too large: '{path}' of the backup.");
            }

            files.Add(new PolicyFile(
                path, await File.ReadAllBytesAsync(item.FullName, cancellationToken).ConfigureAwait(false)));
        }
    }
}
