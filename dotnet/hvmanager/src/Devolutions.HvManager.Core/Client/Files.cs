using System.Globalization;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

// Files of the host over root\cimv2: what the "Browse" dialogs show, and the copies that an import needs. The Rust
// client/files.rs.
public sealed partial class HyperVClient
{
    private const string ProcessClass = @"\\.\root\cimv2:Win32_Process";

    /// <summary>The drives of the host.</summary>
    public async Task<IReadOnlyList<HostDrive>> ListDrivesAsync(CancellationToken cancellationToken = default)
    {
        var rows = await QueryInAsync(
            Cimv2Ns, "SELECT DeviceID, VolumeName, FreeSpace, Size FROM Win32_LogicalDisk", cancellationToken).ConfigureAwait(false);
        return
        [
            .. rows
                .Select(row => new HostDrive
                {
                    Name = row.Text("DeviceID"),
                    Label = row.Text("VolumeName"),
                    FreeBytes = row.Number<ulong>("FreeSpace"),
                    SizeBytes = row.Number<ulong>("Size"),
                })
                .OrderBy(d => d.Name, StringComparer.Ordinal),
        ];
    }

    /// <summary>
    /// The folders of <paramref name="folder"/>, then its files that have one of the <paramref name="extensions"/> (without
    /// dot), or all of them when none is given. Hidden system entries are left out.
    /// </summary>
    public async Task<IReadOnlyList<HostFile>> ListFolderAsync(
        string folder, IReadOnlyList<string> extensions, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(extensions);
        var (drive, path) = SplitDrive(folder);
        var place = $"Drive='{drive}' AND Path='{EscapeWql(path)}'";
        var folders = await QueryInAsync(
            Cimv2Ns, $"SELECT Name, Hidden, System, LastModified FROM Win32_Directory WHERE {place}", cancellationToken)
            .ConfigureAwait(false);
        var entries = VisibleEntries(folders, true);

        var filter = extensions.Count == 0
            ? ""
            : $" AND ({string.Join(" OR ", extensions.Select(e => $"Extension='{EscapeWql(e)}'"))})";
        var files = await QueryInAsync(
            Cimv2Ns,
            $"SELECT Name, FileSize, Hidden, System, LastModified FROM CIM_DataFile WHERE {place}{filter}",
            cancellationToken).ConfigureAwait(false);
        entries.AddRange(VisibleEntries(files, false));
        return entries;
    }

    /// <summary>Whether a file exists on the host.</summary>
    public async Task<bool> FileExistsAsync(string path, CancellationToken cancellationToken = default) =>
        await DataFileAsync(path, cancellationToken).ConfigureAwait(false) is not null;

    /// <summary>Copy a file on the host. An existing destination is an error.</summary>
    public Task CopyHostFileAsync(string source, string destination, CancellationToken cancellationToken = default) =>
        FileCallAsync(source, "Copy", [("FileName", destination)], cancellationToken);

    /// <summary>Delete a file of the host.</summary>
    public Task DeleteHostFileAsync(string path, CancellationToken cancellationToken = default) =>
        FileCallAsync(path, "Delete", [], cancellationToken);

    /// <summary>
    /// Copy a file of the host, however large: a process of the host does it, as a WMI call would not last long enough.
    /// </summary>
    internal async Task CopyLargeFileAsync(
        string source, string destination, string label, Follower follower, CancellationToken cancellationToken)
    {
        var interval = TimeSpan.FromMilliseconds(500);

        follower.Report($"{label}…");
        if (follower.IsCancelled)
        {
            throw HvException.Cancelled();
        }

        var size = Math.Max((await FileStateAsync(source, cancellationToken).ConfigureAwait(false)).Size, 1UL);
        var process = await StartCopyAsync(source, destination, cancellationToken).ConfigureAwait(false);
        while (await CopyProgressAsync(process, cancellationToken).ConfigureAwait(false) is var (path, written))
        {
            if (follower.IsCancelled)
            {
                follower.Report("Cancelling…");
                try
                {
                    await _wmi.InvokeAsync(path, "Terminate", [], cancellationToken).ConfigureAwait(false);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    // The copy may have ended in between, and its process with it.
                    Log.Warn("The copy was not stopped", e);
                }
                while (await CopyProgressAsync(process, cancellationToken).ConfigureAwait(false) is not null)
                {
                    await Task.Delay(interval, cancellationToken).ConfigureAwait(false);
                }

                throw HvException.Cancelled();
            }

            var percent = Math.Min((written > ulong.MaxValue / 100 ? ulong.MaxValue : written * 100) / size, 100);
            follower.Report(string.Create(CultureInfo.InvariantCulture, $"{label}: {percent}%"));
            await Task.Delay(interval, cancellationToken).ConfigureAwait(false);
        }

        // The copy gets the date of its source once it is complete.
        var copied = await TryFileStateAsync(destination, cancellationToken).ConfigureAwait(false);
        if (copied is null || copied != await TryFileStateAsync(source, cancellationToken).ConfigureAwait(false))
        {
            throw HvException.OperationFailed(
                $"Copy of '{source}'", 0, $"The server could not copy it to '{destination}'.");
        }
    }

    /// <summary>The size and the date of a file, which a copy has too once it is complete.</summary>
    private async Task<(ulong Size, string Modified)> FileStateAsync(string path, CancellationToken cancellationToken)
    {
        var file = await DataFileAsync(path, cancellationToken).ConfigureAwait(false) ?? throw HvException.NotFound("File", path);
        return (file.Number<ulong>("FileSize"), file.Text("LastModified"));
    }

    private async Task<(ulong Size, string Modified)?> TryFileStateAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            return await FileStateAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return null;
        }
    }

    /// <summary>Start the copy of a file to another folder, under the same name. Returns the process that does it.</summary>
    private async Task<uint> StartCopyAsync(string source, string destination, CancellationToken cancellationToken)
    {
        var name = HostPaths.HostFileName(source);

        // The program gets three names between quotes, so none can have one.
        var isValid = !source.Contains('"', StringComparison.Ordinal) && !destination.Contains('"', StringComparison.Ordinal);
        if (!isValid || !name.Equals(HostPaths.HostFileName(destination), StringComparison.OrdinalIgnoreCase))
        {
            throw HvException.InvalidInput($"'{source}' cannot be copied to '{destination}'.");
        }

        if (HostPaths.HostParentFolder(source) is not { } from || HostPaths.HostParentFolder(destination) is not { } to)
        {
            throw HvException.InvalidInput($"'{source}' is not a file in a folder.");
        }

        var command = $"robocopy.exe {QuotedFolder(from)} {QuotedFolder(to)} \"{name}\" /J /R:0 /W:0 /NP";
        var output = await _wmi.InvokeAsync(ProcessClass, "Create", [("CommandLine", command)], cancellationToken)
            .ConfigureAwait(false);
        var code = FileCode(output);
        return code == 0
            ? output.Number<uint>("ProcessId")
            : throw HvException.OperationFailed($"Copy of '{source}'", code, FileError(code));
    }

    /// <summary>The path of a process that copies, and the bytes that it wrote; null once it has ended.</summary>
    private async Task<(string Path, ulong Written)?> CopyProgressAsync(uint process, CancellationToken cancellationToken)
    {
        var query = string.Create(
            CultureInfo.InvariantCulture, $"SELECT * FROM Win32_Process WHERE ProcessId={process} AND Name='robocopy.exe'");
        var rows = await QueryInAsync(Cimv2Ns, query, cancellationToken).ConfigureAwait(false);
        return rows.FirstOrDefault() is { } row ? (RowPath(row), row.Number<ulong>("WriteTransferCount")) : null;
    }

    private async Task<WmiRow?> DataFileAsync(string path, CancellationToken cancellationToken)
    {
        var rows = await QueryInAsync(
            Cimv2Ns, $"SELECT * FROM CIM_DataFile WHERE Name='{EscapeWql(path.Trim())}'", cancellationToken).ConfigureAwait(false);
        return rows.FirstOrDefault();
    }

    private async Task FileCallAsync(
        string path, string method, IReadOnlyList<(string Name, object? Value)> arguments, CancellationToken cancellationToken)
    {
        var file = await DataFileAsync(path, cancellationToken).ConfigureAwait(false) ?? throw HvException.NotFound("File", path);
        var output = await _wmi.InvokeAsync(RowPath(file), method, arguments, cancellationToken).ConfigureAwait(false);
        var code = FileCode(output);
        if (code != 0)
        {
            throw HvException.OperationFailed($"{method} of '{path}'", code, FileError(code));
        }
    }

    /// <summary>The <c>ReturnValue</c> of a method of <c>CIM_LogicalFile</c> or <c>Win32_Process</c>.</summary>
    private static uint FileCode(WmiRow output) => CodeOf(output.ReturnValue() ?? 0);

    private static List<HostFile> VisibleEntries(IEnumerable<WmiRow> rows, bool isFolder) =>
    [
        .. rows
            .Where(row => !(RowBool(row, "Hidden") && RowBool(row, "System")))
            .Select(row => new HostFile
            {
                Path = row.Text("Name"),
                IsFolder = isFolder,
                SizeBytes = row.Number<ulong>("FileSize"),
                Modified = Format.FormatOptionalDateTime(row.Text("LastModified")),
            })
            .OrderBy(entry => entry.Path.ToLowerInvariant(), StringComparer.Ordinal),
    ];

    /// <summary>Split <c>C:\a\b</c> into <c>C:</c> and <c>\a\b\</c>, as <c>CIM_LogicalFile</c> wants them.</summary>
    internal static (string Drive, string Path) SplitDrive(string folder)
    {
        folder = folder.Trim().Replace('/', '\\');
        if (folder.Length >= 2 && char.IsAsciiLetter(folder[0]) && folder[1] == ':')
        {
            var rest = folder[2..].Trim('\\');
            var path = rest.Length == 0 ? "\\" : $"\\{rest}\\";
            return (folder[..2], path);
        }

        throw HvException.InvalidInput($"'{folder}' is not a folder on a drive of the host. A network path can only be typed.");
    }

    /// <summary>A folder as an argument of a program: a backslash before the closing quote would escape it.</summary>
    private static string QuotedFolder(string folder) => folder.EndsWith('\\') ? $"\"{folder}.\"" : $"\"{folder}\"";

    internal static string EscapeWql(string text) =>
        text.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("'", "\\'", StringComparison.Ordinal);

    /// <summary>Meaning of the return values of the <c>CIM_LogicalFile</c> methods.</summary>
    private static string FileError(uint code) => code switch
    {
        2 => "access denied",
        9 => "the name is not valid",
        10 => "the destination already exists",
        11 => "the file system does not support it",
        12 => "the platform does not support it",
        13 => "the drives are different",
        14 => "the folder is not empty",
        15 => "the file is in use",
        16 => "the file does not exist",
        17 => "a privilege is missing",
        21 => "a parameter is not valid",
        _ => "unspecified failure",
    };
}
