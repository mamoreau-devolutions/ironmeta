using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>
/// The watch of a directory handle, which its first CHANGE_NOTIFY creates ([MS-SMB2] 3.3.5.19): it keeps the changes
/// made through the server, by any connection, until a request asks for them.
/// </summary>
internal sealed class Watch(string directory, bool recursive, CompletionFilter filter)
{
    /// <summary>How many changes are kept before an overflow is reported (<c>STATUS_NOTIFY_ENUM_DIR</c>).</summary>
    internal const int MaxBuffered = 512;

    /// <summary>Where the directory is, which a rename changes.</summary>
    public string Directory { get; set; } = directory;

    public List<FileNotifyInformation> Buffered { get; private set; } = [];

    public bool Overflow { get; private set; }

    /// <summary>The directory is to be deleted: there is nothing more to wait for.</summary>
    public bool MarkedDeleted { get; set; }

    /// <summary>Whether there is something to report.</summary>
    public bool HasNews => Overflow || Buffered.Count != 0;

    /// <summary>
    /// Keeps what the watch covers of a change: entries that belong together (the two names of a rename), and what kind
    /// of change it is. Returns whether it covers any.
    /// </summary>
    public bool Record(CompletionFilter kind, params ReadOnlySpan<(string Path, FileAction Action)> entries)
    {
        if ((kind & filter) == 0)
        {
            return false;
        }

        var recorded = false;
        foreach (var (path, action) in entries)
        {
            if (NameOf(path) is not { } name)
            {
                continue;
            }

            recorded = true;
            var entry = new FileNotifyInformation(action, name);

            // The changes of a file (one for each WRITE) are reported once.
            if (action == FileAction.Modified && Buffered.Count != 0 && Buffered[^1] == entry)
            {
                continue;
            }

            if (Buffered.Count >= MaxBuffered)
            {
                Overflow = true;
                Buffered.Clear();
            }

            if (!Overflow)
            {
                Buffered.Add(entry);
            }
        }

        return recorded;
    }

    /// <summary>
    /// Takes what was kept as a response: <c>STATUS_NOTIFY_ENUM_DIR</c> when changes were lost, or do not fit in
    /// <paramref name="maxLength"/>.
    /// </summary>
    public (NtStatus Status, ResponseBody Body) Take(uint maxLength)
    {
        var (overflow, entries) = (Overflow, Buffered);
        (Overflow, Buffered) = (false, []);
        var buffer = overflow ? null : FileNotifyInformation.EncodeList(entries);
        return buffer is not null && (uint)buffer.Length <= maxLength
            ? (NtStatus.Success, new ChangeNotifyResponse { Buffer = buffer })
            : (NtStatus.NotifyEnumDir, new ChangeNotifyResponse());
    }

    /// <summary>
    /// The name of <paramref name="path"/> relative to the directory, when the watch covers it. In any case: Windows
    /// clients compare paths this way.
    /// </summary>
    private string? NameOf(string path)
    {
        var root = Path.EndsInDirectorySeparator(Directory) ? Directory : Directory + Path.DirectorySeparatorChar;
        if (path.Length <= root.Length || !path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var name = path[root.Length..].Replace(Path.DirectorySeparatorChar, '\\');
        return recursive || !name.Contains('\\') ? name : null;
    }
}
