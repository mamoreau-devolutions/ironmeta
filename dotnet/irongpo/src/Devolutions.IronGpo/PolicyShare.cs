using Devolutions.IronGpo.Pdu;
using Devolutions.IronSmb;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronGpo;

/// <summary>What is read from SYSVOL and written there.</summary>
internal static class PolicyShare
{
    // A policy has some dozens of files. These limits are for a server, or an editor of policies, that means harm.
    private const int MaxFiles = 20_000;
    private const int MaxTotal = 256 * 1024 * 1024;
    private const int MaxDepth = 32;
    private const uint Chunk = 1024 * 1024;

    /// <summary>
    /// Finds SYSVOL of a domain through DFS, and connects to it if this domain controller is one of those that have it.
    /// </summary>
    public static async Task<SmbTree> ConnectAsync(
        SmbSession session, string controller, string domain, CancellationToken cancellationToken)
    {
        var referral = await session.GetDfsReferralAsync($@"\{domain}\SYSVOL", cancellationToken).ConfigureAwait(false);
        var targets = referral.Referrals.Select(target => target.NetworkAddress.TrimStart('\\')).ToArray();
        foreach (var target in targets)
        {
            if (target.Split('\\') is [var server, { Length: > 0 } share]
                && (Same(server, controller) || Same(server, controller.Split('.')[0])))
            {
                return await session.ConnectTreeAsync(share, cancellationToken).ConfigureAwait(false);
            }
        }

        throw new GroupPolicyException(
            GroupPolicyError.Controller,
            $"{controller} is not among those that DFS names for SYSVOL: {string.Join(", ", targets)}.");

        static bool Same(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Reads a file whose size the server does not decide.</summary>
    public static async Task<byte[]> ReadFileAsync(
        SmbTree tree, string path, int limit, CancellationToken cancellationToken)
    {
        var file = await tree.OpenAsync(path, SmbOpenOptions.Read, cancellationToken).ConfigureAwait(false);
        await using (file.ConfigureAwait(false))
        {
            using var data = new MemoryStream();
            while (true)
            {
                // One byte more than the limit shows that there is more.
                var length = (uint)Math.Min(limit + 1L - data.Length, Chunk);
                var block = await file.ReadBlockAsync((ulong)data.Length, length, cancellationToken).ConfigureAwait(false);
                if (block.IsEmpty)
                {
                    return data.ToArray();
                }

                data.Write(block.Span);
                if (data.Length > limit)
                {
                    throw TooLarge(path);
                }
            }
        }
    }

    /// <summary>
    /// Whether to go into this. A linked folder is refused: what is in it is elsewhere, and not of the policy.
    /// </summary>
    public static bool IsFolder(string place, DirectoryEntry entry) =>
        !entry.IsDirectory || !entry.FileAttributes.HasFlag(FileAttributes.ReparsePoint)
            ? entry.IsDirectory
            : throw new GroupPolicyException(
                GroupPolicyError.Refused, $"The folder {entry.FileName} in {place} is a link to another place.");

    /// <summary>Reads everything in a folder.</summary>
    public static async Task<PolicyFiles> ReadFolderAsync(
        SmbTree tree, string folder, CancellationToken cancellationToken)
    {
        var files = new List<PolicyFile>();
        var folders = new List<string>();
        var total = 0;
        var waiting = new Stack<string>([""]);
        while (waiting.TryPop(out var place))
        {
            if (place.Count(c => c == '\\') >= MaxDepth)
            {
                throw TooLarge($"the folders of {folder}");
            }

            var entries = new List<(string Name, bool IsDirectory)>();
            var listing = tree.ListAsync($@"{folder}\{place}".TrimEnd('\\'), cancellationToken: cancellationToken);
            await foreach (var entry in listing.ConfigureAwait(false))
            {
                entries.Add((entry.FileName, IsFolder($@"{folder}\{place}", entry)));
                if (files.Count + folders.Count + entries.Count > MaxFiles)
                {
                    throw TooLarge($"the number of files of {folder}");
                }
            }

            entries.Sort((a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name));
            var below = new List<string>();
            foreach (var (name, isDirectory) in entries)
            {
                var path = place.Length == 0 ? name : $@"{place}\{name}";
                if (isDirectory)
                {
                    folders.Add(path);
                    below.Add(path);
                    continue;
                }

                var limit = Math.Min(FileText.MaxFile, MaxTotal - total);
                var data = await ReadFileAsync(tree, $@"{folder}\{path}", limit, cancellationToken).ConfigureAwait(false);
                total += data.Length;
                files.Add(new PolicyFile(path, data));
            }

            below.Reverse();
            below.ForEach(waiting.Push);
        }

        return new PolicyFiles(files, folders);
    }

    /// <summary>Writes a file, and has the server put it on its disk: the next step counts on it.</summary>
    public static async Task WriteFileAsync(
        SmbTree tree, string path, byte[] data, CancellationToken cancellationToken)
    {
        var options = SmbOpenOptions.Create(FileMode.Create, FileAccess.Write);
        var file = await tree.OpenAsync(path, options, cancellationToken).ConfigureAwait(false);
        await using (file.ConfigureAwait(false))
        {
            await file.WriteAsync(0, data, cancellationToken).ConfigureAwait(false);
            await file.FlushAsync(cancellationToken).ConfigureAwait(false);
            await file.CloseAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>The access list of a folder.</summary>
    public static async Task<byte[]> ReadSecurityAsync(
        SmbTree tree, string path, CancellationToken cancellationToken)
    {
        var file = await tree.OpenAsync(path, Options(true, AccessMask.ReadControl), cancellationToken).ConfigureAwait(false);
        await using (file.ConfigureAwait(false))
        {
            return (await file.GetSecurityAsync(SecurityInformation.Dacl, cancellationToken).ConfigureAwait(false)).ToArray();
        }
    }

    /// <summary>Replaces the access list. A link is not followed.</summary>
    public static async Task SetSecurityAsync(
        SmbTree tree, string path, bool isFolder, byte[] descriptor, CancellationToken cancellationToken)
    {
        var options = Options(isFolder, AccessMask.ReadControl | AccessMask.WriteDac);
        var file = await tree.OpenAsync(path, options, cancellationToken).ConfigureAwait(false);
        await using (file.ConfigureAwait(false))
        {
            await file.SetSecurityAsync(SecurityInformation.Dacl, descriptor, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Waits for something that may be done already.</summary>
    public static async Task UnlessMissingAsync(Task deletion)
    {
        try
        {
            await deletion.ConfigureAwait(false);
        }
        catch (SmbStatusException e) when (e.IsNotFound)
        {
        }
    }

    /// <summary>
    /// All that is in a folder, each folder before what is in it. It does not go into links, which lead elsewhere. A folder that
    /// is not there is empty.
    /// </summary>
    public static async Task<IReadOnlyList<(string Path, bool IsFolder)>> ListAsync(
        SmbTree tree, string folder, CancellationToken cancellationToken)
    {
        var items = new List<(string Path, bool IsFolder)>();
        var waiting = new Stack<(string Path, int Depth)>([(folder, 0)]);
        while (waiting.TryPop(out var place))
        {
            if (place.Depth > MaxDepth)
            {
                throw TooLarge($"the folders of {folder}");
            }

            try
            {
                var listing = tree.ListAsync(place.Path, cancellationToken: cancellationToken);
                await foreach (var entry in listing.ConfigureAwait(false))
                {
                    if (items.Count >= MaxFiles)
                    {
                        throw TooLarge($"the number of files of {folder}");
                    }

                    var path = $@"{place.Path}\{entry.FileName}";
                    if (entry.IsDirectory && !entry.FileAttributes.HasFlag(FileAttributes.ReparsePoint))
                    {
                        waiting.Push((path, place.Depth + 1));
                    }

                    items.Add((path, entry.IsDirectory));
                }
            }
            catch (SmbStatusException e) when (e.IsNotFound)
            {
            }
        }

        return items;
    }

    private static SmbOpenOptions Options(bool isFolder, AccessMask access) => new()
    {
        Access = access,
        Options = CreateOptions.OpenReparsePoint
            | (isFolder ? CreateOptions.DirectoryFile : CreateOptions.NonDirectoryFile),
    };

    private static GroupPolicyException TooLarge(string what) => new(GroupPolicyError.TooLarge, $"Too large: {what}.");
}
