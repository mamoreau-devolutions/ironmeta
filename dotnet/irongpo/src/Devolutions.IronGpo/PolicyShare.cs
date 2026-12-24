using Devolutions.IronGpo.Pdu;
using Devolutions.IronSmb;
using Devolutions.IronSmb.Connector;

namespace Devolutions.IronGpo;

/// <summary>What is read from SYSVOL.</summary>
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
                entries.Add((entry.FileName, entry.IsDirectory));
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

    private static GroupPolicyException TooLarge(string what) => new(GroupPolicyError.TooLarge, $"Too large: {what}.");
}
