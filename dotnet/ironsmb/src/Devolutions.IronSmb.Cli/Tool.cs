using System.Globalization;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Rpc;

namespace Devolutions.IronSmb.Cli;

/// <summary>The commands of <c>ironsmb</c>.</summary>
internal sealed class Tool
{
    private const int Failure = 1;
    private const int WrongUsage = 2;

    /// <summary>For the content of <c>cat</c>, and the text of the others.</summary>
    public required Stream Output { get; init; }

    public required TextWriter Error { get; init; }

    /// <summary>Reads an environment variable.</summary>
    public required Func<string, string?> Variable { get; init; }

    /// <summary>Opens the connections; null for TCP.</summary>
    public IStreamConnector? Connector { get; init; }

    /// <summary>Runs a command line; returns the exit code.</summary>
    public async Task<int> RunAsync(IReadOnlyList<string> args, CancellationToken cancellationToken = default)
    {
        try
        {
            var arguments = Arguments.Parse(args, Variable);
            await (arguments.Command switch
            {
                "resolve" => ResolveAsync(arguments, cancellationToken),
                "shares" => ListSharesAsync(arguments, cancellationToken),
                _ => RunOnTreeAsync(arguments, cancellationToken),
            });
            return 0;
        }
        catch (UsageException e) when (e.Message.Length == 0)
        {
            await Output.WriteAsync(Encoding.UTF8.GetBytes(Arguments.Usage), cancellationToken);
            return 0;
        }
        catch (UsageException e)
        {
            await Error.WriteLineAsync($"error: {Printable(e.Message)}\n\n{Arguments.Usage}");
            return WrongUsage;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await Error.WriteLineAsync("interrupted");
            return Failure;
        }
        catch (Exception e) when (e is IOException or TimeoutException or SocketException or WireFormatException
            or SecurityContextException or UnauthorizedAccessException or ArgumentException or FormatException
            or NotSupportedException or InvalidOperationException)
        {
            await Error.WriteLineAsync($"error: {Printable(e.Message)}");
            return Failure;
        }
    }

    private async Task ConnectAsync(
        Arguments args, Func<SmbSession, Task> action, CancellationToken cancellationToken)
    {
        await using var client = await SmbClient.ConnectAsync(
            args.Path.Server, args.Options with { Connector = Connector }, cancellationToken);
        await using var session = await client.AuthenticateAsync(args.Credential, cancellationToken: cancellationToken);
        await action(session);
    }

    private async Task ResolveAsync(Arguments args, CancellationToken cancellationToken)
    {
        await using var resolver = new DfsResolver(args.Credential, args.Options with { Connector = Connector });
        await PrintAsync((await resolver.ResolveAsync(args.Path, cancellationToken)).Unc);
    }

    private Task ListSharesAsync(Arguments args, CancellationToken cancellationToken) => ConnectAsync(
        args,
        async session =>
        {
            var shares = await session.ListSharesAsync(cancellationToken);
            foreach (var share in shares.OrderBy(share => share.Name, StringComparer.OrdinalIgnoreCase))
            {
                var kind = (share.ShareType & ShareTypes.Mask) switch
                {
                    ShareTypes.DiskTree => "disk",
                    ShareTypes.PrintQueue => "printer",
                    ShareTypes.Device => "device",
                    ShareTypes.Ipc => "ipc",
                    _ => "other",
                };
                await PrintAsync($"{share.Name,-24} {kind,-8} {share.Remark}");
            }
        },
        cancellationToken);

    private Task RunOnTreeAsync(Arguments args, CancellationToken cancellationToken) => ConnectAsync(
        args,
        async session =>
        {
            await using var tree = await session.ConnectTreeAsync(args.Path.Share, cancellationToken);
            var path = args.Path.Path;
            await (args.Command switch
            {
                "info" => PrintInfoAsync(tree),
                "ls" or "dir" => ListAsync(tree, path, cancellationToken),
                "stat" => PrintMetadataAsync(tree, path, cancellationToken),
                "cat" => PrintFileAsync(tree, path, cancellationToken),
                "get" => DownloadAsync(tree, path, args.SecondPath!, cancellationToken),
                "put" => UploadAsync(tree, path, args.SecondPath!, cancellationToken),
                "mkdir" => tree.CreateDirectoriesAsync(path, cancellationToken),
                "rm" or "del" => tree.DeleteFileAsync(path, cancellationToken),
                "rmdir" => tree.DeleteDirectoryAsync(path, cancellationToken),
                "mv" or "rename" => tree.RenameAsync(path, args.SecondPath!, cancellationToken: cancellationToken),
                "watch" => WatchAsync(tree, args, cancellationToken),
                _ => throw new UsageException($"unknown command {args.Command}"),
            });
        },
        cancellationToken);

    private async Task PrintInfoAsync(SmbTree tree)
    {
        var info = tree.Session.Client.ConnectionInfo;
        await PrintAsync($"dialect:       SMB {info.Dialect.Version()}");
        await PrintAsync($"signing:       {info.SigningAlgorithm}");
        await PrintAsync($"cipher:        {info.Cipher?.ToString() ?? "none"}");
        await PrintAsync($"server caps:   {info.ServerCapabilities}");
        await PrintAsync($"max read:      {info.MaxReadSize}");
        await PrintAsync($"max write:     {info.MaxWriteSize}");
        await PrintAsync($"session flags: {tree.Session.Info.Flags}");
        await PrintAsync($"encrypted:     {tree.IsEncrypted}");
        await PrintAsync($"share type:    {tree.ShareType}");
        await PrintAsync($"share flags:   {tree.ShareFlags}");
    }

    private async Task ListAsync(SmbTree tree, string path, CancellationToken cancellationToken)
    {
        var entries = new List<DirectoryEntry>();
        await foreach (var entry in tree.ListAsync(path, cancellationToken: cancellationToken))
        {
            entries.Add(entry);
        }

        foreach (var entry in entries.OrderBy(entry => entry.FileName, StringComparer.OrdinalIgnoreCase))
        {
            await PrintAsync($"{(entry.IsDirectory ? 'd' : '-')} {entry.EndOfFile,14} {entry.FileName}");
        }
    }

    private async Task PrintMetadataAsync(SmbTree tree, string path, CancellationToken cancellationToken)
    {
        var metadata = await tree.GetMetadataAsync(path, cancellationToken);
        await PrintAsync($"type:        {(metadata.IsDirectory ? "directory" : "file")}");
        await PrintAsync($"size:        {metadata.Length}");
        await PrintAsync($"allocated:   {metadata.AllocationSize}");
        await PrintAsync($"attributes:  {metadata.Attributes}");
        await PrintAsync($"created:     {metadata.CreationTime}");
        await PrintAsync($"modified:    {metadata.LastWriteTime}");
        await PrintAsync($"accessed:    {metadata.LastAccessTime}");
    }

    private async Task PrintFileAsync(SmbTree tree, string path, CancellationToken cancellationToken)
    {
        await using var remote = await OpenAsync(tree, path, cancellationToken);
        await remote.CopyToAsync(Output, cancellationToken);
    }

    private async Task DownloadAsync(
        SmbTree tree, string path, string local, CancellationToken cancellationToken)
    {
        // First the remote file: when there is none, the local one stays as it is.
        await using var remote = await OpenAsync(tree, path, cancellationToken);
        await using var file = File.Create(local);
        await remote.CopyToAsync(file, cancellationToken);
        await PrintAsync($"{file.Length} bytes");
    }

    private async Task UploadAsync(SmbTree tree, string path, string local, CancellationToken cancellationToken)
    {
        await using var file = File.OpenRead(local);
        await using var remote = await tree.OpenStreamAsync(
            path, FileMode.Create, FileAccess.Write, FileShare.None, cancellationToken);
        await file.CopyToAsync(remote, cancellationToken);
        await PrintAsync($"{remote.Position} bytes");
    }

    private static Task<SmbFileStream> OpenAsync(SmbTree tree, string path, CancellationToken cancellationToken) =>
        tree.OpenStreamAsync(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, cancellationToken);

    private async Task WatchAsync(SmbTree tree, Arguments args, CancellationToken cancellationToken)
    {
        await using var watcher = await tree.WatchAsync(
            args.Path.Path, CompletionFilter.All, recursive: true, cancellationToken: cancellationToken);
        await Error.WriteLineAsync($"watching {Printable(args.Target)}, press Ctrl+C to stop");
        try
        {
            await foreach (var changes in watcher.ReadAllAsync(cancellationToken))
            {
                if (changes.Overflow)
                {
                    await PrintAsync("(too many changes: list the directory again)");
                }

                foreach (var change in changes.Changes)
                {
                    var action = change.Action switch
                    {
                        FileAction.Added => "added",
                        FileAction.Removed => "removed",
                        FileAction.Modified => "modified",
                        FileAction.RenamedOldName => "renamed from",
                        FileAction.RenamedNewName => "renamed to",
                        _ => "changed",
                    };
                    await PrintAsync($"{action,-13} {change.FileName}");
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // How it ends.
        }
    }

    private async Task PrintAsync(FormattableString line) =>
        await PrintAsync(line.ToString(CultureInfo.InvariantCulture));

    private async Task PrintAsync(string line) =>
        await Output.WriteAsync(Encoding.UTF8.GetBytes(Printable(line) + Environment.NewLine));

    /// <summary>The names and texts of the server must not steer the terminal.</summary>
    internal static string Printable(string text) => string.Create(text.Length, text, (result, text) =>
    {
        for (var index = 0; index < result.Length; index++)
        {
            result[index] = CharUnicodeInfo.GetUnicodeCategory(text[index])
                is UnicodeCategory.Control or UnicodeCategory.Format ? '?' : text[index];
        }
    });
}
