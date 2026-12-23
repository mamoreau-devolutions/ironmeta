using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Sftp;

namespace Devolutions.IronSsh.Cli;

/// <summary>A command failed, for a reason that the message tells.</summary>
internal sealed class ToolException(string message, Exception? innerException = null) : Exception(message, innerException);

/// <summary>The commands of <c>ironssh</c>.</summary>
internal sealed partial class Tool
{
    /// <summary>The exit code of errors of the tool, as that of OpenSSH: the others are those of the command.</summary>
    private const int Failure = 255;

    public required Stream Input { get; init; }

    public required Stream Output { get; init; }

    public required Stream ErrorOutput { get; init; }

    /// <summary>The terminal of the user, if there is one.</summary>
    public ITerminal? Terminal { get; init; }

    /// <summary>Reads an environment variable.</summary>
    public required Func<string, string?> Variable { get; init; }

    /// <summary>Runs a command line; returns the exit code.</summary>
    public async Task<int> RunAsync(IReadOnlyList<string> args, CancellationToken cancellationToken = default)
    {
        try
        {
            var arguments = Arguments.Parse(args);
            return arguments.Command switch
            {
                "exec" => await ExecuteAsync(arguments, cancellationToken),
                "shell" => await RunShellAsync(arguments, cancellationToken),
                "sftp" => await RunSftpAsync(arguments, cancellationToken),
                "forward" => await ForwardAsync(arguments, cancellationToken),
                "keyscan" => await PrintHostKeyAsync(arguments, cancellationToken),
                "proxy" => await RunProxyAsync(arguments, cancellationToken),
                _ => throw new UsageException($"unknown command {arguments.Command}"),
            };
        }
        catch (UsageException e)
        {
            await WriteErrorAsync(
                e.Message.Length == 0 ? Arguments.Usage : $"error: {Printable(e.Message)}\n\n{Arguments.Usage}");
            return e.Message.Length == 0 ? 0 : Failure;
        }
        catch (Exception e) when (e is ToolException or IOException or SocketException or UnauthorizedAccessException
            or SshCryptoException or WireFormatException or ArgumentException or NotSupportedException)
        {
            // The texts of the server must not steer the terminal.
            await ReportAsync($"error: {e.Message}");
            return Failure;
        }
    }

    // ---- Sessions ----

    private async Task<int> ExecuteAsync(Arguments args, CancellationToken cancellationToken)
    {
        if (args.Operands.Count == 0)
        {
            throw new UsageException("exec needs a command");
        }

        await using var client = await ConnectAsync(args, cancellationToken);
        using var forwardings = await StartForwardingsAsync(client, args, cancellationToken);
        return await RunSessionAsync(client, args, string.Join(' ', args.Operands), args.HasTerminal, cancellationToken);
    }

    private async Task<int> RunShellAsync(Arguments args, CancellationToken cancellationToken)
    {
        if (args.Operands.Count != 0)
        {
            throw new UsageException("shell takes no command: use exec");
        }

        await using var client = await ConnectAsync(args, cancellationToken);
        using var forwardings = await StartForwardingsAsync(client, args, cancellationToken);
        return await RunSessionAsync(client, args, null, args.HasTerminal || Terminal is not null, cancellationToken);
    }

    /// <summary>Runs a command, or a shell for null, until it ends.</summary>
    private async Task<int> RunSessionAsync(
        SshClient client, Arguments args, string? command, bool hasTerminal, CancellationToken cancellationToken)
    {
        using var channel = await client.OpenSessionAsync(cancellationToken);
        if (args.ForwardsAgent)
        {
            await channel.RequestAgentForwardingAsync(cancellationToken);
        }

        var size = Terminal?.Size ?? (80, 24);
        if (hasTerminal)
        {
            await channel.RequestTerminalAsync(
                new SshTerminal(Terminal?.Type ?? "xterm-256color", size.Columns, size.Rows), cancellationToken);
        }

        await (command is null
            ? channel.StartShellAsync(cancellationToken)
            : channel.ExecuteAsync(command, cancellationToken));

        using var ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        using var raw = hasTerminal ? Terminal?.EnterRawMode() : null;

        // Nobody waits for the input: a read of the standard input cannot be given up.
        _ = raw is null ? CopyInputAsync(channel) : CopyKeysAsync(channel, size, ending.Token);
        await Task.WhenAll(
            CopyAsync(channel.StandardOutput, Output, cancellationToken),
            CopyAsync(channel.StandardError, ErrorOutput, cancellationToken));
        var exit = await channel.WaitForExitAsync(cancellationToken);
        await ending.CancelAsync();
        if (exit.Signal is not null)
        {
            raw?.Dispose();
            await ReportAsync($"ended by the signal {exit.Signal} {exit.Message}".TrimEnd());
        }

        // A code above 255 would not survive on Unix, and must not look like a success.
        return exit.Status is { } status ? (int)Math.Min(status, Failure) : Failure;
    }

    private async Task CopyInputAsync(SshChannel channel)
    {
        try
        {
            await Task.Run(() => Input.CopyToAsync(channel.StandardInput));
            channel.EndInput();
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            // The command ended without reading it all.
        }
    }

    private async Task CopyKeysAsync(SshChannel channel, (uint Columns, uint Rows) size, CancellationToken cancellationToken)
    {
        try
        {
            var terminal = Terminal!;
            Task<byte[]>? reading = null;
            while (true)
            {
                reading ??= terminal.ReadKeysAsync(cancellationToken).AsTask();
                if (await Task.WhenAny(reading, Task.Delay(250, cancellationToken)) == reading)
                {
                    await channel.StandardInput.WriteAsync(await reading, cancellationToken);
                    reading = null;
                }

                cancellationToken.ThrowIfCancellationRequested();
                if (terminal.Size != size)
                {
                    size = terminal.Size;
                    channel.Resize(size.Columns, size.Rows);
                }
            }
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // The session ended.
        }
    }

    private static async Task CopyAsync(Stream source, Stream destination, CancellationToken cancellationToken)
    {
        await source.CopyToAsync(destination, cancellationToken);
        await destination.FlushAsync(cancellationToken);
    }

    // ---- Forwardings ----

    private async Task<int> ForwardAsync(Arguments args, CancellationToken cancellationToken)
    {
        if (args.LocalForwardings.Count + args.RemoteForwardings.Count + args.DynamicForwardings.Count == 0)
        {
            throw new UsageException("forward needs -L, -R or -D");
        }

        await using var client = await ConnectAsync(args, cancellationToken);
        using var forwardings = await StartForwardingsAsync(client, args, cancellationToken);
        throw await client.Closed.WaitAsync(cancellationToken) ?? new SshException(SshError.Closed, "the connection was closed");
    }

    private async Task<IDisposable> StartForwardingsAsync(
        SshClient client, Arguments args, CancellationToken cancellationToken)
    {
        if (args.ForwardsAgent)
        {
            client.ForwardAgent();
        }

        var forwardings = new Forwardings();
        try
        {
            foreach (var forwarding in args.LocalForwardings)
            {
                var local = client.ForwardLocal(
                    await ResolveAsync(forwarding, cancellationToken), forwarding.Host, forwarding.HostPort);
                forwardings.Add(local);
                await ReportAsync($"{local.LocalEndPoint} goes to {forwarding.Host}:{forwarding.HostPort}, from the server");
            }

            foreach (var forwarding in args.DynamicForwardings)
            {
                var dynamic = client.ForwardDynamic(await ResolveAsync(forwarding, cancellationToken));
                forwardings.Add(dynamic);
                await ReportAsync($"{dynamic.LocalEndPoint} is a SOCKS proxy, through the server");
            }

            foreach (var forwarding in args.RemoteForwardings)
            {
                var remote = await client.ForwardRemoteAsync(
                    forwarding.Address, forwarding.Port, forwarding.Host, forwarding.HostPort, cancellationToken);
                forwardings.Add(remote);
                await ReportAsync(
                    $"port {remote.RemotePort} of the server goes to {forwarding.Host}:{forwarding.HostPort}, from here");
            }

            return forwardings;
        }
        catch
        {
            forwardings.Dispose();
            throw;
        }
    }

    private static async Task<IPEndPoint> ResolveAsync(Arguments.Forwarding forwarding, CancellationToken cancellationToken)
    {
        var addresses = forwarding.Address == "*"
            ? [IPAddress.Any]
            : await ProcessUser.RunAsync(() => Dns.GetHostAddressesAsync(forwarding.Address, cancellationToken));
        return new IPEndPoint(addresses[0], forwarding.Port);
    }

    private sealed class Forwardings : List<IDisposable>, IDisposable
    {
        public void Dispose() => ForEach(forwarding => forwarding.Dispose());
    }

    // ---- SFTP ----

    private async Task<int> RunSftpAsync(Arguments args, CancellationToken cancellationToken)
    {
        var operands = args.Operands;
        var (minimum, maximum) = (operands.Count == 0 ? "" : operands[0]) switch
        {
            "ls" => (0, 1),
            "get" or "put" => (1, 2),
            "rm" or "mkdir" or "rmdir" => (1, 1),
            "mv" => (2, 2),
            "" => throw new UsageException("sftp needs a command"),
            var other => throw new UsageException($"unknown command sftp {other}"),
        };
        if (operands.Count - 1 < minimum || operands.Count - 1 > maximum)
        {
            throw new UsageException($"sftp {operands[0]}: wrong number of arguments");
        }

        await using var client = await ConnectAsync(args, cancellationToken);
        await using var sftp = await client.OpenSftpAsync(cancellationToken);
        switch (operands[0])
        {
            case "ls":
                await ListAsync(sftp, operands.ElementAtOrDefault(1) ?? ".", cancellationToken);
                break;
            case "get":
                await DownloadAsync(sftp, operands[1], operands.ElementAtOrDefault(2), cancellationToken);
                break;
            case "put":
                await UploadAsync(sftp, operands[1], operands.ElementAtOrDefault(2), cancellationToken);
                break;
            case "rm":
                await sftp.DeleteFileAsync(operands[1], cancellationToken);
                break;
            case "mkdir":
                await sftp.CreateDirectoryAsync(operands[1], cancellationToken);
                break;
            case "rmdir":
                await sftp.DeleteDirectoryAsync(operands[1], cancellationToken);
                break;
            default:
                await sftp.RenameAsync(operands[1], operands[2], cancellationToken: cancellationToken);
                break;
        }

        return 0;
    }

    private async Task ListAsync(SftpClient sftp, string path, CancellationToken cancellationToken)
    {
        foreach (var entry in (await sftp.ListDirectoryAsync(path, cancellationToken))
            .OrderBy(entry => entry.FileName, StringComparer.Ordinal))
        {
            var kind = entry.Attributes switch
            {
                { IsDirectory: true } => 'd',
                { IsSymbolicLink: true } => 'l',
                { IsRegularFile: true } => '-',
                _ => '?',
            };
            var time = entry.Attributes.Times is { } times
                ? DateTimeOffset.FromUnixTimeSeconds(times.Modified).ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)
                : "";
            await PrintAsync($"{kind} {entry.Attributes.Size,12} {time,16} {entry.DisplayName}");
        }
    }

    /// <summary>The file only takes its name once it is whole.</summary>
    private async Task DownloadAsync(SftpClient sftp, string remote, string? local, CancellationToken cancellationToken)
    {
        if (local == "-")
        {
            await sftp.DownloadAsync(remote, Output, null, cancellationToken);
            await Output.FlushAsync(cancellationToken);
            return;
        }

        var name = remote[(remote.LastIndexOf('/') + 1)..];
        local ??= name;
        if (Directory.Exists(local))
        {
            local = Path.Combine(local, name);
        }

        if (Path.GetFileName(local).Length == 0)
        {
            throw new ToolException($"{remote}: not the name of a file");
        }

        var partial = local + ".partial";
        await using var file = new FileStream(partial, FileMode.CreateNew, FileAccess.Write);
        try
        {
            await sftp.DownloadAsync(remote, file, null, cancellationToken);
            await file.DisposeAsync();
            File.Move(partial, local, overwrite: true);
        }
        catch
        {
            // Whatever the reason, or the file would stop the next download.
            await file.DisposeAsync();
            File.Delete(partial);
            throw;
        }
    }

    private async Task UploadAsync(SftpClient sftp, string local, string? remote, CancellationToken cancellationToken)
    {
        if (local == "-")
        {
            await sftp.UploadAsync(
                Input, remote ?? throw new UsageException("sftp put - needs a name"), null, cancellationToken);
            return;
        }

        await using var file = File.OpenRead(local);
        var name = Path.GetFileName(local);
        remote ??= name;
        if (await IsDirectoryAsync(sftp, remote, cancellationToken))
        {
            remote = $"{remote.TrimEnd('/')}/{name}";
        }

        await sftp.UploadAsync(file, remote, null, cancellationToken);
    }

    private static async Task<bool> IsDirectoryAsync(SftpClient sftp, string path, CancellationToken cancellationToken)
    {
        try
        {
            return (await sftp.GetAttributesAsync(path, cancellationToken)).IsDirectory;
        }
        catch (SshException e) when (e.SftpStatus == SftpStatus.NoSuchFile)
        {
            return false;
        }
    }

    // ---- Output ----

    private async Task PrintAsync(string line) => await Output.WriteAsync(Encoding.UTF8.GetBytes(Printable(line) + "\n"));

    private Task ReportAsync(string line) => WriteErrorAsync(Printable(line) + "\n");

    private async Task WriteErrorAsync(string text) =>
        await ErrorOutput.WriteAsync(Encoding.UTF8.GetBytes(text.ReplaceLineEndings("\n")));

    /// <summary>The text without what would steer the terminal, such as in a file name of the server.</summary>
    internal static string Printable(string text, bool keepsLines = false) => string.Create(text.Length, text, (result, text) =>
    {
        for (var i = 0; i < result.Length; i++)
        {
            var isKept = text[i] == '\t' || (keepsLines && text[i] == '\n');
            result[i] = isKept || CharUnicodeInfo.GetUnicodeCategory(text[i])
                is not (UnicodeCategory.Control or UnicodeCategory.Format) ? text[i] : '?';
        }
    });
}
