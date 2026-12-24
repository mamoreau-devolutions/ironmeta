using System.Buffers;
using System.Text;
using Devolutions.IronSsh.Sftp;

namespace Devolutions.IronSsh;

/// <summary>How to copy with the server's <c>scp</c>.</summary>
public sealed record ScpOptions
{
    /// <summary>The program on the server. It goes to the shell as it is: <c>sudo scp</c> works too.</summary>
    public string Program { get; init; } = "scp";

    /// <summary>Directories, with what is in them.</summary>
    public bool Recursive { get; init; }

    /// <summary>The files keep their times, and their permissions whatever the umask is.</summary>
    public bool Preserve { get; init; }

    internal string GetCommand(string direction, string path)
    {
        if (!SftpPath.IsUtf8(path))
        {
            throw ScpLink.Failed("the path is not UTF-8");
        }

        return $"{Program} {direction}{(Recursive ? " -r" : "")}{(Preserve ? " -p" : "")}"
            + $"{(path.StartsWith('-') ? " --" : "")} {ScpMessage.QuoteForShell(path)}";
    }
}

/// <summary>When a file was last changed and read, to the second.</summary>
public readonly record struct ScpTimes(DateTimeOffset Modified, DateTimeOffset Accessed);

/// <summary>Something that <see cref="ScpReceiver.ReadEntryAsync"/> gives.</summary>
public abstract record ScpEntry
{
    private ScpEntry()
    {
    }

    /// <summary>A file. Its contents wait for <see cref="ScpReceiver.CopyToAsync"/>.</summary>
    /// <param name="Name">Never empty, <c>.</c> or <c>..</c>, and without a slash. See <see cref="SftpPath"/>.</param>
    /// <param name="Mode">Its permissions.</param>
    /// <param name="Size">The length of its contents.</param>
    /// <param name="Times">With <see cref="ScpOptions.Preserve"/>.</param>
    public sealed record File(string Name, uint Mode, ulong Size, ScpTimes? Times) : ScpEntry;

    /// <summary>A directory. The entries up to its <see cref="EndDirectory"/> are in it.</summary>
    /// <param name="Name">As that of a file.</param>
    /// <param name="Mode">Its permissions.</param>
    /// <param name="Times">With <see cref="ScpOptions.Preserve"/>.</param>
    public sealed record Directory(string Name, uint Mode, ScpTimes? Times) : ScpEntry;

    /// <summary>The end of a directory.</summary>
    public sealed record EndDirectory : ScpEntry;
}

/// <summary>
/// Sends files to the server's <c>scp</c>, from any stream: <see cref="SshClient.UploadWithScpAsync"/> sends those of the local
/// disk. After an <see cref="SshException"/> of <see cref="SshError.Scp"/>, <see cref="IsUsable"/> tells whether the next file can
/// still be sent.
/// </summary>
public sealed class ScpSender : IDisposable
{
    private readonly ScpLink _link;

    private ScpSender(ScpLink link) => _link = link;

    public bool IsUsable => _link.IsUsable;

    /// <summary>Starts <c>scp -t</c> on the server. Dispose of it in the end.</summary>
    /// <param name="client">The connection.</param>
    /// <param name="path">
    /// Where things go: a directory, or the name of the file, or of the directory when there is none yet.
    /// </param>
    /// <param name="options">Null for the defaults.</param>
    /// <param name="cancellationToken">Ends the attempt.</param>
    public static async Task<ScpSender> StartAsync(
        SshClient client, string path, ScpOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        var link = await ScpLink.StartAsync(client, (options ?? new()).GetCommand("-t", path), cancellationToken).ConfigureAwait(false);
        try
        {
            await link.ReadAnswerAsync(cancellationToken).ConfigureAwait(false);
            return new ScpSender(link);
        }
        catch
        {
            link.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Sends a file of <paramref name="size"/> bytes. Its times need <see cref="ScpOptions.Preserve"/>. When
    /// <paramref name="contents"/> has less, or fails, the transfer cannot go on.
    /// </summary>
    public async Task SendFileAsync(
        string name, uint mode, long size, Stream contents, ScpTimes? times = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(contents);
        ArgumentOutOfRangeException.ThrowIfNegative(size);
        await SendTimesAsync(times, cancellationToken).ConfigureAwait(false);
        await _link.SendAsync(new ScpMessage.File(mode, (ulong)size, name), cancellationToken).ConfigureAwait(false);

        // Until the contents are out.
        _link.IsUsable = false;
        var buffer = ArrayPool<byte>.Shared.Rent(ScpLink.Chunk);
        try
        {
            for (var left = size; left > 0;)
            {
                var count = await contents.ReadAsync(buffer.AsMemory(0, (int)Math.Min(left, ScpLink.Chunk)), cancellationToken)
                    .ConfigureAwait(false);
                if (count == 0)
                {
                    throw ScpLink.Failed($"the file ends {left} bytes before its size");
                }

                await _link.WriteAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
                left -= count;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, true);
        }

        await _link.WriteAsync(ScpLink.Zero, cancellationToken).ConfigureAwait(false);
        _link.IsUsable = true;
        await _link.ReadAnswerAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// What follows goes into this directory, which is made when there is none. It needs <see cref="ScpOptions.Recursive"/>.
    /// </summary>
    public async Task EnterDirectoryAsync(
        string name, uint mode, ScpTimes? times = null, CancellationToken cancellationToken = default)
    {
        await SendTimesAsync(times, cancellationToken).ConfigureAwait(false);
        await _link.SendAsync(new ScpMessage.Directory(mode, name), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The end of the last directory entered.</summary>
    public Task LeaveDirectoryAsync(CancellationToken cancellationToken = default) =>
        _link.SendAsync(new ScpMessage.EndDirectory(), cancellationToken);

    /// <summary>Waits for the end of the server's <c>scp</c>. It fails when something was not written.</summary>
    public Task FinishAsync(CancellationToken cancellationToken = default) => _link.FinishAsync(cancellationToken);

    /// <summary>Ends the server's program, whatever it does.</summary>
    public void Dispose() => _link.Dispose();

    private Task SendTimesAsync(ScpTimes? times, CancellationToken cancellationToken)
    {
        return times is { } value
            ? _link.SendAsync(new ScpMessage.Times(Seconds(value.Modified), Seconds(value.Accessed)), cancellationToken)
            : Task.CompletedTask;

        static ulong Seconds(DateTimeOffset time) => (ulong)Math.Max(0, time.ToUnixTimeSeconds());
    }
}

/// <summary>
/// Receives files from the server's <c>scp</c>, into any stream: <see cref="SshClient.DownloadWithScpAsync"/> writes them to the
/// local disk.
/// </summary>
public sealed class ScpReceiver : IDisposable
{
    private readonly ScpLink _link;
    private int _depth;

    /// <summary>The size of a file whose contents were not asked for yet.</summary>
    private ulong? _contents;

    /// <summary>
    /// The server waits for an answer before it goes on. It does not after a complaint about a file it leaves out.
    /// </summary>
    private bool _isWaiting = true;

    private ScpReceiver(ScpLink link) => _link = link;

    /// <summary>
    /// Whether more can come after the last <see cref="SshError.Scp"/>: the server may only lack one file of many.
    /// </summary>
    public bool IsUsable => _link.IsUsable;

    internal bool HasExited => _link.HasExited;

    /// <summary>
    /// Starts <c>scp -f</c> on the server for a file, or for a directory with <see cref="ScpOptions.Recursive"/>. Dispose of it in
    /// the end.
    /// </summary>
    public static async Task<ScpReceiver> StartAsync(
        SshClient client, string path, ScpOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        return new ScpReceiver(await ScpLink.StartAsync(client, (options ?? new()).GetCommand("-f", path), cancellationToken)
            .ConfigureAwait(false));
    }

    /// <summary>
    /// The next file or directory, null at the end. The contents of a file that were not copied are dropped.
    /// </summary>
    public async Task<ScpEntry?> ReadEntryAsync(CancellationToken cancellationToken = default)
    {
        await CopyToAsync(Stream.Null, cancellationToken).ConfigureAwait(false);
        ScpTimes? times = null;
        if (_isWaiting)
        {
            _isWaiting = false;
            await _link.GoOnAsync(cancellationToken).ConfigureAwait(false);
        }

        while (true)
        {
            var first = await _link.ReadByteAsync(cancellationToken).ConfigureAwait(false);
            if (first < 0)
            {
                var error = await _link.GetEndAsync(cancellationToken).ConfigureAwait(false);
                return _depth == 0 && error is null ? null : throw error ?? ScpLink.Failed("the server's program ended");
            }

            if (first is 1 or 2)
            {
                throw await _link.ReadComplaintAsync((byte)first, cancellationToken).ConfigureAwait(false);
            }

            byte[] line = [(byte)first, .. await _link.ReadLineAsync(cancellationToken).ConfigureAwait(false)];
            switch (ScpMessage.Decode(line))
            {
                case ScpMessage.Times message:
                    times = ToTimes(message);
                    await _link.GoOnAsync(cancellationToken).ConfigureAwait(false);
                    continue;
                case ScpMessage.File file:
                    _contents = file.Size;
                    return new ScpEntry.File(file.Name, file.Mode, file.Size, times);
                case ScpMessage.Directory directory:
                    _depth++;
                    _isWaiting = true;
                    return new ScpEntry.Directory(directory.Name, directory.Mode, times);
                case ScpMessage.EndDirectory when _depth > 0:
                    _depth--;
                    _isWaiting = true;
                    return new ScpEntry.EndDirectory();
                default:
                    _link.IsUsable = false;
                    throw ScpLink.Failed($"the server sent something else than a file: {Encoding.UTF8.GetString(line).Trim()}");
            }
        }
    }

    /// <summary>
    /// Copies the contents of the file that <see cref="ReadEntryAsync"/> just gave. When the server could not read all of it,
    /// this fails after the copy, and the rest of it is not what the file has.
    /// </summary>
    public async Task CopyToAsync(Stream destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (_contents is not { } left)
        {
            return;
        }

        // Until the contents are in.
        _contents = null;
        _link.IsUsable = false;
        await _link.GoOnAsync(cancellationToken).ConfigureAwait(false);
        while (left > 0)
        {
            var data = await _link.ReadAsync(left, cancellationToken).ConfigureAwait(false);
            if (data.IsEmpty)
            {
                throw await _link.GetEndAsync(cancellationToken).ConfigureAwait(false)
                    ?? ScpLink.Failed("the server's program ended");
            }

            await destination.WriteAsync(data, cancellationToken).ConfigureAwait(false);
            left -= (uint)data.Length;
        }

        await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
        _link.IsUsable = true;
        _isWaiting = true;
        await _link.ReadAnswerAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Ends the server's program, whatever it does.</summary>
    public void Dispose() => _link.Dispose();

    private static ScpTimes? ToTimes(ScpMessage.Times times)
    {
        // A time that .NET cannot express is none.
        const ulong Last = 253_402_300_799;
        return times.Modified <= Last && times.Accessed <= Last
            ? new ScpTimes(
                DateTimeOffset.FromUnixTimeSeconds((long)times.Modified), DateTimeOffset.FromUnixTimeSeconds((long)times.Accessed))
            : null;
    }
}

/// <summary>The channel to the server's <c>scp</c>.</summary>
internal sealed class ScpLink : IDisposable
{
    /// <summary>The bytes of a file sent at once.</summary>
    public const int Chunk = 32 * 1024;

    /// <summary>No path is longer.</summary>
    private const int MaxLine = 64 * 1024;

    private const int MaxErrorOutput = 4096;

    public static readonly byte[] Zero = [0];

    private readonly SshChannel _channel;
    private readonly byte[] _buffer = new byte[Chunk];
    private readonly Task<string> _errorOutput;
    private Memory<byte> _input;

    private ScpLink(SshChannel channel)
    {
        _channel = channel;
        _errorOutput = ReadErrorOutputAsync(channel.StandardError);
    }

    /// <summary>The server's <c>scp</c> goes on after its last complaint.</summary>
    public bool IsUsable { get; set; } = true;

    /// <summary>The program was seen to end.</summary>
    public bool HasExited { get; private set; }

    public static SshException Failed(string message) => new(SshError.Scp, $"scp: {message}");

    public static async Task<ScpLink> StartAsync(SshClient client, string command, CancellationToken cancellationToken) =>
        new(await client.StartAsync(command, cancellationToken).ConfigureAwait(false));

    /// <summary>Input, up to a length; empty at its end. It lasts until the next call.</summary>
    public async ValueTask<ReadOnlyMemory<byte>> ReadAsync(ulong max, CancellationToken cancellationToken)
    {
        if (_input.IsEmpty)
        {
            _input = _buffer.AsMemory(
                0, await _channel.StandardOutput.ReadAsync(_buffer, cancellationToken).ConfigureAwait(false));
        }

        var data = _input[..(int)Math.Min(max, (ulong)_input.Length)];
        _input = _input[data.Length..];
        return data;
    }

    /// <summary>-1 at the end.</summary>
    public async ValueTask<int> ReadByteAsync(CancellationToken cancellationToken)
    {
        var data = await ReadAsync(1, cancellationToken).ConfigureAwait(false);
        return data.IsEmpty ? -1 : data.Span[0];
    }

    /// <summary>The rest of a line.</summary>
    public async Task<byte[]> ReadLineAsync(CancellationToken cancellationToken)
    {
        var line = new List<byte>();
        while (await ReadByteAsync(cancellationToken).ConfigureAwait(false) is >= 0 and not '\n' and var value)
        {
            if (line.Count == MaxLine)
            {
                IsUsable = false;
                throw Failed("the server sent a line without an end");
            }

            line.Add((byte)value);
        }

        return [.. line];
    }

    /// <summary>
    /// Waits for the program, whose output has ended. Null when it was content, otherwise the error: what it wrote about it.
    /// </summary>
    public async Task<SshException?> GetEndAsync(CancellationToken cancellationToken)
    {
        var exit = await _channel.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        var text = await _errorOutput.WaitAsync(cancellationToken).ConfigureAwait(false);
        HasExited = true;
        IsUsable = false;
        return exit is { Status: 0 or null, Signal: null } ? null
            : Failed(text.Length > 0 ? text
                : exit.Signal is null ? $"the server's program ended with status {exit.Status}"
                : $"the server's program ended with signal {exit.Signal}");
    }

    /// <summary>
    /// The error for a byte that starts no answer: 1 or 2, or what a login script writes.
    /// </summary>
    public async Task<SshException> ReadComplaintAsync(byte first, CancellationToken cancellationToken)
    {
        // After a 1, the other side goes on.
        IsUsable = first == 1;
        var line = await ReadLineAsync(cancellationToken).ConfigureAwait(false);
        if (first is not (1 or 2))
        {
            var text = Encoding.UTF8.GetString([first, .. line]).Trim();
            return Failed($"the server sent something else than an answer: {text}");
        }

        var message = Encoding.UTF8.GetString(line).Trim();
        return Failed(message.StartsWith("scp: ", StringComparison.Ordinal) ? message[5..] : message);
    }

    public async Task ReadAnswerAsync(CancellationToken cancellationToken)
    {
        var first = await ReadByteAsync(cancellationToken).ConfigureAwait(false);
        if (first < 0)
        {
            throw await GetEndAsync(cancellationToken).ConfigureAwait(false) ?? Failed("the server's program ended");
        }

        if (first > 0)
        {
            throw await ReadComplaintAsync((byte)first, cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        try
        {
            await _channel.StandardInput.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        }
        catch (SshException e) when (e.Error == SshError.ChannelClosed)
        {
            // The program has ended, and may have told why.
            IsUsable = false;
            while (true)
            {
                await ReadAnswerAsync(cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Tells a side that sends files to go on. If it has ended, what it sent until then is still to be read.
    /// </summary>
    public async Task GoOnAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _channel.StandardInput.WriteAsync(Zero, cancellationToken).ConfigureAwait(false);
        }
        catch (SshException e) when (e.Error == SshError.ChannelClosed)
        {
        }
    }

    public async Task SendAsync(ScpMessage message, CancellationToken cancellationToken)
    {
        byte[]? line;
        try
        {
            line = message.Encode();
        }
        catch (EncoderFallbackException)
        {
            line = null;
        }

        await WriteAsync(line ?? throw Failed("this name cannot be sent"), cancellationToken).ConfigureAwait(false);
        await ReadAnswerAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Ends the input, and waits for the end of the program.</summary>
    public async Task FinishAsync(CancellationToken cancellationToken)
    {
        _channel.EndInput();
        while (await ReadByteAsync(cancellationToken).ConfigureAwait(false) is >= 0 and var value)
        {
            if (value > 0)
            {
                throw await ReadComplaintAsync((byte)value, cancellationToken).ConfigureAwait(false);
            }
        }

        if (await GetEndAsync(cancellationToken).ConfigureAwait(false) is { } error)
        {
            throw error;
        }
    }

    public void Dispose() => _channel.Dispose();

    /// <summary>The start of the error output. All of it is read, so that the program can write it.</summary>
    private static async Task<string> ReadErrorOutputAsync(Stream stream)
    {
        var text = new MemoryStream();
        var buffer = new byte[1024];
        try
        {
            while (await stream.ReadAsync(buffer).ConfigureAwait(false) is > 0 and var count)
            {
                text.Write(buffer, 0, (int)Math.Min(count, MaxErrorOutput - text.Length));
            }
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
            // The connection has ended, or the transfer: that has its own error.
        }

        return Encoding.UTF8.GetString(text.GetBuffer(), 0, (int)text.Length).Trim();
    }
}
