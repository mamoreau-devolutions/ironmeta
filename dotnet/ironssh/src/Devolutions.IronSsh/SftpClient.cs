using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Sftp;

namespace Devolutions.IronSsh;

/// <summary>
/// An SFTP session (version 3). Its members can be used from several threads: the requests share the channel, and wait only for
/// their own answers. Disposing of it ends the session and the files open in it.
/// </summary>
/// <remarks>
/// Paths are those of the server, with <c>/</c>, relative to the directory of the user. Names that are not UTF-8 can be used as they
/// were listed; <see cref="SftpPath"/> tells how to show them. A failure is an
/// <see cref="SshException"/> of <see cref="SshError.Sftp"/>, with the <see cref="SshException.SftpStatus"/>.
/// </remarks>
public sealed class SftpClient : IDisposable, IAsyncDisposable
{
    /// <summary>The requests in flight for the contents of one file.</summary>
    internal const int Pipeline = 16;

    /// <summary>The length of each write, which every server takes.</summary>
    internal const int WriteLength = 32 * 1024;

    private readonly object _lock = new();
    private readonly Stream _stream;
    private readonly SftpPacketReader _reader;
    private readonly Dictionary<uint, TaskCompletionSource<SftpResponse>> _pending = [];
    private readonly Channel<byte[]> _packets = Channel.CreateUnbounded<byte[]>(
        new UnboundedChannelOptions { SingleReader = true });
    private uint _nextId;
    private SshException? _error;

    private SftpClient(Stream stream, SftpPacketReader reader, SftpHello hello)
    {
        (_stream, _reader, Version, Extensions) = (stream, reader, hello.Version, hello.Extensions);
        _ = Task.Run(ReadAsync);
        _ = Task.Run(WriteAsync);
    }

    /// <summary>The version of the server, 3 or more. The client speaks 3.</summary>
    public uint Version { get; }

    /// <summary>The extensions of the server, such as <c>posix-rename@openssh.com</c>, with their versions.</summary>
    public IReadOnlyList<(string Name, string Data)> Extensions { get; }

    /// <summary>
    /// Speaks SFTP over a stream whose other end does already, which the client owns from then on. For a session of an
    /// <see cref="SshClient"/>, use <see cref="SshClient.OpenSftpAsync"/>.
    /// </summary>
    public static async Task<SftpClient> ConnectAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        try
        {
            await stream.WriteAsync(SftpHello.Init.EncodePacket(SftpPacketType.Init), cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            var reader = new SftpPacketReader();
            var buffer = new byte[4096];
            byte[]? packet;
            while (!reader.TryRead(out packet))
            {
                var count = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (count == 0)
                {
                    throw Broken("the server ended the session before its version");
                }

                reader.Push(buffer.AsSpan(0, count));
            }

            var hello = SftpHello.DecodePacket(packet, SftpPacketType.Version);
            return hello.Version >= SftpProtocol.Version
                ? new SftpClient(stream, reader, hello)
                : throw Broken($"unsupported version {hello.Version}");
        }
        catch (Exception e)
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            if (e is WireFormatException)
            {
                throw Broken(e.Message, e);
            }

            throw;
        }
    }

    /// <summary>Whether the server has an extension, such as <see cref="SftpExtensions.PosixRename"/>.</summary>
    public bool HasExtension(string name) => Extensions.Any(extension => extension.Name == name);

    /// <summary>Ends the session. What waits on it fails.</summary>
    public void Dispose() => End(new SshException(SshError.ChannelClosed, "the SFTP session was closed by this side"));

    /// <inheritdoc cref="Dispose"/>
    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    // ---- Files ----

    /// <summary>Opens a file. Dispose of it in the end.</summary>
    public async Task<SftpClientFile> OpenAsync(
        string path, SftpOpenFlags flags, SftpAttributes? attributes = null, CancellationToken cancellationToken = default) =>
        new(this, await GetHandleAsync(new SftpRequest.Open(path, flags, attributes ?? SftpAttributes.None), cancellationToken)
            .ConfigureAwait(false));

    /// <summary>Copies a file of the server into a stream, from where the stream is.</summary>
    /// <param name="path">The file.</param>
    /// <param name="destination">Where the contents go.</param>
    /// <param name="progress">Gets the number of bytes copied so far.</param>
    /// <param name="cancellationToken">Stops the copy; what was written stays.</param>
    public async Task DownloadAsync(
        string path, Stream destination, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        using var file = await OpenAsync(path, SftpOpenFlags.Read, null, cancellationToken).ConfigureAwait(false);
        await file.CopyToAsync(destination, progress, cancellationToken).ConfigureAwait(false);
        await file.CloseAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Creates or replaces a file of the server with the rest of a stream.</summary>
    /// <param name="source">Where the contents come from.</param>
    /// <param name="path">The file.</param>
    /// <param name="progress">Gets the number of bytes that the server has.</param>
    /// <param name="cancellationToken">Stops the copy; the file then stays incomplete.</param>
    public async Task UploadAsync(
        Stream source, string path, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        const SftpOpenFlags Flags = SftpOpenFlags.Write | SftpOpenFlags.Create | SftpOpenFlags.Truncate;
        using var file = await OpenAsync(path, Flags, null, cancellationToken).ConfigureAwait(false);
        await file.CopyFromAsync(source, 0, progress, cancellationToken).ConfigureAwait(false);

        // Some servers only report a full disk here.
        await file.CloseAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads a whole file, into memory.</summary>
    public async Task<byte[]> ReadFileAsync(string path, CancellationToken cancellationToken = default)
    {
        using var contents = new MemoryStream();
        await DownloadAsync(path, contents, null, cancellationToken).ConfigureAwait(false);
        return contents.ToArray();
    }

    /// <summary>Creates or replaces a file.</summary>
    public async Task WriteFileAsync(string path, byte[] contents, CancellationToken cancellationToken = default)
    {
        using var source = new MemoryStream(contents, false);
        await UploadAsync(source, path, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes a file or a symbolic link.</summary>
    public Task DeleteFileAsync(string path, CancellationToken cancellationToken = default) =>
        DoAsync(new SftpRequest.Remove(path), cancellationToken);

    /// <summary>
    /// Copies part of a file to another on the server (<c>copy-data</c>), without sending it over the network. The files may be
    /// the same if the ranges do not overlap.
    /// </summary>
    /// <param name="from">The file to read.</param>
    /// <param name="fromOffset">Where to start reading.</param>
    /// <param name="length">How much, 0 for all that follows.</param>
    /// <param name="to">The file to write.</param>
    /// <param name="toOffset">Where to start writing.</param>
    /// <param name="cancellationToken">Gives up waiting.</param>
    public Task CopyDataAsync(
        SftpClientFile from,
        long fromOffset,
        long length,
        SftpClientFile to,
        long toOffset,
        CancellationToken cancellationToken = default) => DoAsync(
            new SftpExtendedRequest.CopyData(
                from.Handle, checked((ulong)fromOffset), checked((ulong)length), to.Handle, checked((ulong)toOffset)),
            cancellationToken);

    // ---- Directories and names ----

    /// <summary>
    /// The entries of a directory, without <c>.</c> and <c>..</c>. No name is empty or has a <c>/</c>; before using one
    /// on Windows, check that it has no <c>\</c> or <c>:</c> either, which are valid on other systems.
    /// </summary>
    public async Task<IReadOnlyList<SftpName>> ListDirectoryAsync(string path, CancellationToken cancellationToken = default)
    {
        using var directory = new SftpClientFile(
            this, await GetHandleAsync(new SftpRequest.Opendir(path), cancellationToken).ConfigureAwait(false));
        var entries = new List<SftpName>();
        while (true)
        {
            switch (await SendAsync(new SftpRequest.Readdir(directory.Handle), cancellationToken).ConfigureAwait(false))
            {
                case SftpResponse.Name { Entries: { Count: > 0 } names }:
                    foreach (var entry in names)
                    {
                        if (entry.FileName.Length == 0 || entry.FileName.Contains('/', StringComparison.Ordinal))
                        {
                            // A caller that joins it to a directory of its own would leave that directory, or be in it
                            // again.
                            throw Broken($"a directory entry named `{entry.DisplayName}`");
                        }

                        if (entry.FileName is not ("." or ".."))
                        {
                            entries.Add(entry);
                        }
                    }

                    break;
                // Some servers end with an answer without names.
                case SftpResponse.Status { Code: SftpStatus.Eof } or SftpResponse.Name:
                    await directory.CloseAsync(cancellationToken).ConfigureAwait(false);
                    return entries;
                case var other:
                    throw Unexpected(other);
            }
        }
    }

    public Task CreateDirectoryAsync(string path, CancellationToken cancellationToken = default) =>
        DoAsync(new SftpRequest.Mkdir(path, SftpAttributes.None), cancellationToken);

    /// <summary>Removes an empty directory.</summary>
    public Task DeleteDirectoryAsync(string path, CancellationToken cancellationToken = default) =>
        DoAsync(new SftpRequest.Rmdir(path), cancellationToken);

    /// <summary>
    /// Renames a file or directory. Without <paramref name="overwrite"/>, servers of this version refuse to replace one.
    /// </summary>
    /// <param name="from">The present name.</param>
    /// <param name="to">The new name.</param>
    /// <param name="overwrite">Replaces what has the name, which needs <see cref="SftpExtensions.PosixRename"/>.</param>
    /// <param name="cancellationToken">Gives up waiting.</param>
    public Task RenameAsync(string from, string to, bool overwrite = false, CancellationToken cancellationToken = default) =>
        overwrite
            ? DoAsync(new SftpExtendedRequest.PosixRename(from, to), cancellationToken)
            : DoAsync(new SftpRequest.Rename(from, to), cancellationToken);

    /// <summary>The attributes of a file, following symbolic links.</summary>
    public Task<SftpAttributes> GetAttributesAsync(string path, CancellationToken cancellationToken = default) =>
        GetAttributesAsync(new SftpRequest.Stat(path), cancellationToken);

    /// <summary>The attributes of a file, or of a symbolic link itself.</summary>
    public Task<SftpAttributes> GetLinkAttributesAsync(string path, CancellationToken cancellationToken = default) =>
        GetAttributesAsync(new SftpRequest.Lstat(path), cancellationToken);

    /// <summary>Changes the attributes that are not null.</summary>
    /// <param name="path">The file.</param>
    /// <param name="attributes">The new attributes.</param>
    /// <param name="followLink">
    /// Whether to change what a symbolic link leads to. Otherwise, it needs <see cref="SftpExtensions.Lsetstat"/>.
    /// </param>
    /// <param name="cancellationToken">Gives up waiting.</param>
    public Task SetAttributesAsync(
        string path, SftpAttributes attributes, bool followLink = true, CancellationToken cancellationToken = default) =>
        followLink
            ? DoAsync(new SftpRequest.Setstat(path, attributes), cancellationToken)
            : DoAsync(new SftpExtendedRequest.Lsetstat(path, attributes), cancellationToken);

    /// <summary>The absolute form of a path; that of <c>.</c> is the directory where the session starts.</summary>
    public Task<string> GetRealPathAsync(string path, CancellationToken cancellationToken = default) =>
        GetNameAsync(new SftpRequest.Realpath(path), cancellationToken);

    /// <summary>The target of a symbolic link.</summary>
    public Task<string> ReadLinkAsync(string path, CancellationToken cancellationToken = default) =>
        GetNameAsync(new SftpRequest.Readlink(path), cancellationToken);

    public Task CreateSymbolicLinkAsync(string link, string target, CancellationToken cancellationToken = default) =>
        DoAsync(new SftpRequest.Symlink(link, target), cancellationToken);

    /// <summary>Gives a file another name (<see cref="SftpExtensions.Hardlink"/>).</summary>
    public Task CreateHardLinkAsync(string existing, string link, CancellationToken cancellationToken = default) =>
        DoAsync(new SftpExtendedRequest.Hardlink(existing, link), cancellationToken);

    /// <summary>
    /// The absolute form of a path that may start with <c>~</c> or <c>~user</c> (<see cref="SftpExtensions.ExpandPath"/>).
    /// </summary>
    public Task<string> ExpandPathAsync(string path, CancellationToken cancellationToken = default) =>
        GetNameAsync(ToRequest(new SftpExtendedRequest.ExpandPath(path)), cancellationToken);

    /// <summary>The home directory of a user, or, if empty, of that of the session (<c>home-directory</c>).</summary>
    public Task<string> GetHomeDirectoryAsync(string user = "", CancellationToken cancellationToken = default) =>
        GetNameAsync(ToRequest(new SftpExtendedRequest.HomeDirectory(user)), cancellationToken);

    /// <summary>
    /// The space of the file system that holds a path (<see cref="SftpExtensions.Statvfs"/>).
    /// </summary>
    public async Task<SftpStatVfs> GetStatisticsAsync(string path, CancellationToken cancellationToken = default) => Decode(
        await GetReplyAsync(new SftpExtendedRequest.Statvfs(path), cancellationToken).ConfigureAwait(false), SftpStatVfs.Decode);

    /// <summary>The limits of the server (<see cref="SftpExtensions.Limits"/>).</summary>
    public async Task<SftpLimits> GetLimitsAsync(CancellationToken cancellationToken = default) => Decode(
        await GetReplyAsync(new SftpExtendedRequest.Limits(), cancellationToken).ConfigureAwait(false), SftpLimits.Decode);

    // ---- Requests ----

    internal async Task DoAsync(SftpRequest request, CancellationToken cancellationToken) =>
        ExpectOk(await SendAsync(request, cancellationToken).ConfigureAwait(false));

    internal async Task DoAsync(SftpExtendedRequest request, CancellationToken cancellationToken) =>
        await DoAsync(ToRequest(request), cancellationToken).ConfigureAwait(false);

    internal async Task<byte[]> GetReplyAsync(SftpExtendedRequest request, CancellationToken cancellationToken) =>
        await SendAsync(ToRequest(request), cancellationToken).ConfigureAwait(false) switch
        {
            SftpResponse.ExtendedReply reply => reply.Content,
            var other => throw Unexpected(other),
        };

    internal async Task<SftpAttributes> GetAttributesAsync(SftpRequest request, CancellationToken cancellationToken) =>
        await SendAsync(request, cancellationToken).ConfigureAwait(false) switch
        {
            SftpResponse.Attributes reply => reply.Value,
            var other => throw Unexpected(other),
        };

    private async Task<byte[]> GetHandleAsync(SftpRequest request, CancellationToken cancellationToken) =>
        await SendAsync(request, cancellationToken).ConfigureAwait(false) switch
        {
            SftpResponse.Handle reply => reply.Value,
            var other => throw Unexpected(other),
        };

    private async Task<string> GetNameAsync(SftpRequest request, CancellationToken cancellationToken) =>
        await SendAsync(request, cancellationToken).ConfigureAwait(false) switch
        {
            SftpResponse.Name { Entries: [var entry] } => entry.FileName,
            var other => throw Unexpected(other),
        };

    /// <summary>A server without the extension would only refuse it after a round trip.</summary>
    private SftpRequest.Extended ToRequest(SftpExtendedRequest request) => HasExtension(request.ExtensionName)
        ? request.ToRequest()
        : throw StatusError(SftpStatus.OpUnsupported, $"the server does not have {request.ExtensionName}");

    internal static T Decode<T>(byte[] reply, SpanReader<T> decode)
    {
        try
        {
            return decode(reply);
        }
        catch (WireFormatException e)
        {
            throw Broken(e.Message, e);
        }
    }

    internal delegate T SpanReader<T>(ReadOnlySpan<byte> data);

    internal static void ExpectOk(SftpResponse response)
    {
        if (response is not SftpResponse.Status { Code: SftpStatus.Ok })
        {
            throw Unexpected(response);
        }
    }

    /// <summary>The error for an answer: that of the server, or that of an answer which makes no sense.</summary>
    internal static SshException Unexpected(SftpResponse response) => response is SftpResponse.Status status
        ? StatusError(status.Code, status.Message.Length == 0 ? status.Code.GetDescription() : status.Message)
        : Broken($"unexpected answer {response.PacketType}");

    internal static SshException Broken(string message, Exception? innerException = null) =>
        new(SshError.Sftp, $"SFTP: {message}", innerException);

    private static SshException StatusError(SftpStatus status, string message) =>
        new(SshError.Sftp, $"SFTP: {message}", new SftpException(status, message));

    /// <summary>
    /// Queues a request, whose answer the task gives. Requests go out in the order of the calls, and servers answer the
    /// requests for one file as if they did them in that order.
    /// </summary>
    internal async Task<SftpResponse> SendAsync(SftpRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = Connection.CreateSource<SftpResponse>();
        lock (_lock)
        {
            if (_error is not null)
            {
                throw _error.Copy();
            }

            while (_pending.ContainsKey(_nextId))
            {
                _nextId++;
            }

            // Encoding fails for a name that is not valid Unicode: before anything waits for it.
            var packet = request.EncodePacket(_nextId);
            _pending.Add(_nextId++, result);
            _packets.Writer.TryWrite(packet);
        }

        // The cancellation competes for the same task: either the caller gets the answer, or the reader learns that no one does.
        using var registration = cancellationToken.UnsafeRegister(
            (state, token) => ((TaskCompletionSource<SftpResponse>)state!).TrySetCanceled(token), result);
        return await result.Task.ConfigureAwait(false);
    }

    /// <summary>Closes a handle, without waiting for the answer.</summary>
    internal void Abandon(byte[] handle)
    {
        lock (_lock)
        {
            if (_error is not null)
            {
                return;
            }
        }

        _ = SendAsync(new SftpRequest.Close(handle), CancellationToken.None).ContinueWith(
            static closed => _ = closed.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private async Task WriteAsync()
    {
        try
        {
            while (await _packets.Reader.WaitToReadAsync().ConfigureAwait(false))
            {
                while (_packets.Reader.TryRead(out var packet))
                {
                    await _stream.WriteAsync(packet).ConfigureAwait(false);
                }

                await _stream.FlushAsync().ConfigureAwait(false);
            }
        }
        catch (Exception e)
        {
            End(SshException.From(e));
        }

        await CloseStreamAsync().ConfigureAwait(false);
    }

    /// <summary>Closes the stream. Does not fail: no one waits for this, and the session is over all the same.</summary>
    private async Task CloseStreamAsync()
    {
        try
        {
            await _stream.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception)
        {
            // The calls failed with the reason of the end, if there was one.
        }
    }

    private async Task ReadAsync()
    {
        try
        {
            var buffer = new byte[64 * 1024];
            while (true)
            {
                while (_reader.TryRead(out var packet))
                {
                    HandleAnswer(packet);
                }

                var count = await _stream.ReadAsync(buffer).ConfigureAwait(false);
                if (count == 0)
                {
                    throw Broken("the server ended the session");
                }

                _reader.Push(buffer.AsSpan(0, count));
            }
        }
        catch (Exception e)
        {
            End(e is WireFormatException ? Broken(e.Message, e) : SshException.From(e));
        }
    }

    private void HandleAnswer(byte[] packet)
    {
        var (id, response) = SftpResponse.DecodePacket(packet);
        TaskCompletionSource<SftpResponse>? result;
        lock (_lock)
        {
            if (!_pending.Remove(id, out result))
            {
                throw Broken($"an answer to the unknown request {id}");
            }
        }

        if (!result.TrySetResult(response) && response is SftpResponse.Handle handle)
        {
            // The caller gave the opening up: no one else would close it.
            Abandon(handle.Value);
        }
    }

    private void End(SshException error)
    {
        lock (_lock)
        {
            if (_error is not null)
            {
                return;
            }

            _error = error;
            foreach (var result in _pending.Values)
            {
                result.TrySetException(error.Copy());
            }

            _pending.Clear();
        }

        // The writer closes the stream, which ends the reader; it may be stuck in a write itself.
        _packets.Writer.TryComplete();
        _ = Task.Run(CloseStreamAsync);
    }
}
