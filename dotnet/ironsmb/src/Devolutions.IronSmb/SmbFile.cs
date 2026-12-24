using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb;

/// <summary>
/// What a handle is bound to. A durable handle reclaimed on a new connection gets a new binding, which its file uses
/// from then on.
/// </summary>
/// <param name="Tree">The tree of the open.</param>
/// <param name="FileId">Its id there.</param>
/// <param name="Record">Oplock or lease state, for opens that hold one.</param>
/// <param name="Durable">What reopens it, when it is durable.</param>
internal sealed record Binding(SmbTree Tree, FileId FileId, OpenRecord? Record, DurableHandle? Durable)
{
    public Caching Caching => Record?.Caching ?? default;

    /// <summary>The durable handle with the caching the open holds now.</summary>
    public DurableHandle? DurableHandle => Durable is { } durable
        && durable.Options.Lease is not null
        && Caching is { IsLease: true } lease
            ? durable with
            {
                Options = durable.Options with { Lease = new LeaseRequest(lease.LeaseKey, lease.GrantedState) },
            }
            : Durable;
}

/// <summary>The state of an open, shared by its <see cref="SmbFile"/> and the tree that may reclaim it.</summary>
internal sealed class OpenHandle(Binding binding, bool isLent = false)
{
    private readonly object _lock = new();
    private readonly TaskCompletionSource _whenClosed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Binding _binding = binding;
    private bool _closed;

    /// <summary>
    /// Completed once whoever closes it, for which <see cref="TryClose"/> returned true, has the answer of the server.
    /// </summary>
    public Task WhenClosed => isLent ? Task.CompletedTask : _whenClosed.Task;

    public Binding Binding
    {
        get
        {
            lock (_lock)
            {
                return _binding;
            }
        }
    }

    public bool IsClosed
    {
        get
        {
            lock (_lock)
            {
                return _closed;
            }
        }
    }

    /// <summary>
    /// Returns false when it was closed before, or is lent: then someone else closes it on the server.
    /// </summary>
    public bool TryClose()
    {
        lock (_lock)
        {
            var open = !_closed && !isLent;
            _closed = true;
            return open;
        }
    }

    public void SetClosed() => _whenClosed.TrySetResult();

    /// <summary>Returns false when it is closed, or there is nothing to bind it to.</summary>
    public bool TryRebind(Binding binding)
    {
        lock (_lock)
        {
            if (_closed)
            {
                return false;
            }

            _binding = binding;
            return true;
        }
    }
}

/// <summary>
/// An open file, directory or named pipe. Safe to use from several threads. Close it with <see cref="CloseAsync"/> to
/// know that it worked, or dispose it.
/// </summary>
public sealed class SmbFile : IAsyncDisposable
{
    /// <summary>
    /// The most one request of a pipelined transfer carries: several of these in flight are as fast as larger ones, and
    /// take less memory.
    /// </summary>
    private const uint MaxChunk = 1024 * 1024;

    /// <summary>Requests in flight of a transfer.</summary>
    private const int PipelineDepth = 8;

    /// <summary>The most <see cref="ReadToEndAsync"/> reserves up front.</summary>
    private const int Preallocated = 64 << 20;

    /// <summary>Output buffer of QUERY_DIRECTORY and CHANGE_NOTIFY requests.</summary>
    private const uint ListingBuffer = 65536;

    /// <summary>Enough for a security descriptor, but those with the longest lists.</summary>
    private const uint SecurityBuffer = 65536;

    /// <summary>Two lists of at most 64 KiB, and two identifiers.</summary>
    private const uint LargestSecurity = 3 * 65536;

    private const int ResumeKeySize = 24;

    private readonly OpenHandle _handle;

    internal SmbFile(OpenHandle handle, SmbMetadata metadata)
    {
        _handle = handle;
        OpenMetadata = metadata;
    }

    /// <summary>Metadata returned when the file was opened.</summary>
    public SmbMetadata OpenMetadata { get; }

    /// <summary>
    /// The FileId of the open (a new one when the handle was reclaimed on a new connection).
    /// </summary>
    public FileId FileId => _handle.Binding.FileId;

    /// <summary>The tree of the open (a new one when the handle was reclaimed on a new connection).</summary>
    public SmbTree Tree => _handle.Binding.Tree;

    /// <summary>
    /// The oplock or lease the open holds now: what it was granted, lowered by the breaks since.
    /// </summary>
    public Caching Caching => _handle.Binding.Caching;

    /// <summary>
    /// What <see cref="SmbTree.ReconnectAsync"/> needs to reopen the file after its connection broke, when the server
    /// made the handle durable.
    /// </summary>
    public DurableHandle? DurableHandle => _handle.Binding.DurableHandle;

    private SmbClient Client => Tree.Session.Client;

    private bool IsPipe => Tree.ShareType == ShareType.Pipe;

    /// <summary>
    /// A stream over this file, which it then owns. A named pipe gives a stream that cannot seek.
    /// </summary>
    public SmbFileStream AsStream(FileAccess access = FileAccess.ReadWrite) => new(this, access, !IsPipe);

    /// <summary>
    /// Reads up to the length of <paramref name="buffer"/> at <paramref name="offset"/> in one request (at most the
    /// negotiated read size). Returns 0 at the end of the file.
    /// </summary>
    public async ValueTask<int> ReadAsync(
        ulong offset, Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        var data = await ReadBlockAsync(offset, (uint)buffer.Length, cancellationToken).ConfigureAwait(false);
        data.CopyTo(buffer);
        return data.Length;
    }

    /// <summary>
    /// Reads up to <paramref name="length"/> bytes at <paramref name="offset"/> in one request (at most the negotiated
    /// read size), without copying them. Returns nothing at the end of the file.
    /// </summary>
    public async Task<ReadOnlyMemory<byte>> ReadBlockAsync(
        ulong offset, uint length, CancellationToken cancellationToken = default)
    {
        var tree = Tree;
        length = Math.Min(length, tree.Session.Client.MaxReadSize);
        Response response;
        while (true)
        {
            try
            {
                response = await SendAsync(
                    id => new ReadRequest
                    {
                        Length = length,
                        Offset = offset,
                        FileId = id,
                        Flags = tree.CompressesData ? ReadFlags.RequestCompressed : ReadFlags.None,
                    },
                    cancellationToken).ConfigureAwait(false);
                break;
            }
            catch (SmbCreditsException e) when (e.Granted != 0 && e.Granted < e.Needed)
            {
                // The server took back the credits it costs.
                length = Math.Min(length, e.Granted * 65536);
            }
        }

        return response.Body switch
        {
            ReadResponse { Data: var data } => data.Length <= length
                ? data
                : throw new SmbProtocolException($"a READ of {length} bytes returned {data.Length}"),
            ErrorResponse when response.Header.Status == NtStatus.EndOfFile => default,
            _ => throw new SmbStatusException(Command.Read, response.Header.Status),
        };
    }

    /// <summary>Reads the file from <paramref name="offset"/> to its end.</summary>
    public async Task<byte[]> ReadToEndAsync(ulong offset = 0, CancellationToken cancellationToken = default)
    {
        // The size comes from the server: reserve what is likely, and grow beyond.
        var length = OpenMetadata.Length > offset ? OpenMetadata.Length - offset : 0;
        using var output = new MemoryStream((int)Math.Min(length, Preallocated));
        await CopyToAsync(output, offset, null, cancellationToken).ConfigureAwait(false);
        return output.TryGetBuffer(out var buffer) && buffer.Count == buffer.Array!.Length
            ? buffer.Array
            : output.ToArray();
    }

    /// <summary>
    /// Copies the file from <paramref name="offset"/> to its end into <paramref name="destination"/>, with several
    /// requests in flight.
    /// </summary>
    /// <param name="destination">Where to write.</param>
    /// <param name="offset">Where to start in this file.</param>
    /// <param name="progress">Told how many bytes were copied so far.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public async Task CopyToAsync(
        Stream destination,
        ulong offset = 0,
        IProgress<long>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        var size = IsPipe
            ? 0
            : (await GetMetadataAsync(cancellationToken).ConfigureAwait(false)).Length;
        long copied = 0;

        // Known size: read chunks concurrently, in order.
        while (offset < size)
        {
            var chunk = Math.Min(Client.MaxReadSize, MaxChunk);
            using var abort = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var window = new Queue<(uint Length, Task<ReadOnlyMemory<byte>> Data)>();
            var next = offset;
            try
            {
                while (true)
                {
                    while (window.Count < PipelineDepth && next < size)
                    {
                        var length = (uint)Math.Min(chunk, size - next);
                        window.Enqueue((length, ReadBlockAsync(next, length, abort.Token)));
                        next += length;
                    }

                    if (!window.TryPeek(out var first))
                    {
                        break;
                    }

                    var data = await first.Data.ConfigureAwait(false);
                    window.Dequeue();
                    if (data.IsEmpty)
                    {
                        // The file is shorter than it was.
                        return;
                    }

                    await destination.WriteAsync(data, cancellationToken).ConfigureAwait(false);
                    offset += (uint)data.Length;
                    copied += data.Length;
                    progress?.Report(copied);
                    if (data.Length < first.Length)
                    {
                        // The server gave less than asked for: go on from there.
                        break;
                    }
                }
            }
            finally
            {
                await AbortAsync(abort, window.Select(r => (Task)r.Data)).ConfigureAwait(false);
            }
        }

        // The file may have grown since the size was queried.
        while (true)
        {
            var data = await ReadBlockAsync(offset, MaxChunk, cancellationToken).ConfigureAwait(false);
            if (data.IsEmpty)
            {
                return;
            }

            await destination.WriteAsync(data, cancellationToken).ConfigureAwait(false);
            offset += (uint)data.Length;
            copied += data.Length;
            progress?.Report(copied);
        }
    }

    /// <summary>
    /// Writes all of <paramref name="data"/> at <paramref name="offset"/>, with several requests in flight.
    /// </summary>
    public async Task WriteAsync(
        ulong offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        var chunk = (int)Math.Min(Client.MaxWriteSize, MaxChunk);
        if (data.Length <= chunk)
        {
            await WriteChunkAsync(offset, data, cancellationToken).ConfigureAwait(false);
            return;
        }

        ThrowIfBeyondEnd(offset, data.Length);

        // What is written to a pipe comes out in the order it was sent.
        var depth = IsPipe ? 1 : PipelineDepth;
        using var abort = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var window = new Queue<Task>();
        try
        {
            for (var position = 0; position < data.Length; position += chunk)
            {
                if (window.Count == depth)
                {
                    await window.Dequeue().ConfigureAwait(false);
                }

                var piece = data.Slice(position, Math.Min(chunk, data.Length - position));
                window.Enqueue(WriteChunkAsync(offset + (uint)position, piece, abort.Token));
            }

            while (window.TryDequeue(out var write))
            {
                await write.ConfigureAwait(false);
            }
        }
        finally
        {
            await AbortAsync(abort, window).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Copies <paramref name="source"/> from its position to its end into this file, with several requests in flight.
    /// Returns the number of bytes copied. The file is not truncated.
    /// </summary>
    /// <param name="source">What to read.</param>
    /// <param name="offset">Where to start in this file.</param>
    /// <param name="progress">Told how many bytes the server wrote so far.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public async Task<long> CopyFromAsync(
        Stream source,
        ulong offset = 0,
        IProgress<long>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        var chunk = (int)Math.Min(Client.MaxWriteSize, MaxChunk);
        var depth = IsPipe ? 1 : PipelineDepth;
        using var abort = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var window = new Queue<(byte[] Buffer, int Length, Task Write)>();
        long read = 0;
        long written = 0;
        try
        {
            var ended = false;
            while (true)
            {
                byte[] buffer = [];
                if (window.Count == depth || (ended && window.Count != 0))
                {
                    var first = window.Peek();
                    await first.Write.ConfigureAwait(false);
                    window.Dequeue();
                    written += first.Length;
                    progress?.Report(written);
                    buffer = first.Buffer;
                }

                if (ended)
                {
                    if (window.Count == 0)
                    {
                        return written;
                    }

                    continue;
                }

                if (buffer.Length == 0)
                {
                    buffer = new byte[chunk];
                }

                var length = await source.ReadAtLeastAsync(buffer, chunk, false, cancellationToken)
                    .ConfigureAwait(false);
                ended = length < chunk;
                if (length != 0)
                {
                    ThrowIfBeyondEnd(offset, length);
                    window.Enqueue((
                        buffer, length, WriteChunkAsync(offset, buffer.AsMemory(0, length), abort.Token)));
                    offset += (uint)length;
                    read += length;
                }
            }
        }
        finally
        {
            await AbortAsync(abort, window.Select(w => w.Write)).ConfigureAwait(false);
        }
    }

    /// <summary>Flushes cached data to stable storage on the server.</summary>
    public async Task FlushAsync(CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(id => new FlushRequest { FileId = id }, cancellationToken)
            .ConfigureAwait(false);
        response.Check(Command.Flush);
    }

    /// <summary>
    /// Locks a byte range, waiting until no other open holds a conflicting lock ([MS-SMB2] 3.2.4.19). An exclusive lock
    /// keeps other opens from reading and writing the range; a shared lock lets every open read it and none write it.
    /// </summary>
    public Task LockAsync(
        ulong offset, ulong length, bool exclusive, CancellationToken cancellationToken = default) =>
        LockAsync([new LockElement(offset, length, LockKind(exclusive))], cancellationToken);

    /// <summary>
    /// Locks a byte range if no other open holds a conflicting lock; returns false if one does.
    /// </summary>
    public async Task<bool> TryLockAsync(
        ulong offset, ulong length, bool exclusive, CancellationToken cancellationToken = default)
    {
        try
        {
            await LockAsync(
                [new LockElement(offset, length, LockKind(exclusive) | LockFlags.FailImmediately)], cancellationToken)
                .ConfigureAwait(false);
            return true;
        }
        catch (SmbStatusException e) when (e.Status is NtStatus.LockNotGranted or NtStatus.FileLockConflict)
        {
            return false;
        }
    }

    /// <summary>Releases a range locked by this handle, given exactly as it was locked.</summary>
    public Task UnlockAsync(ulong offset, ulong length, CancellationToken cancellationToken = default) =>
        LockAsync([new LockElement(offset, length, LockFlags.Unlock)], cancellationToken);

    /// <summary>
    /// Sends one LOCK request with these elements: all unlocks, or locks that all have
    /// <see cref="LockFlags.FailImmediately"/> when there is more than one (the server takes all of them or none).
    /// </summary>
    public async Task LockAsync(IReadOnlyList<LockElement> locks, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(locks);
        var response = await SendAsync(id => new LockRequest { FileId = id, Locks = locks }, cancellationToken)
            .ConfigureAwait(false);
        response.Check(Command.Lock);
    }

    /// <summary>Sends a QUERY_INFO request and returns the output buffer.</summary>
    /// <param name="infoType">The kind of information.</param>
    /// <param name="informationClass">The class, of the kind.</param>
    /// <param name="maxOutput">The size of the output buffer.</param>
    /// <param name="additionalInformation">
    /// For <see cref="InfoType.Security"/>, the <c>SECURITY_INFORMATION</c> that tells which parts to return.
    /// </param>
    /// <param name="cancellationToken">Gives up.</param>
    public async Task<ReadOnlyMemory<byte>> QueryInfoAsync(
        InfoType infoType,
        byte informationClass,
        uint maxOutput,
        uint additionalInformation = 0,
        CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(
            id => new QueryInfoRequest
            {
                InfoType = infoType,
                FileInfoClass = informationClass,
                OutputBufferLength = maxOutput,
                AdditionalInformation = additionalInformation,
                FileId = id,
            },
            cancellationToken).ConfigureAwait(false);
        return response.Body is QueryInfoResponse { Buffer: var output }
            ? response.Within(maxOutput, output)
            : throw new SmbStatusException(Command.QueryInfo, response.Header.Status);
    }

    /// <summary>
    /// Sends a SET_INFO request. The parameters are those of <see cref="QueryInfoAsync"/>.
    /// </summary>
    public async Task SetInfoAsync(
        InfoType infoType,
        byte informationClass,
        ReadOnlyMemory<byte> buffer,
        uint additionalInformation = 0,
        CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(
            id => new SetInfoRequest
            {
                InfoType = infoType,
                FileInfoClass = informationClass,
                AdditionalInformation = additionalInformation,
                FileId = id,
                Buffer = buffer,
            },
            cancellationToken).ConfigureAwait(false);
        response.Check(Command.SetInfo);
    }

    /// <summary>Current attributes, times and size.</summary>
    public async Task<SmbMetadata> GetMetadataAsync(CancellationToken cancellationToken = default)
    {
        var output = await QueryInfoAsync(
            InfoType.File,
            (byte)FileInformationClass.NetworkOpen,
            FileNetworkOpenInformation.Size,
            0,
            cancellationToken).ConfigureAwait(false);
        var reader = new WireReader(output.Span);
        return new SmbMetadata(FileNetworkOpenInformation.Decode(ref reader));
    }

    /// <summary>
    /// Changes the times and attributes (needs <see cref="AccessMask.FileWriteAttributes"/>). What is null stays as it
    /// is.
    /// </summary>
    public Task SetMetadataAsync(
        DateTimeOffset? creationTime = null,
        DateTimeOffset? lastAccessTime = null,
        DateTimeOffset? lastWriteTime = null,
        FileAttributes? attributes = null,
        CancellationToken cancellationToken = default)
    {
        // Zero, for a time or the attributes, means no change ([MS-FSCC] 2.4.7).
        static FileTime Of(DateTimeOffset? time) => time is { } value ? FileTime.FromDateTimeOffset(value) : default;

        var writer = new WireWriter();
        new FileBasicInformation
        {
            CreationTime = Of(creationTime),
            LastAccessTime = Of(lastAccessTime),
            LastWriteTime = Of(lastWriteTime),
            FileAttributes = attributes switch
            {
                null => default,
                0 => FileAttributes.Normal,
                { } value => value,
            },
        }.Encode(writer);
        return SetInfoAsync(
            InfoType.File, (byte)FileInformationClass.Basic, writer.WrittenMemory, 0, cancellationToken);
    }

    /// <summary>
    /// The security descriptor, in its self-relative form ([MS-DTYP] 2.4.6): the owner, the group and the access
    /// control list, unless told otherwise. It needs <see cref="AccessMask.ReadControl"/>. On Windows,
    /// <c>System.Security.AccessControl.RawSecurityDescriptor</c> reads it.
    /// </summary>
    public async Task<ReadOnlyMemory<byte>> GetSecurityAsync(
        SecurityInformation parts = SecurityInformation.Owner | SecurityInformation.Group | SecurityInformation.Dacl,
        CancellationToken cancellationToken = default)
    {
        var size = Math.Min(SecurityBuffer, Client.MaxTransactSize);
        try
        {
            return await QueryInfoAsync(InfoType.Security, 0, size, (uint)parts, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (SmbStatusException e) when (e.Status == NtStatus.BufferTooSmall && size < Client.MaxTransactSize)
        {
            size = Math.Min(LargestSecurity, Client.MaxTransactSize);
            return await QueryInfoAsync(InfoType.Security, 0, size, (uint)parts, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Replaces parts of the security descriptor with those of <paramref name="descriptor"/>, which is self-relative.
    /// The access control list needs <see cref="AccessMask.WriteDac"/>; the owner and the group need
    /// <see cref="AccessMask.WriteOwner"/>.
    /// </summary>
    public Task SetSecurityAsync(
        SecurityInformation parts, ReadOnlyMemory<byte> descriptor, CancellationToken cancellationToken = default) =>
        SetInfoAsync(InfoType.Security, 0, descriptor, (uint)parts, cancellationToken);

    /// <summary>Truncates or extends the file.</summary>
    public Task SetLengthAsync(ulong length, CancellationToken cancellationToken = default)
    {
        var buffer = new byte[sizeof(ulong)];
        BinaryPrimitives.WriteUInt64LittleEndian(buffer, length);
        return SetInfoAsync(InfoType.File, (byte)FileInformationClass.EndOfFile, buffer, 0, cancellationToken);
    }

    /// <summary>
    /// Marks the file for deletion when the last handle closes (needs <see cref="AccessMask.Delete"/>).
    /// </summary>
    public Task SetDeleteOnCloseAsync(bool delete, CancellationToken cancellationToken = default) => SetInfoAsync(
        InfoType.File,
        (byte)FileInformationClass.Disposition,
        new[] { (byte)(delete ? 1 : 0) },
        0,
        cancellationToken);

    /// <summary>Sends a control code (FSCTL) and returns its output.</summary>
    public async Task<ReadOnlyMemory<byte>> ControlAsync(
        ControlCode code, ReadOnlyMemory<byte> input, uint maxOutput, CancellationToken cancellationToken = default)
    {
        var response = await SendControlAsync(code, input, maxOutput, cancellationToken).ConfigureAwait(false);
        return response.Within(maxOutput, response.Expect<IoctlResponse>(Command.Ioctl).Output);
    }

    /// <summary>
    /// Writes <paramref name="input"/> to a named pipe and reads the reply, in one round trip
    /// (FSCTL_PIPE_TRANSCEIVE). When the reply is longer than <paramref name="maxOutput"/>, reading the pipe gives the
    /// rest.
    /// </summary>
    public Task<ReadOnlyMemory<byte>> TransceiveAsync(
        ReadOnlyMemory<byte> input, uint maxOutput, CancellationToken cancellationToken = default) =>
        ControlAsync(ControlCode.PipeTransceive, input, maxOutput, cancellationToken);

    /// <summary>
    /// Waits for changes in this directory (and its subdirectories when <paramref name="recursive"/>) that match
    /// <paramref name="filter"/> ([MS-SMB2] 3.2.4.21). The server keeps collecting changes between calls on the same
    /// handle, so calling it again right away misses nothing.
    /// </summary>
    public Task<DirectoryChanges> WaitForChangesAsync(
        CompletionFilter filter, bool recursive, CancellationToken cancellationToken = default) =>
        WaitForChangesAsync(filter, recursive, null, cancellationToken);

    /// <param name="filter">Which changes.</param>
    /// <param name="recursive">Those in subdirectories too.</param>
    /// <param name="accepted">Completes when the server says that it has no change yet.</param>
    /// <param name="cancellationToken">Gives up.</param>
    internal async Task<DirectoryChanges> WaitForChangesAsync(
        CompletionFilter filter, bool recursive, TaskCompletionSource? accepted, CancellationToken cancellationToken)
    {
        var maxOutput = Math.Min(ListingBuffer, Client.MaxTransactSize);
        var response = await SendAsync(
            id => new ChangeNotifyRequest
            {
                Flags = recursive ? ChangeNotifyFlags.WatchTree : ChangeNotifyFlags.None,
                OutputBufferLength = maxOutput,
                FileId = id,
                CompletionFilter = filter,
            },
            cancellationToken,
            accepted).ConfigureAwait(false);
        return (response.Header.Status, response.Body) switch
        {
            (NtStatus.NotifyEnumDir, _) => new DirectoryChanges([], true),
            (NtStatus.Success, ChangeNotifyResponse { Buffer: var output }) =>
                new DirectoryChanges(
                    FileNotifyInformation.DecodeList(response.Within(maxOutput, output).Span), false),
            var (status, _) => throw new SmbStatusException(Command.ChangeNotify, status),
        };
    }

    /// <summary>
    /// Lists the entries of an open directory that match <paramref name="pattern"/>, <c>.</c> and <c>..</c> included.
    /// </summary>
    public async IAsyncEnumerable<DirectoryEntry> ListAsync(
        string pattern = "*", [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        const FileInformationClass Class = FileInformationClass.IdBothDirectory;
        var maxOutput = Math.Min(ListingBuffer, Client.MaxTransactSize);
        var flags = QueryDirectoryFlags.RestartScans;
        while (true)
        {
            var restart = flags;
            var response = await SendAsync(
                id => new QueryDirectoryRequest
                {
                    FileInformationClass = Class,
                    Flags = restart,
                    FileId = id,
                    OutputBufferLength = maxOutput,
                    Pattern = pattern,
                },
                cancellationToken).ConfigureAwait(false);
            switch (response.Body)
            {
                case QueryDirectoryResponse { Buffer: var output }:
                    if (output.IsEmpty)
                    {
                        yield break;
                    }

                    foreach (var entry in DirectoryEntry.DecodeList(
                        Class, response.Within(maxOutput, output).Span))
                    {
                        yield return entry;
                    }

                    break;
                case ErrorResponse when response.Header.Status is NtStatus.NoMoreFiles or NtStatus.NoSuchFile:
                    yield break;
                default:
                    throw new SmbStatusException(Command.QueryDirectory, response.Header.Status);
            }

            flags = QueryDirectoryFlags.None;
        }
    }

    /// <summary>
    /// Closes the handle. When it is closed already, waits until the server knows, and does not say how that went.
    /// </summary>
    /// <param name="cancellationToken">Stops waiting; the server closes the handle all the same.</param>
    public Task CloseAsync(CancellationToken cancellationToken = default) =>
        (_handle.TryClose() ? CloseHandleAsync().Observed() : _handle.WhenClosed).WaitAsync(cancellationToken);

    /// <summary>Closes the handle, unless its connection is lost.</summary>
    public async ValueTask DisposeAsync()
    {
        try
        {
            await CloseAsync().WaitAsync(SmbSession.DisposeTimeout).ConfigureAwait(false);
        }
        catch (Exception e) when (SmbSession.IsConnectionFailure(e))
        {
            // The handle goes with the connection.
        }
    }

    /// <summary>What names this open in a copy on the server ([MS-SMB2] 2.2.32.3).</summary>
    internal async Task<ReadOnlyMemory<byte>> GetResumeKeyAsync(CancellationToken cancellationToken)
    {
        var key = await ControlAsync(
            ControlCode.SrvRequestResumeKey, ReadOnlyMemory<byte>.Empty, 32, cancellationToken).ConfigureAwait(false);
        return key.Length < ResumeKeySize ? throw new SmbProtocolException("short resume key") : key[..ResumeKeySize];
    }

    /// <summary>
    /// Copies all of <paramref name="source"/>, a file of the same share, on the server ([MS-SMB2] 3.2.4.20.2).
    /// </summary>
    internal async Task CopyFromServerAsync(
        SmbFile source, ReadOnlyMemory<byte> key, IProgress<long>? progress, CancellationToken cancellationToken)
    {
        const int ChunkSize = 24;
        const int ResponseSize = 12;

        // The limits of Windows servers: 16 chunks of 1 MiB. One with others says which when it is asked for too much.
        (uint Chunks, uint Chunk, uint Total) limits = (16, MaxChunk, 16 * MaxChunk);
        var size = (await source.GetMetadataAsync(cancellationToken).ConfigureAwait(false)).Length;
        ulong copied = 0;
        while (copied < size)
        {
            // SRV_COPYCHUNK_COPY ([MS-SMB2] 2.2.31.1).
            var part = Math.Min(size - copied, limits.Total);
            var count = (int)Math.Min(limits.Chunks, ((part - 1) / limits.Chunk) + 1);
            var writer = new WireWriter(ResumeKeySize + 8 + (count * ChunkSize));
            writer.WriteBytes(key.Span);
            writer.WriteUInt32LittleEndian((uint)count);
            writer.WriteUInt32LittleEndian(0);
            ulong asked = 0;
            for (var i = 0; i < count; i++)
            {
                var length = (uint)Math.Min(limits.Chunk, part - asked);
                writer.WriteUInt64LittleEndian(copied + asked);
                writer.WriteUInt64LittleEndian(copied + asked);
                writer.WriteUInt32LittleEndian(length);
                writer.WriteUInt32LittleEndian(0);
                asked += length;
            }

            var response = await SendControlAsync(
                ControlCode.SrvCopyChunk, writer.WrittenMemory, ResponseSize, cancellationToken)
                .ConfigureAwait(false);

            // [MS-SMB2] 3.2.5.14.3: SRV_COPYCHUNK_RESPONSE has the limits then.
            if (response is
                { Header.Status: NtStatus.InvalidParameter, Body: IoctlResponse { Output.Length: ResponseSize } refused })
            {
                var known = limits;
                limits = (
                    Math.Min(known.Chunks, BinaryPrimitives.ReadUInt32LittleEndian(refused.Output.Span)),
                    Math.Min(known.Chunk, BinaryPrimitives.ReadUInt32LittleEndian(refused.Output.Span[4..])),
                    Math.Min(known.Total, BinaryPrimitives.ReadUInt32LittleEndian(refused.Output.Span[8..])));
                if (limits != known && limits is { Chunks: > 0, Chunk: > 0, Total: > 0 })
                {
                    continue;
                }
            }

            var output = response.Within(ResponseSize, response.Expect<IoctlResponse>(Command.Ioctl).Output);
            if (output.Length < ResponseSize)
            {
                throw new SmbProtocolException("short copy response");
            }

            var written = BinaryPrimitives.ReadUInt32LittleEndian(output.Span[8..]);
            if (written != asked)
            {
                throw new SmbProtocolException($"a server-side copy of {asked} bytes wrote {written}");
            }

            copied += asked;
            progress?.Report((long)copied);
        }
    }

    private Task<Response> SendControlAsync(
        ControlCode code, ReadOnlyMemory<byte> input, uint maxOutput, CancellationToken cancellationToken) => SendAsync(
            id => new IoctlRequest
            {
                ControlCode = code,
                FileId = id,
                Input = input,
                MaxOutputResponse = maxOutput,
                Flags = IoctlFlags.IsFsctl,
            },
            cancellationToken);

    private static LockFlags LockKind(bool exclusive) =>
        exclusive ? LockFlags.ExclusiveLock : LockFlags.SharedLock;

    private static void ThrowIfBeyondEnd(ulong offset, int length)
    {
        if (ulong.MaxValue - offset < (uint)length)
        {
            throw new ArgumentException("the data would end beyond the largest offset", nameof(offset));
        }
    }

    /// <summary>
    /// Cancels the requests a failed transfer leaves, and waits for them: their buffers go back to the caller.
    /// </summary>
    private static async Task AbortAsync(CancellationTokenSource abort, IEnumerable<Task> requests)
    {
        var left = requests.ToArray();
        if (left.Length == 0)
        {
            return;
        }

        await abort.CancelAsync().ConfigureAwait(false);
        await Task.WhenAll(left).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    private async Task WriteChunkAsync(ulong offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        var most = data.Length;
        do
        {
            var piece = data[..Math.Min(data.Length, most)];
            Response response;
            try
            {
                response = await SendAsync(
                    id => new WriteRequest { Offset = offset, FileId = id, Data = piece }, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (SmbCreditsException e) when (e.Granted != 0 && e.Granted < e.Needed)
            {
                // The server took back the credits it costs.
                most = (int)Math.Min(e.Granted * 65536, (uint)piece.Length);
                continue;
            }

            var count = response.Expect<WriteResponse>(Command.Write).Count;
            if (count > piece.Length)
            {
                throw new SmbProtocolException($"a WRITE of {piece.Length} bytes wrote {count}");
            }

            if (count == 0 && !data.IsEmpty)
            {
                throw new SmbProtocolException("the server wrote zero bytes");
            }

            data = data[(int)count..];
            offset = unchecked(offset + count);
        }
        while (!data.IsEmpty);
    }

    /// <summary>
    /// Sends a request on the open. When the last connection of a durable handle is lost, the tree reclaims its durable
    /// handles on a new connection (<see cref="SmbTree.RecoverAsync"/>) and the request goes again, except a LOCK,
    /// which may have been granted: its error is returned once the handle is back.
    /// </summary>
    private async Task<Response> SendAsync(
        Func<FileId, RequestBody> make, CancellationToken cancellationToken, TaskCompletionSource? accepted = null)
    {
        ObjectDisposedException.ThrowIf(_handle.IsClosed, this);
        var binding = _handle.Binding;
        var body = make(binding.FileId);
        try
        {
            return await binding.Tree.SendAsync(
                body, waits: Waits(body), accepted: accepted, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }
        catch (SmbConnectionClosedException) when (binding.Durable is not null
            && !_handle.IsClosed
            && binding.Tree.Session is { ChannelCount: 0, Client.CanReconnect: true })
        {
            await binding.Tree.RecoverAsync(cancellationToken).ConfigureAwait(false);
            if (body is LockRequest)
            {
                throw;
            }
        }

        binding = _handle.Binding;
        body = make(binding.FileId);
        return await binding.Tree.SendAsync(
            body, waits: Waits(body), accepted: accepted, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Whether a request may take as long as others please: the other end of the pipe, or whoever holds the range or
    /// changes the directory.
    /// </summary>
    private bool Waits(RequestBody body) => IsPipe || body is ChangeNotifyRequest || (body is LockRequest request
        && request.Locks.Any(range => (range.Flags & (LockFlags.FailImmediately | LockFlags.Unlock)) == 0));

    private async Task CloseHandleAsync()
    {
        var binding = _handle.Binding;
        try
        {
            var response = await binding.Tree.SendAsync(new CloseRequest { FileId = binding.FileId })
                .ConfigureAwait(false);
            response.Check(Command.Close);
        }
        finally
        {
            binding.Tree.Unregister(_handle);
            _handle.SetClosed();
        }
    }
}
