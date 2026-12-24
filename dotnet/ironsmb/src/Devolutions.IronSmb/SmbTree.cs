using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb;

/// <summary>
/// A connected share, and its operations by path (relative to the share; <c>/</c> and <c>\</c> are accepted). Safe to
/// use from several threads. Disposing it disconnects the share, which closes its files.
/// </summary>
public sealed class SmbTree : IAsyncDisposable
{
    /// <summary>
    /// How long <see cref="RecoverAsync"/> tries to reclaim a handle the server still holds for its lost connection.
    /// </summary>
    private static readonly TimeSpan ReclaimPatience = TimeSpan.FromSeconds(10);

    private readonly TreeConnectResponse _response;
    private readonly bool _encrypt;

    /// <summary>WRITE requests are compressed and READ responses asked to be.</summary>
    private readonly bool _compress;

    /// <summary>Protects the fields below.</summary>
    private readonly object _lock = new();

    /// <summary>
    /// Leases held on directories of the share, by path: the parent lease key of opens below them.
    /// </summary>
    private readonly Dictionary<string, (Guid Key, OpenRecord Open)> _directoryLeases =
        new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The durable handles opened on the tree, which <see cref="RecoverAsync"/> reclaims.</summary>
    private readonly HashSet<OpenHandle> _durableOpens = [];

    /// <summary>The recovery that replaces this tree after its connection was lost.</summary>
    private Task<SmbTree>? _recovery;
    private int _disconnected;

    internal SmbTree(SmbSession session, uint treeId, bool encrypt, TreeConnectResponse response, string path)
    {
        Session = session;
        TreeId = treeId;
        Path = path;
        _encrypt = encrypt;
        _response = response;

        // [MS-SMB2] 3.2.5.5: TreeConnect.CompressData, or the application's CompressWrite / CompressRead.
        var info = session.Client.ConnectionInfo;
        _compress = info.Compression is not null
            && response.ShareType == ShareType.Disk
            && (info.CompressData || (response.ShareFlags & ShareFlags.CompressData) != 0);
    }

    /// <summary>A file of this tree that someone else opened, and closes, like the tree.</summary>
    internal static SmbFile Borrow(SmbSession session, LentOpen open)
    {
        var tree = new SmbTree(session, open.TreeId, open.IsEncrypted, open.Tree, open.Share) { _disconnected = 1 };
        var binding = new Binding(tree, open.Created.FileId, null, null);
        return new SmbFile(new OpenHandle(binding, true), new SmbMetadata(open.Created));
    }

    public SmbSession Session { get; }

    public uint TreeId { get; }

    /// <summary><c>\\server\share</c>.</summary>
    public string Path { get; }

    public ShareType ShareType => _response.ShareType;

    public ShareFlags ShareFlags => _response.ShareFlags;

    public ShareCapabilities ShareCapabilities => _response.Capabilities;

    public AccessMask MaximalAccess => _response.MaximalAccess;

    /// <summary>
    /// Whether this is a continuously available share, whose opens can be persistent
    /// (<see cref="SmbOpenOptions.Persistent"/>).
    /// </summary>
    public bool IsContinuouslyAvailable => (ShareCapabilities & ShareCapabilities.ContinuousAvailability) != 0;

    /// <summary>
    /// Whether this is a DFS share: paths are sent as <c>server\share\path</c> ([MS-SMB2] 3.2.4.3), and the server
    /// answers
    /// <c>STATUS_PATH_NOT_COVERED</c> for paths under a DFS link (see <see cref="DfsResolver"/>).
    /// </summary>
    public bool IsDfs => (ShareCapabilities & ShareCapabilities.Dfs) != 0;

    /// <summary>Whether messages on this share are encrypted (by the share or the session).</summary>
    public bool IsEncrypted => _encrypt || Session.IsEncrypted;

    /// <summary>
    /// Whether this tree compresses WRITE requests and asks for compressed READ responses: compression was negotiated,
    /// and the share asks for it or <see cref="SmbClientOptions.CompressData"/> is set.
    /// </summary>
    public bool CompressesData => _compress;

    /// <summary>Opens a file, a directory, or a named pipe of <c>IPC$</c>.</summary>
    public async Task<SmbFile> OpenAsync(
        string path, SmbOpenOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var name = UncPath.NormalizeSharePath(path);
        var info = Session.Client.ConnectionInfo;
        var (level, contexts) = MakeCachingRequest(
            options.Lease, options.Oplock, options.ParentLeaseKey ?? FindParentLease(name));
        Guid? createGuid = null;
        if (options.Durable || options.Persistent)
        {
            if (info.Dialect.IsSmb3())
            {
                createGuid = Guid.NewGuid();
                contexts.Add(new CreateContext(CreateContext.DurableHandleRequestV2, new DurableRequestV2
                {
                    CreateGuid = createGuid.Value,
                    Persistent = options.Persistent && info.SupportsPersistentHandles && IsContinuouslyAvailable,
                }.Encode()));
            }
            else
            {
                contexts.Add(new CreateContext(CreateContext.DurableHandleRequest, DurableHandleV1.EncodeRequest()));
            }
        }

        var breaks = Session.Client.Connection.Breaks.Position;
        var body = await CreateAsync(name, options, level, contexts, cancellationToken).ConfigureAwait(false);
        var durable = GrantedDurability(body) is var (timeout, persistent)
            ? new DurableHandle(name, options, body.FileId, createGuid, timeout, persistent)
            : null;
        return MakeFile(FinishOpen(name, body, durable, breaks), body);
    }

    /// <summary>Opens a file as a .NET stream.</summary>
    public async Task<SmbFileStream> OpenStreamAsync(
        string path,
        FileMode mode,
        FileAccess access,
        FileShare share = FileShare.Read,
        CancellationToken cancellationToken = default)
    {
        var file = await OpenAsync(path, SmbOpenOptions.Create(mode, access, share), cancellationToken)
            .ConfigureAwait(false);
        var stream = file.AsStream(access);
        if (mode == FileMode.Append)
        {
            stream.Seek(0, SeekOrigin.End);
        }

        return stream;
    }

    /// <summary>
    /// Reopens a durable handle after its connection was lost ([MS-SMB2] 3.2.4.4), on this tree: a tree of the same
    /// share, on a session of the same user. The file keeps its oplock or lease, and what was written through it.
    /// </summary>
    public async Task<SmbFile> ReconnectAsync(DurableHandle handle, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(handle);
        var (binding, body) = await ReopenAsync(handle, cancellationToken).ConfigureAwait(false);
        return MakeFile(binding, body);
    }

    /// <summary>
    /// Replaces a tree whose connection was lost ([MS-SMB2] 3.2.4.4, 3.2.7.1): connects again to the same server with
    /// the same options (and so the same <c>ClientGuid</c>), sets up a session with the same credential, connects the
    /// share, and reclaims there every durable handle still open on this tree. Their files carry on with the new tree;
    /// a handle the server no longer has stays lost (its requests fail). Files call it on their own when a request
    /// fails with their connection; concurrent calls share one reconnection. Needs
    /// <see cref="SmbClient.CanReconnect"/>. Returns the tree itself while its session still has a connection: a new
    /// session would end that one.
    /// </summary>
    /// <param name="cancellationToken">Stops waiting. The recovery goes on.</param>
    public async Task<SmbTree> RecoverAsync(CancellationToken cancellationToken = default)
    {
        var tree = this;
        while (tree.Session.ChannelCount == 0)
        {
            Task<SmbTree> recovery;
            lock (tree._lock)
            {
                // One that failed is tried again.
                if (tree._recovery is null || tree._recovery.IsFaulted || tree._recovery.IsCanceled)
                {
                    tree._recovery = Task.Run(tree.RecoverOnceAsync, CancellationToken.None).Observed();
                }

                recovery = tree._recovery;
            }

            // The replacement may be lost too: it reclaims the handles it holds then.
            tree = await recovery.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        return tree;
    }

    /// <summary>
    /// Watches a directory for changes. Returns once the server watches it, so that no change made after that, by
    /// anyone, is missed: the server collects those between two calls of <see cref="DirectoryWatcher.ReadAsync"/>.
    /// </summary>
    public async Task<DirectoryWatcher> WatchAsync(
        string path, CompletionFilter filter, bool recursive, CancellationToken cancellationToken = default)
    {
        var directory = await OpenAsync(path, SmbOpenOptions.ListDirectory, cancellationToken).ConfigureAwait(false);
        var watcher = new DirectoryWatcher(directory, filter, recursive);
        try
        {
            await watcher.StartAsync(Session.Client.RequestTimeout, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await watcher.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        return watcher;
    }

    /// <summary>Creates a directory, which must not exist.</summary>
    public Task CreateDirectoryAsync(string path, CancellationToken cancellationToken = default) => TouchAsync(
        path, DirectoryOptions with { Disposition = CreateDisposition.Create }, cancellationToken);

    /// <summary>Creates a directory and its missing parents, unless they exist.</summary>
    public async Task CreateDirectoriesAsync(string path, CancellationToken cancellationToken = default)
    {
        var parts = UncPath.NormalizeSharePath(path).Split('\\');
        for (var count = 1; count <= parts.Length; count++)
        {
            await TouchAsync(
                string.Join('\\', parts, 0, count),
                DirectoryOptions with { Disposition = CreateDisposition.OpenIf },
                cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Deletes a file; for a link, the link itself.</summary>
    public Task DeleteFileAsync(string path, CancellationToken cancellationToken = default) =>
        DeleteAsync(path, CreateOptions.NonDirectoryFile, cancellationToken);

    /// <summary>
    /// Deletes an empty directory; for a junction or another link, the link itself. What deletes a directory with its
    /// content must not go into those either (<see cref="FileAttributes.ReparsePoint"/> in the listing): that is the
    /// content of another directory.
    /// </summary>
    public Task DeleteDirectoryAsync(string path, CancellationToken cancellationToken = default) =>
        WithOpenAsync(
            path,
            new SmbOpenOptions
            {
                Access = new SmbOpenOptions().Access | AccessMask.Delete,
                Options = CreateOptions.DirectoryFile | CreateOptions.OpenReparsePoint,
            },
            async file =>
            {
                // With the delete-on-close option, Windows says nothing of a directory that is not empty, and keeps it.
                await file.SetDeleteOnCloseAsync(true, cancellationToken).ConfigureAwait(false);
                return true;
            },
            cancellationToken);

    /// <summary>
    /// Renames or moves a file or directory within the share; for a link, the link itself.
    /// </summary>
    public Task RenameAsync(
        string path, string newPath, bool replaceIfExists = false, CancellationToken cancellationToken = default)
    {
        var writer = new WireWriter();
        new FileRenameInformation
        {
            ReplaceIfExists = replaceIfExists,
            FileName = UncPath.NormalizeSharePath(newPath),
        }.Encode(writer);
        return WithOpenAsync(
            path,
            new SmbOpenOptions
            {
                Access = new SmbOpenOptions().Access | AccessMask.Delete,
                Options = CreateOptions.OpenReparsePoint,
            },
            async file =>
            {
                await file.SetInfoAsync(
                    InfoType.File, (byte)FileInformationClass.Rename, writer.WrittenMemory, 0, cancellationToken)
                    .ConfigureAwait(false);
                return true;
            },
            cancellationToken);
    }

    /// <summary>Attributes, times and size of a file or directory.</summary>
    public Task<SmbMetadata> GetMetadataAsync(string path, CancellationToken cancellationToken = default) =>
        WithOpenAsync(path, new SmbOpenOptions(), file => Task.FromResult(file.OpenMetadata), cancellationToken);

    /// <summary>
    /// Changes the times and attributes of a file or directory. What is null stays as it is.
    /// </summary>
    public Task SetMetadataAsync(
        string path,
        DateTimeOffset? creationTime = null,
        DateTimeOffset? lastAccessTime = null,
        DateTimeOffset? lastWriteTime = null,
        FileAttributes? attributes = null,
        CancellationToken cancellationToken = default) => WithOpenAsync(
            path,
            new SmbOpenOptions { Access = new SmbOpenOptions().Access | AccessMask.FileWriteAttributes },
            async file =>
            {
                await file.SetMetadataAsync(
                    creationTime, lastAccessTime, lastWriteTime, attributes, cancellationToken).ConfigureAwait(false);
                return true;
            },
            cancellationToken);

    /// <summary>Whether the path exists.</summary>
    public async Task<bool> ExistsAsync(string path, CancellationToken cancellationToken = default)
    {
        try
        {
            await GetMetadataAsync(path, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (SmbStatusException e) when (e.IsNotFound)
        {
            return false;
        }
    }

    /// <summary>
    /// Lists a directory (without <c>.</c> and <c>..</c>) as the entries come. An empty path lists the share root.
    /// </summary>
    /// <param name="path">The directory.</param>
    /// <param name="pattern">Which entries: <c>*</c> and <c>?</c> are wildcards.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public async IAsyncEnumerable<DirectoryEntry> ListAsync(
        string path, string pattern = "*", [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var directory = await OpenAsync(path, SmbOpenOptions.ListDirectory, cancellationToken).ConfigureAwait(false);
        await using (directory.ConfigureAwait(false))
        {
            await foreach (var entry in directory.ListAsync(pattern, cancellationToken).ConfigureAwait(false))
            {
                if (!entry.IsDotEntry)
                {
                    yield return entry;
                }
            }
        }
    }

    /// <summary>Reads a whole file.</summary>
    public Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default) => WithOpenAsync(
        path, SmbOpenOptions.Read, file => file.ReadToEndAsync(0, cancellationToken), cancellationToken);

    /// <summary>Creates or replaces a file with <paramref name="data"/>.</summary>
    public Task WriteAllBytesAsync(
        string path, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => WithOpenAsync(
            path,
            SmbOpenOptions.Create(FileMode.Create, FileAccess.Write),
            async file =>
            {
                await file.WriteAsync(0, data, cancellationToken).ConfigureAwait(false);
                return true;
            },
            cancellationToken);

    /// <summary>
    /// Copies a file within the share, on the server: its data does not come and go ([MS-SMB2] 3.2.4.20.2). A copy that
    /// fails halfway, or is given up, is deleted.
    /// </summary>
    /// <param name="path">The file.</param>
    /// <param name="newPath">Its copy.</param>
    /// <param name="replaceIfExists">Replaces a file that has the name of the copy, instead of failing.</param>
    /// <param name="progress">Told how many bytes were copied so far.</param>
    /// <param name="cancellationToken">Gives up.</param>
    /// <exception cref="SmbStatusException">
    /// <c>STATUS_NOT_SUPPORTED</c> or <c>STATUS_INVALID_DEVICE_REQUEST</c> from servers that cannot;
    /// <c>STATUS_SHARING_VIOLATION</c> when the copy to replace is open elsewhere, or is the file itself.
    /// </exception>
    public Task CopyFileAsync(
        string path,
        string newPath,
        bool replaceIfExists = false,
        IProgress<long>? progress = null,
        CancellationToken cancellationToken = default) => WithOpenAsync(
            path,
            SmbOpenOptions.Read,
            async source =>
            {
                // Before the target loses its content: the server may not copy at all.
                var key = await source.GetResumeKeyAsync(cancellationToken).ConfigureAwait(false);

                // Shared with nobody, which fails when the target is the source under this name or another.
                var isBegun = false;
                try
                {
                    return await WithOpenAsync(
                        newPath,
                        SmbOpenOptions.Create(
                            replaceIfExists ? FileMode.Create : FileMode.CreateNew,
                            FileAccess.ReadWrite,
                            FileShare.None),
                        async target =>
                        {
                            isBegun = true;
                            await target.CopyFromServerAsync(source, key, progress, cancellationToken)
                                .ConfigureAwait(false);
                            return true;
                        },
                        cancellationToken).ConfigureAwait(false);
                }
                catch when (isBegun)
                {
                    await DeletePartAsync(newPath).ConfigureAwait(false);
                    throw;
                }
            },
            cancellationToken);

    /// <summary>Size and free space of the volume behind the share.</summary>
    public Task<FileFsFullSizeInformation> GetVolumeSizeAsync(CancellationToken cancellationToken = default) =>
        WithOpenAsync(
            "",
            DirectoryOptions,
            async root =>
            {
                var output = await root.QueryInfoAsync(
                    InfoType.Filesystem, (byte)FsInformationClass.FullSize, 32, 0, cancellationToken)
                    .ConfigureAwait(false);
                var reader = new WireReader(output.Span);
                return FileFsFullSizeInformation.Decode(ref reader);
            },
            cancellationToken);

    /// <summary>Disconnects from the share.</summary>
    /// <param name="cancellationToken">Stops waiting. The share is disconnected all the same.</param>
    public Task DisconnectAsync(CancellationToken cancellationToken = default) =>
        Interlocked.Exchange(ref _disconnected, 1) == 0
            ? DisconnectOnceAsync().Observed().WaitAsync(cancellationToken)
            : Task.CompletedTask;

    /// <summary>Disconnects from the share, unless its connection is lost.</summary>
    public async ValueTask DisposeAsync()
    {
        using var limit = new CancellationTokenSource(SmbSession.DisposeTimeout);
        try
        {
            await DisconnectAsync(limit.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (SmbSession.IsConnectionFailure(e) || e is OperationCanceledException)
        {
            // The tree goes with the session.
        }
    }

    internal Task<Response> SendAsync(
        RequestBody body,
        HeaderFlags flags = HeaderFlags.None,
        bool waits = false,
        TaskCompletionSource? accepted = null,
        CancellationToken cancellationToken = default) => Session.SendAsync(
            body, TreeId, _encrypt, flags, _compress && body is WriteRequest, waits, accepted, cancellationToken);

    private async Task DisconnectOnceAsync() =>
        (await SendAsync(new TreeDisconnectRequest()).ConfigureAwait(false)).Check(Command.TreeDisconnect);

    /// <summary>Forgets a file that is closed.</summary>
    internal void Unregister(OpenHandle handle)
    {
        var binding = handle.Binding;
        if (binding.Record is { } record)
        {
            Session.Client.Connection.Breaks.Unregister(record);
        }

        lock (_lock)
        {
            _durableOpens.Remove(handle);
        }
    }

    private static SmbOpenOptions DirectoryOptions { get; } = new() { Options = CreateOptions.DirectoryFile };

    /// <summary>The oplock or lease a CREATE response grants.</summary>
    private static Caching GrantedCaching(CreateResponse response)
    {
        if (response.OplockLevel != OplockLevel.Lease)
        {
            return new Caching(response.OplockLevel);
        }

        if (CreateContext.Find(response.Contexts, CreateContext.RequestLease) is not { } context)
        {
            return default;
        }

        try
        {
            var lease = LeaseContext.Decode(context.Data.Span);
            return new Caching(OplockLevel.Lease, lease.Key, lease.State, lease.Epoch);
        }
        catch (WireFormatException)
        {
            return default;
        }
    }

    /// <summary>
    /// The durability a CREATE response grants, if any; the timeout is null when the server did not say.
    /// </summary>
    private static (TimeSpan? Timeout, bool Persistent)? GrantedDurability(CreateResponse response)
    {
        if (CreateContext.Find(response.Contexts, CreateContext.DurableHandleRequestV2) is { } context)
        {
            try
            {
                var granted = DurableResponseV2.Decode(context.Data.Span);
                return (TimeSpan.FromMilliseconds(granted.TimeoutMilliseconds), granted.Persistent);
            }
            catch (WireFormatException)
            {
                return (null, false);
            }
        }

        return CreateContext.Find(response.Contexts, CreateContext.DurableHandleRequest) is null
            ? null
            : (null, false);
    }

    /// <summary>
    /// Opens a path, acts on it and closes it. A failure of the close is one of the operation: the server deletes, for
    /// instance, on the close.
    /// </summary>
    private async Task<T> WithOpenAsync<T>(
        string path, SmbOpenOptions options, Func<SmbFile, Task<T>> action, CancellationToken cancellationToken)
    {
        var file = await OpenAsync(path, options, cancellationToken).ConfigureAwait(false);
        await using (file.ConfigureAwait(false))
        {
            var result = await action(file).ConfigureAwait(false);
            await file.CloseAsync(cancellationToken).ConfigureAwait(false);
            return result;
        }
    }

    /// <summary>Deletes what a copy left, if it can: the caller hears why the copy failed.</summary>
    private async Task DeletePartAsync(string path)
    {
        using var limit = new CancellationTokenSource(SmbSession.DisposeTimeout);
        try
        {
            await DeleteFileAsync(path, limit.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (SmbSession.IsConnectionFailure(e) || e is OperationCanceledException)
        {
            // It stays.
        }
    }

    private Task TouchAsync(string path, SmbOpenOptions options, CancellationToken cancellationToken) =>
        WithOpenAsync(path, options, _ => Task.FromResult(true), cancellationToken);

    private Task DeleteAsync(string path, CreateOptions kind, CancellationToken cancellationToken) => TouchAsync(
        path,
        new SmbOpenOptions
        {
            Access = new SmbOpenOptions().Access | AccessMask.Delete,
            Options = kind | CreateOptions.DeleteOnClose | CreateOptions.OpenReparsePoint,
        },
        cancellationToken);

    /// <summary>
    /// The lease an open of this tree holds on the parent directory of <paramref name="name"/> ([MS-SMB2] 3.2.4.3.8).
    /// </summary>
    private Guid? FindParentLease(string name)
    {
        var separator = name.LastIndexOf('\\');
        var parent = separator < 0 ? "" : name[..separator];
        lock (_lock)
        {
            if (!_directoryLeases.TryGetValue(parent, out var lease))
            {
                return null;
            }

            if (!lease.Open.IsClosed)
            {
                return lease.Key;
            }

            _directoryLeases.Remove(parent);
            return null;
        }
    }

    /// <summary>The oplock level and the lease context to ask for.</summary>
    private (OplockLevel Level, List<CreateContext> Contexts) MakeCachingRequest(
        LeaseRequest? lease, OplockLevel oplock, Guid? parent)
    {
        var info = Session.Client.ConnectionInfo;
        if (lease is not var (key, state) || !info.SupportsLeasing)
        {
            return (oplock, []);
        }

        var v2 = info.Dialect.IsSmb3();
        var context = new LeaseContext
        {
            Key = key,
            State = state,
            IsV2 = v2,
            Flags = v2 && parent is not null ? LeaseFlags.ParentLeaseKeySet : LeaseFlags.None,
            ParentKey = v2 ? parent.GetValueOrDefault() : default,
        };
        return (OplockLevel.Lease, [new CreateContext(CreateContext.RequestLease, context.Encode())]);
    }

    private async Task<CreateResponse> CreateAsync(
        string name,
        SmbOpenOptions options,
        OplockLevel level,
        List<CreateContext> contexts,
        CancellationToken cancellationToken)
    {
        var fullName = name;
        if (IsDfs)
        {
            var prefix = Path.TrimStart('\\');
            fullName = name.Length == 0 ? prefix : $@"{prefix}\{name}";
        }

        var request = new CreateRequest
        {
            RequestedOplockLevel = level,
            DesiredAccess = options.Access,
            FileAttributes = options.Attributes,
            ShareAccess = options.Share,
            CreateDisposition = options.Disposition,
            CreateOptions = options.Options,
            Name = fullName,
            Contexts = contexts,
        };
        var response = await SendAsync(
            request, IsDfs ? HeaderFlags.DfsOperations : HeaderFlags.None, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        return response.Expect<CreateResponse>(Command.Create);
    }

    private async Task<(Binding Binding, CreateResponse Body)> ReopenAsync(
        DurableHandle handle, CancellationToken cancellationToken)
    {
        var options = handle.Options;
        var (level, contexts) = MakeCachingRequest(options.Lease, options.Oplock, options.ParentLeaseKey);
        contexts.Add(handle.CreateGuid is { } guid
            ? new CreateContext(CreateContext.DurableHandleReconnectV2, new DurableReconnectV2
            {
                FileId = handle.FileId,
                CreateGuid = guid,
                Persistent = handle.IsPersistent,
            }.Encode())
            : new CreateContext(
                CreateContext.DurableHandleReconnect, DurableHandleV1.EncodeReconnect(handle.FileId)));
        var breaks = Session.Client.Connection.Breaks.Position;
        var body = await CreateAsync(handle.Path, options, level, contexts, cancellationToken).ConfigureAwait(false);
        return (FinishOpen(handle.Path, body, handle with { FileId = body.FileId }, breaks), body);
    }

    /// <param name="name">The path.</param>
    /// <param name="body">The answer to the CREATE.</param>
    /// <param name="durable">What reopens it, if it is durable.</param>
    /// <param name="breaks">The <see cref="BreakRegistry.Position"/> before the CREATE.</param>
    private Binding FinishOpen(string name, CreateResponse body, DurableHandle? durable, long breaks)
    {
        var caching = GrantedCaching(body);
        OpenRecord? record = null;
        if (caching.Level != OplockLevel.None)
        {
            // Break acknowledgments go encrypted when the share or the session asks for it.
            record = new OpenRecord(body.FileId, Session.SessionId, TreeId, IsEncrypted, caching);
            Session.Client.Connection.RegisterOpen(record, breaks);
            if (caching.IsLease && (body.FileAttributes & FileAttributes.Directory) != 0)
            {
                lock (_lock)
                {
                    _directoryLeases[name] = (caching.LeaseKey, record);
                }
            }
        }

        return new Binding(this, body.FileId, record, durable);
    }

    private SmbFile MakeFile(Binding binding, CreateResponse body)
    {
        var handle = new OpenHandle(binding);
        if (binding.Durable is not null)
        {
            RegisterDurable(handle);
        }

        return new SmbFile(handle, new SmbMetadata(body));
    }

    private void RegisterDurable(OpenHandle handle)
    {
        lock (_lock)
        {
            _durableOpens.Add(handle);
        }
    }

    private async Task<SmbTree> RecoverOnceAsync()
    {
        var client = await Session.Client.ReconnectAsync().ConfigureAwait(false);
        Session.Client.Own(client);
        SmbTree tree;
        try
        {
            var session = await Session.ReestablishAsync(client).ConfigureAwait(false);
            tree = await session.ConnectTreeAsync(Path).ConfigureAwait(false);
        }
        catch
        {
            client.Dispose();
            throw;
        }

        OpenHandle[] opens;
        lock (_lock)
        {
            opens = [.. _durableOpens];
            _durableOpens.Clear();
        }

        foreach (var open in opens)
        {
            if (open.IsClosed || open.Binding.DurableHandle is not { } handle)
            {
                continue;
            }

            try
            {
                var (binding, body) = await tree.ReclaimAsync(handle).ConfigureAwait(false);
                if (open.TryRebind(binding))
                {
                    tree.RegisterDurable(open);
                }
                else
                {
                    // Closed meanwhile.
                    await tree.MakeFile(binding, body).DisposeAsync().ConfigureAwait(false);
                }
            }
            catch (Exception e) when (SmbSession.IsConnectionFailure(e))
            {
                // That handle stays lost, unless its request was: then the next recovery tries again.
                if (tree.Session.ChannelCount == 0)
                {
                    tree.RegisterDurable(open);
                }
            }
        }

        return tree;
    }

    /// <summary>
    /// Reopens a durable handle, again for a while when the server still holds the handle for its lost connection (it
    /// has not noticed the loss yet).
    /// </summary>
    private async Task<(Binding Binding, CreateResponse Body)> ReclaimAsync(DurableHandle handle)
    {
        var deadline = Environment.TickCount64 + (long)ReclaimPatience.TotalMilliseconds;
        while (true)
        {
            try
            {
                return await ReopenAsync(handle, CancellationToken.None).ConfigureAwait(false);
            }
            catch (SmbStatusException e) when (
                e.Status is NtStatus.ObjectNameNotFound or NtStatus.FileNotAvailable
                && Environment.TickCount64 < deadline)
            {
                await Task.Delay(50).ConfigureAwait(false);
            }
        }
    }
}

/// <summary>
/// What it takes to reopen a durable handle after a disconnection (<see cref="SmbFile.DurableHandle"/>,
/// <see cref="SmbTree.ReconnectAsync"/>).
/// </summary>
public sealed record DurableHandle
{
    internal DurableHandle(
        string path, SmbOpenOptions options, FileId fileId, Guid? createGuid, TimeSpan? timeout, bool persistent)
    {
        Path = path;
        Options = options;
        FileId = fileId;
        CreateGuid = createGuid;
        Timeout = timeout;
        IsPersistent = persistent;
    }

    /// <summary>Path of the file in its share.</summary>
    public string Path { get; }

    public FileId FileId { get; internal init; }

    /// <summary>How long the server keeps the handle after a disconnection, when it said.</summary>
    public TimeSpan? Timeout { get; }

    /// <summary>
    /// Whether the server keeps the handle whatever happens to its oplock or lease (a persistent handle).
    /// </summary>
    public bool IsPersistent { get; }

    /// <summary>Identifies a version 2 durable handle (SMB 3.x).</summary>
    public Guid? CreateGuid { get; }

    /// <summary>How the file was opened, with the lease it holds now.</summary>
    internal SmbOpenOptions Options { get; init; }
}
