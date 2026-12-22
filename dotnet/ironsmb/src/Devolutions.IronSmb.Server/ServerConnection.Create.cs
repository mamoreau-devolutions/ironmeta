using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Rpc;
using Microsoft.Win32.SafeHandles;

namespace Devolutions.IronSmb.Server;

/// <summary>CREATE and what goes with it: oplocks, leases, durable handles.</summary>
internal sealed partial class ServerConnection
{
    /// <summary>The longest a version 2 durable handle waits for its client ([MS-SMB2] 3.3.5.9.10).</summary>
    private static readonly TimeSpan s_maxDurableTimeout = TimeSpan.FromSeconds(300);

    /// <summary>What reads, runs, writes or deletes the data of a file.</summary>
    private const AccessMask DataAccess =
        AccessMask.FileReadData | AccessMask.FileExecute | WriteData | AccessMask.Delete;

    private const AccessMask WriteData = AccessMask.FileWriteData | AccessMask.FileAppendData;

    /// <summary>What a read-only share refuses.</summary>
    private const AccessMask WriteAccess = WriteData | AccessMask.FileWriteAttributes | AccessMask.FileWriteEa
        | AccessMask.Delete | AccessMask.FileDeleteChild;

    private const AccessMask GenericAccess = AccessMask.GenericRead | AccessMask.GenericWrite
        | AccessMask.GenericExecute | AccessMask.GenericAll | AccessMask.MaximumAllowed;

    /// <summary>Every open of the server lets others read, write, rename and delete the local file.</summary>
    private const FileShare Shared = FileShare.ReadWrite | FileShare.Delete;

    /// <summary>The file-specific rights of generic ones.</summary>
    private static AccessMask Normalize(AccessMask access)
    {
        bool Has(AccessMask right) => (access & right) != 0;
        return (access & ~GenericAccess)
            | (Has(AccessMask.GenericAll | AccessMask.MaximumAllowed) ? AccessMask.FileAllAccess : 0)
            | (Has(AccessMask.GenericRead) ? AccessMask.FileGenericRead : 0)
            | (Has(AccessMask.GenericWrite) ? AccessMask.FileGenericWrite : 0)
            | (Has(AccessMask.GenericExecute)
                ? AccessMask.FileExecute | AccessMask.FileReadAttributes | AccessMask.Synchronize : 0);
    }

    private Reply Create(Request request, CreateRequest create)
    {
        if (request.Tree.Share is null)
        {
            return CreatePipe(request, create);
        }

        var replay = (request.Header.Flags & HeaderFlags.ReplayOperation) != 0;
        if (TryCreate(request, create, mayWait: !request.IsCompound, replay, out var wait) is { } reply)
        {
            return reply;
        }

        PendingRequest? pending = null;
        var interim = GoAsync(
            request,
            () =>
            {
                if (wait.Deadline <= Clock.Now)
                {
                    wait.File.Expire(Clock.Now);
                }

                // The session or the tree may be gone.
                if (_state.Sessions.GetValueOrDefault(request.Session.Id) != request.Session)
                {
                    return Reply.Error(NtStatus.UserSessionDeleted);
                }

                if (!request.Session.Trees.ContainsKey(request.Tree.Id))
                {
                    return Reply.Error(NtStatus.NetworkNameDeleted);
                }

                var final = TryCreate(request, create, mayWait: true, replay: false, out wait);
                pending!.Deadline = wait.Deadline;
                return final;
            },
            wait.Deadline);
        pending = interim.Pending;
        return interim;
    }

    /// <summary>
    /// Runs a CREATE. Null when it has to wait for the breaks of <paramref name="wait"/>, which only happens with
    /// <paramref name="mayWait"/>.
    /// </summary>
    private Reply? TryCreate(in Request request, CreateRequest create, bool mayWait, bool replay, out Wait wait)
    {
        wait = default;
        var session = request.Session;
        var share = request.Tree.Share!;
        var lease = RequestedLease(create);
        var durable = DurableRequest(create);
        if (durable.Reconnect is { } reclaimed)
        {
            return ReconnectDurable(request, lease, reclaimed, durable.CreateGuid);
        }

        // [MS-SMB2] 3.3.5.9.10: a CREATE whose CreateGuid names an open is a replay, or a mistake.
        if (durable.V2 is { } asked
            && session.Opens.Values.FirstOrDefault(open => open.ReplayGuid == asked.CreateGuid) is { } first)
        {
            return replay
                ? ReplayCreate(first, lease)
                : throw new StatusException(NtStatus.DuplicateObjectid);
        }

        var isDfsOperation = (request.Header.Flags & HeaderFlags.DfsOperations) != 0;
        var name = share.IsDfs ? NormalizeDfs(share, create.Name, isDfsOperation) : create.Name;
        var (path, relative) = FileSystem.Resolve(share.Path, name);
        var access = Normalize(create.DesiredAccess) & ~(share.ReadOnly ? WriteAccess : 0);
        var existing = Validate(create, share, path);

        // Oplocks and leases of other opens break before this open goes ahead ([MS-SMB2] 3.3.5.9).
        var requester = new Requester(Settled.ClientGuid, lease?.Key, ServerFile.ParentKeyOf(lease));

        // [MS-SMB2] 3.3.5.9.8: a lease is on one file.
        if (lease is not null && _state.IsLeaseElsewhere(path, requester.ClientGuid, lease.Key))
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        // One that fails whatever the others do disturbs nobody ([MS-FSA] 2.1.5.1.2).
        var disposition = create.CreateDisposition;
        var wantsDirectory = (create.CreateOptions & CreateOptions.DirectoryFile) != 0;
        if (existing is not null)
        {
            var failure = disposition == CreateDisposition.Create ? NtStatus.ObjectNameCollision
                : existing.IsDirectory && (create.CreateOptions & CreateOptions.NonDirectoryFile) != 0
                    ? NtStatus.FileIsADirectory
                : !existing.IsDirectory && wantsDirectory ? NtStatus.NotADirectory
                : NtStatus.Success;
            if (failure != NtStatus.Success)
            {
                throw new StatusException(failure);
            }
        }

        var overwrites = Overwrites(disposition);
        var file = _state.FindFile(path);
        if (existing is not null && file is not null)
        {
            wait = BreakCaching(file, requester, access, overwrites && !existing.IsDirectory, existing.IsDirectory);
            if (wait.File is not null && mayWait)
            {
                return null;
            }

            if (file.IsSharingViolation(access, create.ShareAccess))
            {
                wait = new Wait(file, file.BreakHandles(requester, _options.OplockBreakTimeout));
                _state.CloseLostDurable(file);
                if (wait.Deadline is not null && mayWait)
                {
                    return null;
                }

                if (file.IsSharingViolation(access, create.ShareAccess))
                {
                    throw new StatusException(NtStatus.SharingViolation);
                }
            }
        }

        wait = default;
        var action = Prepare(create, path, existing, wantsDirectory);
        if (overwrites && existing is not null && file is not null)
        {
            // The content that others cached for reading is gone.
            file.BreakReads(requester);
            _state.CloseLostDurable(file);
        }

        var metadata = FileMetadata.Get(path);
        if (action != CreateAction.Opened)
        {
            _state.BreakParent(path, requester);
            if (action == CreateAction.Created)
            {
                _state.SetSecurity(path, null);
                _state.Record(ServerState.NameFilter(metadata.IsDirectory), (path, FileAction.Added));
            }
            else
            {
                _state.Record(CompletionFilter.Size | CompletionFilter.LastWrite, (path, FileAction.Modified));
            }
        }

        var deleteOnClose = (create.CreateOptions & CreateOptions.DeleteOnClose) != 0;
        if (deleteOnClose && metadata.IsDirectory)
        {
            CheckDeletable(path, relative);
        }

        SafeFileHandle? handle = null;
        if (!metadata.IsDirectory)
        {
            handle = File.OpenHandle(
                path, FileMode.Open, (access & WriteData) != 0 ? FileAccess.ReadWrite : FileAccess.Read, Shared);

            // The open that creates a read-only file may write to it.
            if ((create.FileAttributes & FileAttributes.ReadOnly) != 0 && action != CreateAction.Opened)
            {
                FileSystem.SetReadOnly(path, readOnly: true);
                metadata = FileMetadata.Get(path);
            }
        }

        return Opened(request, create, durable, lease, action, metadata, handle, path, relative, access, deleteOnClose);
    }

    /// <summary>The response to a CREATE that succeeded, and its open.</summary>
    private Reply Opened(
        in Request request,
        CreateRequest create,
        DurableContexts durable,
        LeaseContext? lease,
        CreateAction action,
        FileMetadata metadata,
        SafeFileHandle? handle,
        string path,
        string relative,
        AccessMask access,
        bool deleteOnClose)
    {
        var share = request.Tree.Share!;
        var session = request.Session;
        var persistent = durable.V2 is { Persistent: true } && share.ContinuouslyAvailable
            && Offers(Capabilities.PersistentHandles);
        var id = _state.AllocateFileId();
        TimeSpan? timeout = durable switch
        {
            { V2.TimeoutMilliseconds: > 0 and var asked } => TimeSpan.FromMilliseconds(
                Math.Min(asked, s_maxDurableTimeout.TotalMilliseconds)),
            { V1: true } or { V2: not null } => _options.DurableHandleTimeout,
            _ => null,
        };
        var file = _state.GetFile(path);
        var open = new Open
        {
            FileId = new FileId(id, id),
            Session = session,
            Tree = request.Tree,
            Connection = this,
            ClientGuid = Settled.ClientGuid,
            File = file,
            Relative = relative,
            Handle = handle,
            IsDirectory = metadata.IsDirectory,
            IsTracked = !metadata.IsDirectory || (lease is not null && Offers(Capabilities.DirectoryLeasing)),
            Access = access,
            ShareAccess = create.ShareAccess,
            EncryptBreaks = request.Tree.Encrypt || session.EncryptData,
            DeleteOnClose = deleteOnClose,
            ReplayGuid = persistent || (!metadata.IsDirectory && (access & DataAccess) != 0)
                ? durable.V2?.CreateGuid
                : null,
            Durable = timeout is { } time && !metadata.IsDirectory
                ? new DurableInfo
                {
                    CreateGuid = durable.V2?.CreateGuid,
                    Timeout = time,
                    User = session.User,
                    Persistent = persistent,
                }
                : null,
        };
        var (level, granted) = file.Grant(open, create.RequestedOplockLevel, lease);
        session.Opens.Add(id, open);

        // Durable when asked for, with a batch oplock or handle caching ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.10).
        if (!open.StaysDurable)
        {
            open.Durable = null;
        }

        List<CreateContext> contexts = [];
        if (CreateContext.Find(create.Contexts, CreateContext.QueryMaximalAccess) is not null)
        {
            var data = new byte[8];
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(4), (uint)MaximalAccess(share));
            contexts.Add(new CreateContext(CreateContext.QueryMaximalAccess, data));
        }

        return CreateReply(open, action, metadata, level, granted, contexts);
    }

    private static Reply CreateReply(
        Open open,
        CreateAction action,
        FileMetadata metadata,
        OplockLevel level,
        LeaseContext? lease,
        List<CreateContext> contexts)
    {
        if (lease is not null)
        {
            contexts.Add(new CreateContext(CreateContext.RequestLease, lease.Encode()));
        }

        if (open.Durable is { CreateGuid: null })
        {
            contexts.Add(new CreateContext(CreateContext.DurableHandleRequest, DurableHandleV1.EncodeResponse()));
        }
        else if (open.Durable is { } durable)
        {
            contexts.Add(new CreateContext(
                CreateContext.DurableHandleRequestV2,
                new DurableResponseV2
                {
                    TimeoutMilliseconds = (uint)durable.Timeout.TotalMilliseconds,
                    Persistent = durable.Persistent,
                }.Encode()));
        }

        return new Reply(new CreateResponse
        {
            OplockLevel = level,
            CreateAction = action,
            CreationTime = metadata.CreationTime,
            LastAccessTime = metadata.LastAccessTime,
            LastWriteTime = metadata.LastWriteTime,
            ChangeTime = metadata.LastWriteTime,
            AllocationSize = metadata.AllocationSize,
            EndOfFile = metadata.EndOfFile,
            FileAttributes = metadata.Attributes,
            FileId = open.FileId,
            Contexts = contexts,
        })
        {
            FileId = open.FileId,
        };
    }

    private static bool Overwrites(CreateDisposition disposition) => disposition
        is CreateDisposition.Supersede or CreateDisposition.Overwrite or CreateDisposition.OverwriteIf;

    /// <summary>
    /// The checks that need no other open. Returns the metadata of the file; null when it does not exist.
    /// </summary>
    private FileMetadata? Validate(CreateRequest create, SmbShare share, string path)
    {
        static StatusException Fail(NtStatus status) => new(status);

        // [MS-SMB2] 3.3.5.9.
        if (create.DesiredAccess == 0)
        {
            throw Fail(NtStatus.AccessDenied);
        }

        bool Has(CreateOptions option) => (create.CreateOptions & option) != 0;
        var overwrites = Overwrites(create.CreateDisposition);
        var wantsDirectory = Has(CreateOptions.DirectoryFile);

        // [MS-FSA] 2.1.5.1: a directory is opened or created, there is nothing in it to overwrite.
        if ((wantsDirectory && (Has(CreateOptions.NonDirectoryFile) || overwrites))
            || create.CreateDisposition > CreateDisposition.OverwriteIf)
        {
            throw Fail(NtStatus.InvalidParameter);
        }

        var deleteOnClose = Has(CreateOptions.DeleteOnClose);
        if (share.ReadOnly && (deleteOnClose || overwrites || create.CreateDisposition == CreateDisposition.Create))
        {
            throw Fail(NtStatus.AccessDenied);
        }

        const AccessMask Deletes = AccessMask.Delete | AccessMask.GenericAll | AccessMask.MaximumAllowed;
        if (deleteOnClose && (create.DesiredAccess & Deletes) == 0)
        {
            throw Fail(NtStatus.InvalidParameter);
        }

        // [MS-FSA] 2.1.5.1.1, 2.1.5.1.2: a read-only file is not deleted.
        var existing = FileMetadata.Find(path);
        var readOnly = existing is null
            ? !wantsDirectory && (create.FileAttributes & FileAttributes.ReadOnly) != 0
            : existing is { IsDirectory: false, IsReadOnly: true };
        if (deleteOnClose && readOnly)
        {
            throw Fail(NtStatus.CannotDelete);
        }

        // OPEN_IF creates the file too.
        if (share.ReadOnly && existing is null && create.CreateDisposition == CreateDisposition.OpenIf)
        {
            throw Fail(NtStatus.AccessDenied);
        }

        return _state.FindFile(path)?.DeletePending == true ? throw Fail(NtStatus.DeletePending) : existing;
    }

    /// <summary>Breaks what the caching of others has against an open ([MS-FSA] 2.1.4.12).</summary>
    private Wait BreakCaching(
        ServerFile file, Requester requester, AccessMask access, bool overwrites, bool isDirectory)
    {
        // An open for attributes only breaks nothing, one for the security descriptor no lease.
        const AccessMask Attributes =
            AccessMask.FileReadAttributes | AccessMask.FileWriteAttributes | AccessMask.Synchronize;
        if (isDirectory || (!overwrites && (access & ~Attributes) == 0))
        {
            return default;
        }

        var breaksLeases = overwrites || (access & ~(Attributes | AccessMask.ReadControl)) != 0;
        var deadline = file.BreakForOpen(requester, _options.OplockBreakTimeout, breaksLeases);
        _state.CloseLostDurable(file);
        return deadline is null ? default : new Wait(file, deadline);
    }

    /// <summary>Makes, empties or finds the file of a CREATE.</summary>
    private static CreateAction Prepare(
        CreateRequest create, string path, FileMetadata? existing, bool wantsDirectory)
    {
        var disposition = create.CreateDisposition;
        if (existing is null)
        {
            var hasParent = Directory.Exists(Path.GetDirectoryName(path));
            if (!hasParent)
            {
                throw new StatusException(NtStatus.ObjectPathNotFound);
            }

            if (disposition is CreateDisposition.Open or CreateDisposition.Overwrite)
            {
                throw new StatusException(NtStatus.ObjectNameNotFound);
            }

            if (wantsDirectory)
            {
                Directory.CreateDirectory(path);
            }
            else
            {
                File.OpenHandle(path, FileMode.CreateNew, FileAccess.Write, Shared).Dispose();
            }

            return CreateAction.Created;
        }

        if (!Overwrites(disposition))
        {
            return CreateAction.Opened;
        }

        if (existing.IsDirectory)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        File.OpenHandle(path, FileMode.Truncate, FileAccess.Write, Shared).Dispose();
        return disposition == CreateDisposition.Supersede ? CreateAction.Superseded : CreateAction.Overwritten;
    }

    /// <summary>Fails for the root of a share, and for a directory with entries.</summary>
    private static void CheckDeletable(string directory, string relative)
    {
        if (relative.Length == 0)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        if (Directory.EnumerateFileSystemEntries(directory).Any())
        {
            throw new StatusException(NtStatus.DirectoryNotEmpty);
        }
    }

    /// <summary>
    /// DFS name normalization ([MS-DFSC] 3.2.4.1): drops the <c>server\share</c> before the path of a DFS operation,
    /// and fails for paths that a link covers with <c>STATUS_PATH_NOT_COVERED</c>.
    /// </summary>
    private static string NormalizeDfs(SmbShare share, string name, bool isDfsOperation)
    {
        var components = name.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (isDfsOperation && components.Length >= 2
            && components[1].Equals(share.Name, StringComparison.OrdinalIgnoreCase))
        {
            components = components[2..];
        }

        return share.FindLink(components) is null
            ? string.Join('\\', components)
            : throw new StatusException(NtStatus.PathNotCovered);
    }

    /// <summary>The lease a CREATE asks for, when the server grants them.</summary>
    private LeaseContext? RequestedLease(CreateRequest create)
    {
        if (create.RequestedOplockLevel != OplockLevel.Lease || !Offers(Capabilities.Leasing)
            || CreateContext.Find(create.Contexts, CreateContext.RequestLease) is not { } context)
        {
            return null;
        }

        try
        {
            var lease = LeaseContext.Decode(context.Data.Span);
            return lease with { IsV2 = lease.IsV2 && Settled.Dialect.IsSmb3() };
        }
        catch (WireFormatException)
        {
            return null;
        }
    }

    /// <summary>
    /// The durable handle contexts of a CREATE ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.7, 3.3.5.9.10, 3.3.5.9.12).
    /// </summary>
    private DurableContexts DurableRequest(CreateRequest create)
    {
        ReadOnlyMemory<byte>? Data(ReadOnlySpan<byte> name) => CreateContext.Find(create.Contexts, name)?.Data;
        try
        {
            var smb3 = Settled.Dialect.IsSmb3();
            var v1 = Data(CreateContext.DurableHandleRequest) is not null;
            FileId? reconnect = Data(CreateContext.DurableHandleReconnect) is { } v1Data
                ? DurableHandleV1.DecodeReconnect(v1Data.Span)
                : null;
            var v2 = smb3 && Data(CreateContext.DurableHandleRequestV2) is { } v2Data
                ? DurableRequestV2.Decode(v2Data.Span)
                : null;
            var reconnectV2 = smb3 && Data(CreateContext.DurableHandleReconnectV2) is { } reconnectData
                ? DurableReconnectV2.Decode(reconnectData.Span)
                : null;
            return (v1, reconnect, v2, reconnectV2) switch
            {
                (_, { } id, null, null) => new DurableContexts { Reconnect = id },
                (false, null, null, { } reclaim) => new DurableContexts
                {
                    Reconnect = reclaim.FileId,
                    CreateGuid = reclaim.CreateGuid,
                },
                (true, null, null, null) => new DurableContexts { V1 = _options.DurableHandles },
                (false, null, { } request, null) => new DurableContexts
                {
                    V2 = _options.DurableHandles ? request : null,
                },
                (false, null, null, null) => new DurableContexts(),
                _ => throw new StatusException(NtStatus.InvalidParameter),
            };
        }
        catch (WireFormatException)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }
    }

    /// <summary>Reclaims a durable open after its connection broke ([MS-SMB2] 3.3.5.9.7, 3.3.5.9.12).</summary>
    private Reply ReconnectDurable(in Request request, LeaseContext? lease, FileId id, Guid? createGuid)
    {
        var session = request.Session;
        var clientGuid = Settled.ClientGuid;
        if (_state.FindParked(id.Persistent) is not { Durable: { } durable, File: { } file } open
            || durable.CreateGuid != createGuid
            || open.Tree?.Share?.Name.Equals(request.Tree.Share!.Name, StringComparison.OrdinalIgnoreCase) != true
            || open.Lease?.Key != lease?.Key
            || (open.Lease is not null && open.ClientGuid != clientGuid)
            || !open.StaysDurable)
        {
            throw new StatusException(NtStatus.ObjectNameNotFound);
        }

        if (!durable.User.Equals(session.User, StringComparison.OrdinalIgnoreCase))
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        if (FileMetadata.Find(file.Path) is not { } metadata)
        {
            _state.FinishOpen(open);
            throw new StatusException(NtStatus.ObjectNameNotFound);
        }

        _state.Unpark(open);
        open.FileId = new FileId(id.Persistent, _state.AllocateFileId());
        (open.Session, open.Tree, open.Connection, open.ClientGuid) = (session, request.Tree, this, clientGuid);
        open.EncryptBreaks = request.Tree.Encrypt || session.EncryptData;
        session.Opens.Add(open.FileId.Volatile, open);
        var (level, current) = ServerFile.CurrentOf(open, lease?.IsV2 == true);
        return CreateReply(open, CreateAction.Opened, metadata, level, current, []);
    }

    /// <summary>
    /// Answers a replayed CREATE with the open it made the first time, which moves to this connection.
    /// </summary>
    private Reply ReplayCreate(Open open, LeaseContext? lease)
    {
        open.Connection = this;
        var (level, current) = ServerFile.CurrentOf(open, lease?.IsV2 == true);
        return CreateReply(open, CreateAction.Opened, FileMetadata.Get(open.File!.Path), level, current, []);
    }

    /// <summary>Opens a named pipe of <c>IPC$</c>: <c>srvsvc</c>, or one of the options.</summary>
    private Reply CreatePipe(in Request request, CreateRequest create)
    {
        var name = OpenPipe.BareName(create.Name);
        var handler = _options.FindPipe(name) is { } factory ? factory()
            : name.Equals("srvsvc", StringComparison.OrdinalIgnoreCase) ? new SrvsvcPipe(
                [
                    .. _options.Shares.Select(share => new ShareInfo1(share.Name, ShareTypes.DiskTree, share.Remark)),
                    new ShareInfo1("IPC$", ShareTypes.Ipc | ShareTypes.Special, "Remote IPC"),
                ])
            : throw new StatusException(NtStatus.ObjectNameNotFound);
        handler.SetWaker(Wake);
        var id = _state.AllocateFileId();
        var open = new Open
        {
            FileId = new FileId(id, id),
            Session = request.Session,
            Tree = request.Tree,
            Connection = this,
            Relative = create.Name,
            Pipe = new OpenPipe(handler),
            Access = Normalize(create.DesiredAccess),
        };
        request.Session.Opens.Add(id, open);
        return new Reply(new CreateResponse
        {
            CreateAction = CreateAction.Opened,
            AllocationSize = 4096,
            FileAttributes = FileAttributes.Normal,
            FileId = open.FileId,
        })
        {
            FileId = open.FileId,
        };
    }

    /// <summary>The acknowledgment of an oplock break ([MS-SMB2] 3.3.5.22.1).</summary>
    private Reply AcknowledgeBreak(in Request request, OplockBreakAcknowledgment acknowledgment)
    {
        var open = FindOpen(request, acknowledgment.FileId);
        try
        {
            var level = ServerFile.AcknowledgeOplock(open, acknowledgment.OplockLevel);
            return new Reply(new OplockBreakResponse(level, acknowledgment.FileId));
        }
        finally
        {
            _state.Changed();
        }
    }

    /// <summary>The acknowledgment of a lease break ([MS-SMB2] 3.3.5.22.2).</summary>
    private Reply AcknowledgeBreak(LeaseBreakAcknowledgment acknowledgment)
    {
        var state = _state.AcknowledgeLease(Settled.ClientGuid, acknowledgment.LeaseKey, acknowledgment.State);
        _state.Changed();
        return new Reply(new LeaseBreakResponse(acknowledgment.LeaseKey, state));
    }

    private static Open FindOpen(in Request request, FileId id) =>
        request.Session.Opens.GetValueOrDefault(id.Volatile) is { } open && open.Tree == request.Tree
            && open.FileId == id
            ? open
            : throw new StatusException(NtStatus.FileClosed);

    /// <summary>
    /// Breaks that a CREATE waits for, until <paramref name="Deadline"/> at the latest; none when null.
    /// </summary>
    private readonly record struct Wait(ServerFile File, TimeSpan? Deadline);

    /// <summary>The durable handle part of a CREATE.</summary>
    private readonly record struct DurableContexts
    {
        public bool V1 { get; init; }

        public DurableRequestV2? V2 { get; init; }

        /// <summary>Reclaims the open with this id.</summary>
        public FileId? Reconnect { get; init; }

        /// <summary>What a version 2 reconnection names.</summary>
        public Guid? CreateGuid { get; init; }
    }
}
