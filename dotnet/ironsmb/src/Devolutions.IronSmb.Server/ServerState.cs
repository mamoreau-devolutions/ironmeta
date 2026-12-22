using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>
/// What the connections of a server share. Everything in it, and in the sessions and files it holds, is used under
/// <see cref="Gate"/>: the connections handle their requests one at a time, file system included, which is enough for
/// tests.
/// </summary>
internal sealed class ServerState(SmbServerOptions options)
{
    /// <summary>A timer may be a little early.</summary>
    private static readonly TimeSpan s_expirationRetry = TimeSpan.FromMilliseconds(250);

    private readonly Dictionary<string, ServerFile> _files = new(FileSystem.PathComparer);

    /// <summary>The security descriptors that clients set, by path.</summary>
    private readonly Dictionary<string, SecurityDescriptor> _security = new(FileSystem.PathComparer);

    /// <summary>Durable opens whose connection is gone, by the persistent part of their id.</summary>
    private readonly Dictionary<ulong, Open> _parked = [];

    private ulong _nextSessionId = 0x0000_0400_0000_0001;
    private ulong _nextFileId = 1;

    public object Gate { get; } = new();

    public SmbServerOptions Options { get; } = options;

    public Dictionary<ulong, Session> Sessions { get; } = [];

    public HashSet<ServerConnection> Connections { get; } = [];

    /// <summary>What <c>FSCTL_QUERY_NETWORK_INTERFACE_INFO</c> reports.</summary>
    public IReadOnlyList<NetworkInterfaceInfo> NetworkInterfaces { get; set; } = options.NetworkInterfaces;

    public ulong AllocateSessionId() => _nextSessionId++;

    /// <summary>
    /// A new <c>FileId</c>, unique in the server so that a durable open keeps one that no other has.
    /// </summary>
    public ulong AllocateFileId() => _nextFileId++;

    /// <summary>Lets the connections look at their pending requests again.</summary>
    public void Changed()
    {
        foreach (var connection in Connections)
        {
            connection.WakePending();
        }
    }

    public SecurityDescriptor SecurityOf(string path) => _security.GetValueOrDefault(path, SecurityDescriptor.Default);

    /// <summary>Null for a new file, which has none from a deleted one.</summary>
    public void SetSecurity(string path, SecurityDescriptor? descriptor)
    {
        if (descriptor is null)
        {
            _security.Remove(path);
        }
        else
        {
            _security[path] = descriptor;
        }
    }

    public ServerFile? FindFile(string path) => _files.GetValueOrDefault(path);

    /// <summary>The state of a file to open; <see cref="FinishOpen"/> forgets it with its last open.</summary>
    public ServerFile GetFile(string path)
    {
        if (!_files.TryGetValue(path, out var file))
        {
            file = new ServerFile(path);
            _files.Add(path, file);
        }

        return file;
    }

    /// <summary>Whether a lease of the client is on another file.</summary>
    public bool IsLeaseElsewhere(string path, Guid clientGuid, Guid key) => _files.Values.Any(
        file => !file.Path.Equals(path, FileSystem.PathComparison) && file.HasLease(clientGuid, key));

    /// <summary>Lease Break Acknowledgment ([MS-SMB2] 3.3.5.22.2).</summary>
    public LeaseState AcknowledgeLease(Guid clientGuid, Guid key, LeaseState state)
    {
        foreach (var file in _files.Values)
        {
            if (file.AcknowledgeLease(clientGuid, key, state) is { } accepted)
            {
                return accepted;
            }
        }

        throw new StatusException(NtStatus.ObjectNameNotFound);
    }

    /// <summary>Breaks the leases on the directory whose entry <paramref name="path"/> changed.</summary>
    public void BreakParent(string path, Requester requester)
    {
        if (Path.GetDirectoryName(path) is { } parent)
        {
            FindFile(parent)?.BreakListings(requester);
        }
    }

    /// <summary>Tells a change to the watches it concerns.</summary>
    public void Record(CompletionFilter kind, params ReadOnlySpan<(string Path, FileAction Action)> entries)
    {
        foreach (var file in _files.Values)
        {
            foreach (var open in file.Opens)
            {
                open.Watch?.Record(kind, entries);
            }
        }

        Changed();
    }

    /// <summary>A directory is to be deleted: its watches have nothing more to wait for.</summary>
    public void MarkDeleted(ServerFile directory)
    {
        foreach (var open in directory.Opens)
        {
            if (open.Watch is { } watch)
            {
                watch.MarkedDeleted = true;
            }
        }

        Changed();
    }

    /// <summary>Releases what an open holds, closes it, and deletes the file when that was asked.</summary>
    public void FinishOpen(Open open)
    {
        open.IsClosed = true;
        open.Session?.Opens.Remove(open.FileId.Volatile);
        Unpark(open);
        open.Pipe?.Dispose();
        open.Handle?.Dispose();
        if (open.File is { } file)
        {
            var delete = file.Close(open, open.DeleteOnClose);
            if (file.Opens.Count == 0)
            {
                _files.Remove(file.Path);
            }

            if (delete)
            {
                Delete(open, file.Path);
            }
        }

        Changed();
    }

    /// <summary>
    /// Closes the disconnected durable opens that a break left without what keeps them durable ([MS-SMB2] 3.3.4.6).
    /// </summary>
    public void CloseLostDurable(ServerFile file)
    {
        foreach (var open in file.Opens.Where(open => open.Session is null && !open.StaysDurable).ToList())
        {
            FinishOpen(open);
        }
    }

    /// <summary>
    /// The opens under a renamed path follow it. What the watches saw before has been recorded under the old one.
    /// </summary>
    public void Renamed(string source, string target)
    {
        var moved = _security
            .Select(entry => (Old: entry.Key, New: FileSystem.RenamedPath(entry.Key, source, target), entry.Value))
            .Where(entry => entry.New is not null)
            .ToList();
        moved.ForEach(entry => _security.Remove(entry.Old));
        _security.Remove(target);
        moved.ForEach(entry => _security[entry.New!] = entry.Value);

        foreach (var file in _files.Values.ToList())
        {
            if (FileSystem.RenamedPath(file.Path, source, target) is not { } path)
            {
                continue;
            }

            _files.Remove(file.Path);
            file.Path = path;
            _files[path] = file;
            foreach (var open in file.Opens)
            {
                if (open.Tree?.Share is { } share && FileSystem.RelativeTo(share.Path, path) is { } relative)
                {
                    open.Relative = relative;
                }

                if (open.Watch is { } watch)
                {
                    watch.Directory = path;
                }
            }
        }
    }

    /// <summary>Takes a session away, with its opens.</summary>
    public void RemoveSession(Session session)
    {
        foreach (var open in session.Opens.Values.ToList())
        {
            FinishOpen(open);
        }

        Sessions.Remove(session.Id);
        session.Dispose();
        Changed();
    }

    /// <summary>
    /// Ends the sessions of a connection that ended ([MS-SMB2] 3.3.7.1). Those with other channels go on, and one of
    /// them takes over the opens of this one. The others close their opens, except the durable ones, which wait for
    /// their client to reclaim them.
    /// </summary>
    public void Disconnect(ServerConnection connection)
    {
        foreach (var session in Sessions.Values.Where(session => session.Channels.ContainsKey(connection)).ToList())
        {
            session.Channels.Remove(connection, out var keys);
            keys?.Dispose();
            var heir = session.Channels.Keys.FirstOrDefault();
            var durable = new List<Open>();
            foreach (var open in session.Opens.Values.ToList())
            {
                if (heir is not null)
                {
                    open.Connection = open.Connection == connection ? heir : open.Connection;
                }
                else if (open.StaysDurable)
                {
                    session.Opens.Remove(open.FileId.Volatile);
                    (open.Session, open.Connection, open.Search) = (null, null, null);
                    durable.Add(open);
                }
            }

            if (heir is not null)
            {
                continue;
            }

            foreach (var open in durable)
            {
                // Breaks in progress end here: what is left may not be enough to stay durable.
                open.File?.SettleDisconnected();
                open.ParkedUntil = Clock.Now + (open.Durable?.Timeout ?? TimeSpan.Zero);
                _parked[open.FileId.Persistent] = open;
                open.Expiration = new Timer(
                    static state => ((ServerState)state!).ExpireParked(),
                    this,
                    open.ParkedUntil - Clock.Now,
                    s_expirationRetry);
            }

            RemoveSession(session);
            foreach (var open in durable.Where(open => !open.StaysDurable && !open.IsClosed))
            {
                FinishOpen(open);
            }
        }

        Changed();
    }

    public Open? FindParked(ulong persistent) => _parked.GetValueOrDefault(persistent);

    /// <summary>A parked open has a session again.</summary>
    public void Unpark(Open open)
    {
        _parked.Remove(open.FileId.Persistent);
        open.Expiration?.Dispose();
        open.Expiration = null;
    }

    /// <summary>Closes what is left when the server stops.</summary>
    public void Clear()
    {
        foreach (var session in Sessions.Values.ToList())
        {
            RemoveSession(session);
        }

        foreach (var open in _parked.Values.ToList())
        {
            FinishOpen(open);
        }
    }

    internal static CompletionFilter NameFilter(bool isDirectory) =>
        isDirectory ? CompletionFilter.DirName : CompletionFilter.FileName;

    /// <summary>Closes the durable opens nobody reclaimed in time ([MS-SMB2] 3.3.6.2).</summary>
    private void ExpireParked()
    {
        lock (Gate)
        {
            foreach (var open in _parked.Values.Where(open => open.ParkedUntil <= Clock.Now).ToList())
            {
                FinishOpen(open);
            }
        }
    }

    private void Delete(Open open, string path)
    {
        try
        {
            if (open.IsDirectory)
            {
                Directory.Delete(path);
            }
            else
            {
                File.Delete(path);
            }
        }
        catch (Exception e) when (FileSystem.IsFailure(e))
        {
            // It stays, and no response is left to say so.
            return;
        }

        BreakParent(path, open.Requester);
        Record(NameFilter(open.IsDirectory), (path, FileAction.Removed));
    }
}
