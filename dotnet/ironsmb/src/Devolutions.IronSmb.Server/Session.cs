using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Microsoft.Win32.SafeHandles;

namespace Devolutions.IronSmb.Server;

/// <summary>A session, which belongs to all the connections bound to it ([MS-SMB2] 3.3.1.8).</summary>
internal sealed class Session(ulong id) : IDisposable
{
    public ulong Id { get; } = id;

    /// <summary>Present while an authentication is in progress.</summary>
    public Acceptor? Acceptor { get; set; }

    public PreauthHash Preauth { get; set; } = new();

    public SessionKeys? Keys { get; set; }

    /// <summary>Whether it is that of a guest or of nobody, which nothing protects.</summary>
    public bool IsUnproven { get; set; }

    public bool SigningRequired { get; set; }

    public bool EncryptData { get; set; }

    public string User { get; set; } = "";

    public Dictionary<uint, TreeConnect> Trees { get; } = [];

    public uint NextTreeId { get; set; } = 1;

    /// <summary>The opens, by the volatile part of their id.</summary>
    public Dictionary<ulong, Open> Opens { get; } = [];

    public TimeSpan? ExpiresAt { get; set; }

    /// <summary>
    /// The connections bound to the session ([MS-SMB2] 3.3.1.14), with the keys that sign its messages on each: null
    /// for the connection that set the session up, which uses the session's.
    /// </summary>
    public Dictionary<ServerConnection, SessionKeys?> Channels { get; } = [];

    /// <summary>The dialect of the connection that set the session up, which bindings must match.</summary>
    public required Dialect Dialect { get; init; }

    public required Guid ClientGuid { get; init; }

    public bool IsValid => Acceptor is null && Keys is not null;

    /// <summary>A reauthentication is in progress: the session keeps its keys.</summary>
    public bool IsReauthenticating => Acceptor is not null && Keys is not null;

    public bool IsExpired => ExpiresAt is { } time && Clock.Now >= time;

    /// <summary>
    /// What signs the session's messages on a connection; the session's own when it is no channel yet (a binding in
    /// progress).
    /// </summary>
    public Signer? SignerOf(ServerConnection connection) =>
        (Channels.GetValueOrDefault(connection) ?? Keys)?.Signer;

    public void Dispose()
    {
        Acceptor?.Dispose();
        Keys?.Dispose();
        foreach (var keys in Channels.Values)
        {
            keys?.Dispose();
        }
    }
}

/// <summary>A connected share; none for <c>IPC$</c>.</summary>
internal sealed record TreeConnect(uint Id, SmbShare? Share, bool Encrypt);

/// <summary>What makes an open durable, and what reclaiming it must match.</summary>
internal sealed record DurableInfo
{
    /// <summary>Version 2: the <c>CreateGuid</c> of the CREATE.</summary>
    public Guid? CreateGuid { get; init; }

    public TimeSpan Timeout { get; init; }

    public required string User { get; init; }

    /// <summary>
    /// Persistent (on a continuously available share): durable whatever its oplock or lease.
    /// </summary>
    public bool Persistent { get; init; }
}

/// <summary>An open file, directory or named pipe ([MS-SMB2] 3.3.1.10).</summary>
internal sealed class Open
{
    /// <summary>
    /// Its volatile part is the key in <see cref="Session.Opens"/>. The parts differ once a durable open is reclaimed.
    /// </summary>
    public FileId FileId { get; set; }

    /// <summary>Null while a durable open waits for its client.</summary>
    public Session? Session { get; set; }

    public TreeConnect? Tree { get; set; }

    /// <summary>
    /// The connection that the open's break notifications go to; another channel of the session takes over when it
    /// goes.
    /// </summary>
    public ServerConnection? Connection { get; set; }

    public Guid ClientGuid { get; set; }

    /// <summary>Null for a pipe, which has a <see cref="Pipe"/>.</summary>
    public ServerFile? File { get; init; }

    public OpenPipe? Pipe { get; init; }

    /// <summary>
    /// The path relative to the root of the share, <c>\</c>-separated and empty for the root.
    /// </summary>
    public string Relative { get; set; } = "";

    public SafeFileHandle? Handle { get; init; }

    public bool IsDirectory { get; init; }

    /// <summary>
    /// Takes part in the sharing and caching of its file: a file, or a directory with a lease.
    /// </summary>
    public bool IsTracked { get; init; } = true;

    public AccessMask Access { get; init; }

    public ShareAccess ShareAccess { get; init; }

    public OplockLevel Oplock { get; set; }

    public Break<OplockLevel>? OplockBreak { get; set; }

    public Lease? Lease { get; set; }

    /// <summary>The lease of the parent directory that the open's client has.</summary>
    public Guid? ParentKey { get; set; }

    public bool EncryptBreaks { get; set; }

    public bool DeleteOnClose { get; set; }

    public DurableInfo? Durable { get; set; }

    /// <summary>When a durable open whose connection is gone closes.</summary>
    public TimeSpan ParkedUntil { get; set; }

    public Timer? Expiration { get; set; }

    /// <summary>The directory enumeration in progress.</summary>
    public Search? Search { get; set; }

    /// <summary>The change notifications of a directory, from its first CHANGE_NOTIFY.</summary>
    public Watch? Watch { get; set; }

    /// <summary>
    /// <c>Open.CreateGuid</c> while <c>Open.IsReplayEligible</c> ([MS-SMB2] 3.3.5.9.10): a replayed CREATE with this
    /// <c>CreateGuid</c> gets this open back.
    /// </summary>
    public Guid? ReplayGuid { get; set; }

    public LockSequences LockSequences { get; } = new();

    /// <summary><c>Open.ChannelSequence</c> ([MS-SMB2] 3.3.5.2.10).</summary>
    public ushort ChannelSequence { get; set; }

    /// <summary>
    /// <c>Open.OutstandingRequestCount</c>: requests with <see cref="ChannelSequence"/> not answered yet.
    /// </summary>
    public int Outstanding { get; set; }

    /// <summary>
    /// <c>Open.OutstandingPreRequestCount</c>: requests with an older sequence not answered yet.
    /// </summary>
    public int OutstandingPre { get; set; }

    public bool IsClosed { get; set; }

    public Requester Requester => new(ClientGuid, Lease?.Key, ParentKey);

    /// <summary>
    /// Whether the open keeps what a durable one needs: it is persistent, or has a batch oplock or a lease with handle
    /// caching ([MS-SMB2] 3.3.5.9.7).
    /// </summary>
    public bool StaysDurable => Durable is { } durable
        && (durable.Persistent || Oplock == OplockLevel.Batch || (Lease?.State & LeaseState.Handle) is not (null or 0));
}

/// <summary>A directory enumeration.</summary>
internal sealed record Search(string Pattern, List<DirectoryEntry> Entries)
{
    public int Position { get; set; }
}
