using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Proxy;

/// <summary>How much of a request a proxy can see and change ([MS-SMB2] 3.1.4.1, 3.1.4.3).</summary>
public enum Visibility
{
    /// <summary>Not signed: the request can be read, rewritten, and denied with an error response.</summary>
    Clear,

    /// <summary>
    /// Signed: the request can be read, but a change breaks its signature, and the client expects a signed answer that
    /// a relay cannot make. Rewriting or denying it ends the connection.
    /// </summary>
    Signed,

    /// <summary>The proxy is the client's server: read, rewrite and deny freely.</summary>
    Terminated,
}

/// <summary>A request from the client.</summary>
public sealed record RequestInfo
{
    public required Command Command { get; init; }

    public ulong MessageId { get; init; }

    public ulong SessionId { get; init; }

    public uint TreeId { get; init; }

    /// <summary>
    /// The share of the tree (<c>\\server\share</c>, as the client named it in its TREE_CONNECT), when the proxy saw it
    /// connected; the share being connected for a TREE_CONNECT.
    /// </summary>
    public string? Share { get; init; }

    /// <summary>
    /// The path in the share: the name of a CREATE, or the name of the open that a request on a handle uses (null when
    /// the proxy did not see it opened). Empty for the root of the share.
    /// </summary>
    public string? Path { get; init; }

    /// <summary>
    /// The request carries <c>SMB2_FLAGS_DFS_OPERATIONS</c>: the name of a CREATE starts with the server and the share,
    /// which a DFS share takes off ([MS-SMB2] 3.3.5.9).
    /// </summary>
    public bool IsDfs { get; init; }

    /// <summary>The server said that the share is a DFS one, when the proxy saw it connected.</summary>
    public bool IsDfsShare { get; init; }

    /// <summary>The handle the request uses, if any.</summary>
    public FileId? FileId { get; init; }

    public Visibility Visibility { get; init; }

    /// <summary>The decoded request; null when it cannot be decoded.</summary>
    public RequestBody? Body { get; init; }

    /// <summary>The share alone (<c>share</c> of <c>\\server\share</c>).</summary>
    public string? ShareName => Share is null ? null : ShareNameOf(Share);

    /// <summary>The share of a tree path: <c>share</c> for <c>\\server\share</c>.</summary>
    public static string ShareNameOf(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return path.TrimStart('\\').Split('\\') is [_, var share, ..] ? share : path;
    }

    /// <summary>
    /// Whether a tree path is just <c>\\server\share</c>: servers may not agree on the share of a longer one.
    /// </summary>
    internal static bool IsTreePath(string path) =>
        path.TrimStart('\\').Split('\\') is [{ Length: > 0 }, { Length: > 0 }] && !path.Contains('/');

    /// <summary>Whether the server of a TREE_CONNECT answered that the share is a DFS one.</summary>
    internal static bool SaysDfs(TreeConnectResponse response) =>
        (response.ShareFlags & (ShareFlags.Dfs | ShareFlags.DfsRoot)) != 0
        || (response.Capabilities & ShareCapabilities.Dfs) != 0;
}

/// <summary>What to do with a request.</summary>
public abstract record Verdict
{
    private Verdict()
    {
    }

    /// <summary>Forward it unchanged.</summary>
    public sealed record Allow : Verdict
    {
        public static Allow Instance { get; } = new();
    }

    /// <summary>Do not forward it: the client gets an error response with this status.</summary>
    public sealed record Deny(NtStatus Status = NtStatus.AccessDenied) : Verdict;

    /// <summary>
    /// Forward this body instead, with the same header. Not for a <see cref="Visibility.Signed"/> request, which is
    /// denied then.
    /// </summary>
    public sealed record Rewrite(RequestBody Body) : Verdict;
}

/// <summary>
/// A frame a relay cannot read: encrypted, compressed with an algorithm it does not know, or SMB1 (other than
/// NEGOTIATE).
/// </summary>
/// <param name="IsEncrypted">Encrypted, rather than SMB1 or compressed.</param>
/// <param name="SessionId">The session of an encrypted frame.</param>
public sealed record OpaqueFrame(bool IsEncrypted, ulong? SessionId);

/// <summary>
/// The decisions of a proxy on one connection. The proxy calls it for one request at a time. Its defaults let
/// everything through.
/// </summary>
public interface IRequestFilter
{
    /// <summary>Allows, denies or rewrites a request.</summary>
    Verdict OnRequest(RequestInfo request) => Verdict.Allow.Instance;

    /// <summary>Whether to forward a frame of the client that the relay cannot read; else the connection
    /// ends.</summary>
    bool OnOpaqueFrame(OpaqueFrame frame) => true;

    /// <summary>Hears the status of the final response to a forwarded request.</summary>
    void OnResponse(RequestInfo request, NtStatus status)
    {
    }
}

/// <summary>A filter that lets everything through.</summary>
public sealed class AllowAll : IRequestFilter;

/// <summary>The handles in requests.</summary>
internal static class RequestHandles
{
    public static FileId? HandleOf(RequestBody? body) => body switch
    {
        CloseRequest r => r.FileId,
        FlushRequest r => r.FileId,
        ReadRequest r => r.FileId,
        WriteRequest r => r.FileId,
        LockRequest r => r.FileId,
        IoctlRequest r => r.FileId,
        QueryDirectoryRequest r => r.FileId,
        ChangeNotifyRequest r => r.FileId,
        QueryInfoRequest r => r.FileId,
        SetInfoRequest r => r.FileId,
        _ => null,
    };

    /// <summary>The request on another handle, in place of the <see cref="FileId.Related"/> of a compound.</summary>
    public static RequestBody WithHandle(RequestBody body, FileId fileId) => body switch
    {
        CloseRequest r => r with { FileId = fileId },
        FlushRequest r => r with { FileId = fileId },
        ReadRequest r => r with { FileId = fileId },
        WriteRequest r => r with { FileId = fileId },
        LockRequest r => r with { FileId = fileId },
        IoctlRequest r => r with { FileId = fileId },
        QueryDirectoryRequest r => r with { FileId = fileId },
        ChangeNotifyRequest r => r with { FileId = fileId },
        QueryInfoRequest r => r with { FileId = fileId },
        SetInfoRequest r => r with { FileId = fileId },
        _ => body,
    };
}
