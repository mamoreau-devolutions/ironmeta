using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Proxy;

/// <summary>A filter from rules, as a gateway configures one, which denies what they do not allow.</summary>
/// <remarks>
/// An encrypted session (<c>SMB2_SESSION_FLAG_ENCRYPT_DATA</c>) hides every request after SESSION_SETUP from a relay,
/// so that no rule on shares and paths can be enforced: terminate the client's session instead
/// (<see cref="SmbProxy"/>).
/// </remarks>
public sealed class SmbPolicy : IRequestFilter
{
    /// <summary><c>FileRenameInformationEx</c> and <c>FileLinkInformationEx</c> ([MS-FSCC] 2.4.43, 2.4.28).</summary>
    private const FileInformationClass RenameEx = (FileInformationClass)65;

    private const FileInformationClass LinkEx = (FileInformationClass)72;

    private const FileInformationClass Link = (FileInformationClass)11;

    /// <summary>
    /// The control codes a client needs on any share: validation of the negotiation, DFS referrals, network interfaces,
    /// and what named pipes use.
    /// </summary>
    public static IReadOnlyList<ControlCode> BaselineControlCodes { get; } =
    [
        ControlCode.ValidateNegotiateInfo,
        ControlCode.DfsGetReferrals,
        ControlCode.DfsGetReferralsEx,
        ControlCode.QueryNetworkInterfaceInfo,
        ControlCode.PipeTransceive,
        ControlCode.PipeWait,
    ];

    /// <summary>Allows any share.</summary>
    public bool AllowAnyShare { get; init; }

    /// <summary>
    /// The shares allowed, by name, case-insensitively. <c>IPC$</c> is one like the others: allow it for named pipes.
    /// </summary>
    public IReadOnlyList<string> Shares { get; init; } = [];

    /// <summary>The only named pipes that may be opened on <c>IPC$</c>; any when null.</summary>
    public IReadOnlyList<string>? Pipes { get; init; }

    /// <summary>
    /// The only paths that may be opened on a disk share, when not null: <c>docs</c> allows <c>docs</c> and
    /// <c>docs\a.txt</c>, not <c>docs2</c>. The root of the share stays reachable, to list it. Setting a reparse point,
    /// which could lead out of a prefix, is denied unless <see cref="ControlCodes"/> allows it.
    /// </summary>
    public IReadOnlyList<string>? PathPrefixes { get; init; }

    /// <summary>
    /// Denies opening for writing or deleting, creating, overwriting, WRITE, SET_INFO and copies by the server, except on
    /// named pipes.
    /// </summary>
    public bool ReadOnly { get; init; }

    /// <summary>
    /// Commands refused outright. Refusing WRITE refuses the copies by the server too
    /// (<see cref="ControlCode.SrvCopyChunk"/>, <see cref="ControlCode.SrvCopyChunkWrite"/>).
    /// </summary>
    public IReadOnlyList<Command> DeniedCommands { get; init; } = [];

    /// <summary>
    /// The only control codes allowed, besides <see cref="BaselineControlCodes"/>; any when null.
    /// </summary>
    public IReadOnlyList<ControlCode>? ControlCodes { get; init; }

    /// <summary>Lets the frames through that cannot be read; else they end the connection.</summary>
    public bool AllowOpaqueFrames { get; init; }

    public Verdict OnRequest(RequestInfo request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return IsAllowed(request) ? Verdict.Allow.Instance : new Verdict.Deny();
    }

    public bool OnOpaqueFrame(OpaqueFrame frame) => AllowOpaqueFrames;

    private bool IsAllowed(RequestInfo request)
    {
        // CANCEL is never denied: it carries the message id of the request it cancels, and an error in answer to it
        // would be taken for the response to that request.
        if ((DeniedCommands.Contains(request.Command) && request.Command != Command.Cancel) || request.Body is null)
        {
            return false;
        }

        switch (request.Body)
        {
            case NegotiateRequest or SessionSetupRequest or LogoffRequest or EchoRequest or CancelRequest
                or TreeDisconnectRequest or OplockBreakAcknowledgment or LeaseBreakAcknowledgment:
                return true;
            case TreeConnectRequest connect:
                return IsShareAllowed(connect.Path);
        }

        if (!IsShareAllowed(request.Share))
        {
            return false;
        }

        var isPipe = "IPC$".Equals(request.ShareName, StringComparison.OrdinalIgnoreCase);
        return request.Body switch
        {
            CreateRequest create when isPipe =>
                Pipes?.Any(pipe => Same(Normalize(pipe), Normalize(create.Name))) != false,
            CreateRequest create => IsCreateAllowed(create.Name, request) && !(ReadOnly && Writes(create)),

            // The root of the share stays reachable; watching the tree under it would tell of every path in the share.
            ChangeNotifyRequest notify => PathPrefixes is null || isPipe
                || (notify.Flags & ChangeNotifyFlags.WatchTree) == 0 || !MayBeRoot(request),
            WriteRequest or SetInfoRequest when ReadOnly && !isPipe => false,
            SetInfoRequest set => IsTargetAllowed(set),
            IoctlRequest { ControlCode: ControlCode.SrvCopyChunk or ControlCode.SrvCopyChunkWrite }
                when ReadOnly || DeniedCommands.Contains(Command.Write) => false,
            IoctlRequest ioctl when ControlCodes is { } codes =>
                codes.Contains(ioctl.ControlCode) || BaselineControlCodes.Contains(ioctl.ControlCode),

            // A junction or a link under a prefix would lead the server out of it.
            IoctlRequest { ControlCode: ControlCode.SetReparsePoint } => PathPrefixes is null,
            _ => true,
        };
    }

    private bool IsShareAllowed(string? path) => path is null
        ? AllowAnyShare
        : RequestInfo.IsTreePath(path) && (AllowAnyShare
            || Shares.Any(share => Same(share.TrimStart('\\'), RequestInfo.ShareNameOf(path))));

    private bool IsPathAllowed(string path)
    {
        if (PathPrefixes is null)
        {
            return true;
        }

        path = Normalize(path);

        // Servers that resolve ".." (Samba) would leave the prefix: no component made of dots at all.
        if (Array.Exists(path.Split('\\'), part => part.Length != 0 && part.AsSpan().TrimEnd(". ").IsEmpty))
        {
            return false;
        }

        return path.Length == 0 || PathPrefixes.Select(Normalize).Any(prefix => Same(path, prefix)
            || path.StartsWith(prefix + '\\', StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// The name of a CREATE. In a DFS operation a DFS share takes the first two components (<c>server\share</c>) off,
    /// and any other share takes the name as it is: both readings must be allowed, unless the server said that the
    /// share is a DFS one and the name starts with it.
    /// </summary>
    private bool IsCreateAllowed(string name, RequestInfo request)
    {
        if (!request.IsDfs)
        {
            return IsPathAllowed(name);
        }

        var parts = PartsOf(name);
        return IsPathAllowed(string.Join('\\', parts.Skip(2)))
            && ((request.IsDfsShare && StartsWithShare(parts, request)) || IsPathAllowed(name));
    }

    /// <summary>Whether the open that a request uses may be the root of its share.</summary>
    private static bool MayBeRoot(RequestInfo request)
    {
        if (request.Path is null)
        {
            return true;
        }

        var parts = PartsOf(request.Path);
        return parts.Length == 0 || (parts.Length == 2 && StartsWithShare(parts, request));
    }

    private static bool StartsWithShare(string[] parts, RequestInfo request) =>
        parts.Length >= 2 && request.ShareName is { } share && Same(parts[1], share);

    /// <summary>A rename or a hard link names a second path, which must be allowed too.</summary>
    private bool IsTargetAllowed(SetInfoRequest set)
    {
        if (set.InfoType != InfoType.File
            || (FileInformationClass)set.FileInfoClass
                is not (FileInformationClass.Rename or Link or RenameEx or LinkEx))
        {
            return true;
        }

        try
        {
            // The name is at the same place in all four.
            var reader = new WireReader(set.Buffer.Span);
            return IsPathAllowed(FileRenameInformation.Decode(ref reader).FileName);
        }
        catch (WireFormatException)
        {
            return false;
        }
    }

    /// <summary>Whether a CREATE may change the file system.</summary>
    private static bool Writes(CreateRequest create)
    {
        const AccessMask Write = AccessMask.FileWriteData | AccessMask.FileAppendData | AccessMask.FileWriteEa
            | AccessMask.FileWriteAttributes | AccessMask.FileDeleteChild | AccessMask.Delete | AccessMask.WriteDac
            | AccessMask.WriteOwner | AccessMask.GenericWrite | AccessMask.GenericAll | AccessMask.MaximumAllowed;
        return (create.DesiredAccess & Write) != 0
            || create.CreateDisposition != CreateDisposition.Open
            || (create.CreateOptions & CreateOptions.DeleteOnClose) != 0;
    }

    private static string Normalize(string path) => path.Replace('/', '\\').Trim('\\');

    private static string[] PartsOf(string path) =>
        Normalize(path).Split('\\', StringSplitOptions.RemoveEmptyEntries);

    private static bool Same(string left, string right) => left.Equals(right, StringComparison.OrdinalIgnoreCase);
}
