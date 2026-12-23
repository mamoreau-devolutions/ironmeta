using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb.Proxy;

/// <summary>
/// The relay of one client connection to one server connection, without the I/O: it follows the trees and opens, and
/// applies a filter to every request it can read.
/// </summary>
/// <remarks>
/// It forwards every frame byte for byte unless the filter denies or rewrites a request. A denied request that is not
/// signed goes to the server as an ECHO with the same message id and credit charge, so that both sides keep the same
/// message sequence and credits, and the client gets an error response with the credits the server granted. A denied or
/// rewritten request that is signed ends the connection. It is not for concurrent use.
/// </remarks>
public sealed class SmbRelay
{
    /// <summary>The command of an SMB1 NEGOTIATE.</summary>
    private const byte Smb1Negotiate = 0x72;

    /// <summary>What a request without an answer costs on top of its bytes.</summary>
    private const int PendingCost = 1024;

    private readonly IRequestFilter _filter;
    private readonly Dictionary<(ulong SessionId, uint TreeId), Tree> _trees = [];
    private readonly Dictionary<FileId, Open> _opens = [];
    private readonly Dictionary<ulong, Pending> _pending = [];
    private long _pendingSize;

    /// <summary>The client sent something that cannot be read: no telling whether it is answered.</summary>
    private bool _isOpaque;

    /// <summary>An SMB1 NEGOTIATE went to the server, which has said nothing since.</summary>
    private bool _isNegotiating;

    public SmbRelay(IRequestFilter filter)
    {
        ArgumentNullException.ThrowIfNull(filter);
        _filter = filter;
    }

    /// <summary>
    /// The bytes of the requests without an answer that the relay keeps: 8192 credits, the most a Windows server
    /// grants, of 64 KiB each.
    /// </summary>
    internal long MaxPending { get; init; } = 8192 * 65536;

    /// <summary>The server answered every request, as far as the relay can tell: nothing more is due to the client.</summary>
    internal bool IsAnswered => _pending.Count == 0 && !_isOpaque && !_isNegotiating;

    /// <summary>
    /// What to send the server for a frame of the client (each without its transport header); null to close both
    /// connections, because a signed request was denied or a frame that cannot be read refused.
    /// </summary>
    /// <exception cref="WireFormatException">The client broke the protocol.</exception>
    public byte[]? FromClient(byte[] frame)
    {
        var kind = FrameKinds.Detect(frame);
        switch (kind)
        {
            case FrameKind.Smb2:
                return FilterRequests(frame, frame);

            // One that is not encrypted is read like any other, and forwarded as it came unless the filter changes it.
            case FrameKind.Compressed when Decompress(frame) is { } plain:
                return FilterRequests(plain, frame);

            // It may open an SMB2 connection ([MS-SMB2] 3.3.5.3).
            case FrameKind.Smb1 when frame.Length > 4 && frame[4] == Smb1Negotiate:
                _isNegotiating = true;
                return frame;
            default:
                _isOpaque = true;
                var encrypted = kind == FrameKind.Transform;
                var opaque = new OpaqueFrame(
                    encrypted, encrypted ? EncryptionKey.TransformSessionId(frame) : null);
                return _filter.OnOpaqueFrame(opaque) ? frame : null;
        }
    }

    /// <summary>What to send the client for a frame of the server.</summary>
    /// <exception cref="WireFormatException">The server broke the protocol.</exception>
    public byte[] FromServer(byte[] frame)
    {
        _isNegotiating = false;
        byte[] plain;
        switch (FrameKinds.Detect(frame))
        {
            case FrameKind.Smb2:
                plain = frame;
                break;
            case FrameKind.Compressed when Decompress(frame) is { } decompressed:
                plain = decompressed;
                break;
            default:
                return frame;
        }

        var changed = false;
        var rebuilt = new List<byte[]>();
        foreach (var raw in Framing.SplitCompound(plain))
        {
            var header = Header.Decode(raw.Span);
            if (Take(header.MessageId) is not { } pending)
            {
                rebuilt.Add(Detach(raw));
                continue;
            }

            if (pending.Denied is { } status)
            {
                changed = true;
                var reply = new Header(pending.Info.Command)
                {
                    CreditCharge = pending.CreditCharge,
                    Status = status,
                    Credits = header.Credits,
                    MessageId = header.MessageId,
                    TreeId = pending.Info.TreeId,
                    SessionId = pending.Info.SessionId,
                };
                rebuilt.Add(new ResponseMessage(reply, new ErrorResponse()).Encode());
                continue;
            }

            if (header is { Status: NtStatus.Pending, IsAsync: true })
            {
                // The final response is still to come.
                Keep(header.MessageId, pending);
            }
            else
            {
                Learn(pending.Info, header, raw);
                _filter.OnResponse(pending.Info, header.Status);
            }

            rebuilt.Add(Detach(raw));
        }

        return changed ? Chain(rebuilt) : frame;
    }

    /// <summary>
    /// The requests of <paramref name="plain"/>, which came as <paramref name="original"/> (the same, or compressed).
    /// </summary>
    private byte[]? FilterRequests(byte[] plain, byte[] original)
    {
        var messages = Framing.SplitCompound(plain);
        var requests = new List<Decided>(messages.Count);
        foreach (var raw in messages)
        {
            var request = Decide(raw, requests.Count == 0 ? null : requests[^1]);
            requests.Add(request);
        }

        if (requests.TrueForAll(request => request.Verdict is Verdict.Allow))
        {
            requests.ForEach(request => Remember(request, request.Info));
            return original;
        }

        if (requests.Exists(request => request.Info.Visibility == Visibility.Signed))
        {
            return null;
        }

        var rebuilt = new List<byte[]>(requests.Count);
        foreach (var request in requests)
        {
            var header = Header.Decode(request.Raw.Span);
            switch (request.Verdict)
            {
                case Verdict.Rewrite(var body):
                    header.NextCommand = 0;
                    rebuilt.Add(body.EncodeRequest(header));
                    var handle = RequestHandles.HandleOf(body);
                    Remember(request, request.Info with
                    {
                        FileId = handle is null || handle == FileId.Related ? request.Info.FileId : handle,
                        Body = body,
                    });
                    break;
                case Verdict.Deny(var status):
                    rebuilt.Add(new EchoRequest().EncodeRequest(new Header(Command.Echo)
                    {
                        CreditCharge = header.CreditCharge,
                        Credits = header.Credits,
                        MessageId = header.MessageId,
                    }));
                    var denied = request.Info with { SessionId = header.SessionId, TreeId = header.TreeId };
                    Keep(header.MessageId, new Pending(denied)
                    {
                        Denied = status,
                        CreditCharge = header.CreditCharge,
                    });
                    break;
                default:
                    rebuilt.Add(Detach(request.Raw));
                    Remember(request, request.Info);
                    break;
            }
        }

        // The messages that are still related follow the one they relate to: a denied request takes its followers
        // along.
        return Chain(rebuilt);
    }

    private Decided Decide(ReadOnlyMemory<byte> raw, Decided? previous)
    {
        var header = Header.Decode(raw.Span);
        if (!header.IsKnownCommand)
        {
            throw new WireFormatException($"unknown command 0x{(ushort)header.Command:X4}");
        }

        if (!header.IsRelated)
        {
            previous = null;
        }
        else if (previous?.Info.Command == Command.Cancel)
        {
            // Servers may relate it to the request before the CANCEL, or not: no telling what it is about.
            throw new WireFormatException("a request related to a CANCEL");
        }
        else if (previous is not null)
        {
            // [MS-SMB2] 3.3.5.2.7.2: related requests use the session and the tree of the previous one.
            (header.SessionId, header.TreeId) = (previous.Info.SessionId, previous.Info.TreeId);
        }

        RequestBody? body = null;
        try
        {
            body = RequestMessage.Decode(raw).Body;
        }
        catch (WireFormatException)
        {
            // The filter decides on requests it cannot read, too.
        }

        var info = Describe(header, body);

        // The server uses the tree that a TREE_CONNECT before it connects, whose id is not known yet, whatever the
        // header says.
        var connects = header.Command == Command.TreeConnect;
        if (!connects && previous is { Connects: true })
        {
            connects = true;
            info = info with { Share = previous.Info.Share, IsDfsShare = false };
        }

        ulong? opener = header.Command == Command.Create ? header.MessageId : null;
        if (previous is not null && info.FileId == FileId.Related)
        {
            // The handle of the previous request, unless a CREATE of this frame opens it.
            info = info with { Path = previous.Info.Path, FileId = previous.Info.FileId ?? info.FileId };
            opener = previous.Opener;
        }

        // A related request after a denied one fails with it.
        var verdict = previous?.Verdict is Verdict.Deny denied ? denied : _filter.OnRequest(info);
        return new Decided(raw, info, verdict, opener, connects);
    }

    private RequestInfo Describe(in Header header, RequestBody? body)
    {
        var handle = RequestHandles.HandleOf(body);
        var open = handle is { } id ? _opens.GetValueOrDefault(id) : null;
        var tree = _trees.GetValueOrDefault((header.SessionId, header.TreeId));
        return new RequestInfo
        {
            Command = header.Command,
            MessageId = header.MessageId,
            SessionId = header.SessionId,
            TreeId = header.TreeId,
            Share = body is TreeConnectRequest connect
                ? connect.Path
                : tree?.Share ?? open?.Share,
            Path = body is CreateRequest create ? create.Name : open?.Path,
            IsDfs = (header.Flags & HeaderFlags.DfsOperations) != 0,
            IsDfsShare = tree?.IsDfs ?? false,
            FileId = handle,
            Visibility = header.IsSigned ? Visibility.Signed : Visibility.Clear,
            Body = body,
        };
    }

    private void Remember(Decided request, RequestInfo info)
    {
        if (info.Command != Command.Cancel)
        {
            Keep(info.MessageId, new Pending(info) { Opener = request.Opener, Size = request.Raw.Length });
        }
    }

    /// <summary>
    /// Fails when there would be too many: a server that answers nothing has no say in what the relay holds.
    /// </summary>
    private void Keep(ulong messageId, Pending request)
    {
        Take(messageId);
        _pendingSize += request.Size + PendingCost;
        if (_pendingSize > MaxPending)
        {
            throw new WireFormatException("too many requests without an answer");
        }

        _pending.Add(messageId, request);
    }

    private Pending? Take(ulong messageId)
    {
        if (_pending.Remove(messageId, out var request))
        {
            _pendingSize -= request.Size + PendingCost;
        }

        return request;
    }

    /// <summary>Follows the trees and opens from a final response.</summary>
    private void Learn(RequestInfo request, in Header header, ReadOnlyMemory<byte> raw)
    {
        var tree = (request.SessionId, request.TreeId);
        switch (request.Command)
        {
            case Command.Logoff:
                Forget(_trees, (key, _) => key.SessionId == request.SessionId);
                Forget(_opens, (_, open) => open.Tree.SessionId == request.SessionId);
                break;
            case Command.TreeConnect when header.Status.IsSuccess() && request.Share is { } share:
                _trees[(header.SessionId, header.TreeId)] =
                    new Tree(share, BodyOf(raw) is TreeConnectResponse connected && RequestInfo.SaysDfs(connected));
                break;
            case Command.TreeDisconnect:
                _trees.Remove(tree);
                Forget(_opens, (_, open) => open.Tree == tree);
                break;
            case Command.Create when header.Status.IsSuccess() && BodyOf(raw) is CreateResponse { FileId: var created }:
                _opens[created] = new Open(request.Share, request.Path ?? "", tree);

                // The requests of its compound that use the handle it opened.
                foreach (var pending in _pending.Values.Where(pending => pending.Opener == request.MessageId))
                {
                    pending.Info = pending.Info with { FileId = created };
                }

                break;
            case Command.Close when request.FileId is { } closed:
                _opens.Remove(closed);
                break;
        }
    }

    private static ResponseBody? BodyOf(ReadOnlyMemory<byte> raw)
    {
        try
        {
            return ResponseMessage.Decode(raw).Body;
        }
        catch (WireFormatException)
        {
            // The client finds out itself.
            return null;
        }
    }

    private static void Forget<TKey, TValue>(Dictionary<TKey, TValue> table, Func<TKey, TValue, bool> matches)
        where TKey : notnull
    {
        foreach (var (key, value) in table)
        {
            if (matches(key, value))
            {
                table.Remove(key);
            }
        }
    }

    /// <summary>
    /// A message of a compound with <c>NextCommand</c> cleared, to be chained again. Only for frames the relay changes,
    /// which are not signed: a signature covers <c>NextCommand</c>.
    /// </summary>
    private static byte[] Detach(ReadOnlyMemory<byte> raw)
    {
        var message = raw.ToArray();
        message.AsSpan(Header.NextCommandOffset, sizeof(uint)).Clear();
        return message;
    }

    private static byte[] Chain(List<byte[]> messages)
    {
        Framing.ChainCompound(messages);
        return Compound.Join(messages);
    }

    /// <summary>
    /// Decompresses a frame that is not encrypted; null when that fails. The relay does not track what the connection
    /// negotiated: it accepts every algorithm it knows, and leaves the checks to the peers.
    /// </summary>
    private static byte[]? Decompress(ReadOnlySpan<byte> frame)
    {
        try
        {
            var plain = CompressionContext.Supported.DecompressMessage(frame, Framing.MaxTransportFrame);
            return FrameKinds.Detect(plain) == FrameKind.Smb2 ? plain : null;
        }
        catch (WireFormatException)
        {
            return null;
        }
    }

    private sealed record Open(string? Share, string Path, (ulong SessionId, uint TreeId) Tree);

    /// <param name="Raw">The message.</param>
    /// <param name="Info">The request.</param>
    /// <param name="Verdict">What the filter said.</param>
    /// <param name="Opener">
    /// The CREATE of the same frame that opens the handle the request uses: which one, is known when it is answered.
    /// </param>
    /// <param name="Connects">Connects a tree, or is related to a request that does.</param>
    private sealed record Decided(
        ReadOnlyMemory<byte> Raw, RequestInfo Info, Verdict Verdict, ulong? Opener, bool Connects);

    /// <param name="Share">The path of the share, as the client gave it.</param>
    /// <param name="IsDfs">Whether the server said that the share is a DFS one.</param>
    private sealed record Tree(string Share, bool IsDfs);

    /// <summary>A request whose final response is still to come.</summary>
    private sealed class Pending(RequestInfo info)
    {
        public RequestInfo Info { get; set; } = info;

        public ulong? Opener { get; init; }

        /// <summary>Replaced with an ECHO, whose response becomes an error with this status.</summary>
        public NtStatus? Denied { get; init; }

        public ushort CreditCharge { get; init; }

        public int Size { get; init; }
    }
}

internal static class Compound
{
    /// <summary>The messages of a chain as one frame.</summary>
    public static byte[] Join(IReadOnlyList<byte[]> messages)
    {
        if (messages is [var only])
        {
            return only;
        }

        var frame = new byte[messages.Sum(message => message.Length)];
        var position = 0;
        foreach (var message in messages)
        {
            message.CopyTo(frame, position);
            position += message.Length;
        }

        return frame;
    }
}
