using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>Frames and compounds, the checks of the requests, and the protection of the responses.</summary>
internal sealed partial class ServerConnection
{
    private Negotiated? _negotiated;

    /// <summary>The preauthentication hash of the connection (3.1.1).</summary>
    private PreauthHash _preauth = new();

    /// <summary>
    /// The sessions that the current frame logged off, which go once its responses are sealed.
    /// </summary>
    private readonly List<Session> _loggedOff = [];

    /// <summary>Handles a frame; returns the response, if there is one.</summary>
    private async ValueTask<byte[]?> HandleFrameAsync(byte[] frame)
    {
        ulong? encryptedSession;
        List<ReadOnlyMemory<byte>> messages;
        var state = new CompoundState();
        var outgoing = new List<Outgoing>();
        lock (_state.Gate)
        {
            if (frame.AsSpan().StartsWith(Header.Smb1ProtocolId))
            {
                return NegotiateSmb1(frame);
            }

            (var plain, encryptedSession) = Unwrap(frame);
            messages = Split(plain, encryptedSession);
            if (messages is [var only] && Header.Decode(only.Span) is { Command: Command.Cancel } cancel)
            {
                return Cancel(cancel, only.Span);
            }

            // The whole chain is paid with the credits the client holds now: it does not have those that its responses
            // grant yet.
            var charged = messages.Select(message => Header.Decode(message.Span))
                .Where(header => header.Command != Command.Cancel)
                .Sum(header => Math.Max((int)header.CreditCharge, 1));
            if (charged > _window.Credits)
            {
                throw new SmbDisconnectException("requests beyond the credits granted");
            }
        }

        var index = 0;
        AuthenticationStep? step = null;
        SecurityStep? result = null;
        while (true)
        {
            lock (_state.Gate)
            {
                if (step is not null)
                {
                    // One whose session ended in the meantime is no longer wanted.
                    var wanted = step.Acceptor.End();
                    var reply = wanted
                        ? Attempt(() => step.Complete(result))!
                        : Reply.Error(NtStatus.UserSessionDeleted);
                    outgoing.Add(Respond(reply, state));
                    step = null;
                    index++;
                }

                while (index < messages.Count && step is null)
                {
                    if (Handle(messages[index], encryptedSession is not null, messages.Count > 1, state) is { } reply)
                    {
                        if (reply.Step is not null)
                        {
                            step = reply.Step;
                            break;
                        }

                        outgoing.Add(Respond(reply, state));
                    }

                    index++;
                }

                if (step is null)
                {
                    var response = outgoing.Count == 0 ? null : Seal(outgoing, encryptedSession);
                    foreach (var session in _loggedOff)
                    {
                        _state.RemoveSession(session);
                    }

                    _loggedOff.Clear();
                    return response;
                }
            }

            try
            {
                result = await step.Acceptor.StepAsync(step.Token, _closing.Token).ConfigureAwait(false);
            }
            catch (SecurityContextException)
            {
                result = null;
            }
            catch
            {
                lock (_state.Gate)
                {
                    step.Acceptor.End();
                }

                throw;
            }
        }
    }

    /// <summary>Decrypts and decompresses a frame; also returns the session whose key decrypted it.</summary>
    private (ReadOnlyMemory<byte> Plain, ulong? EncryptedSession) Unwrap(byte[] frame)
    {
        switch (Checked(() => FrameKinds.Detect(frame), "unrecognized frame"))
        {
            case FrameKind.Smb2:
                return (frame, null);
            case FrameKind.Compressed:
                return (Decompress(frame), null);
            default:
                var sessionId = EncryptionKey.TransformSessionId(frame)
                    ?? throw new SmbDisconnectException("short transform header");
                var key = FindSession(sessionId)?.Keys?.ClientToServer
                    ?? throw new SmbDisconnectException("encrypted message for an unknown session");
                var plain = Checked(() => key.Decrypt(frame), "decryption failed");

                // A compressed message inside an encrypted one ([MS-SMB2] 3.3.5.2.1.1).
                return (plain.AsSpan().StartsWith(TransformHeader.CompressionProtocolId) ? Decompress(plain) : plain,
                    sessionId);
        }
    }

    /// <summary>
    /// The answer to an SMB1 NEGOTIATE that offers SMB2 ([MS-SMB2] 3.3.5.3): the client negotiates again, in SMB2,
    /// unless SMB 2.0.2 is all there is.
    /// </summary>
    private byte[] NegotiateSmb1(byte[] frame)
    {
        if (NegotiateRequest.FromSmb1(frame) is not { } request)
        {
            throw new SmbDisconnectException("SMB1 is not supported");
        }

        if (_negotiated is not null || !_window.Take(0, 1))
        {
            throw new SmbDisconnectException("an SMB1 NEGOTIATE on a connection that has begun");
        }

        var reply = request.Dialects.Contains(Dialect.Wildcard) && _options.Dialects.Any(ours => ours >= Dialect.Smb21)
            ? new Reply(WildcardResponse())
            : Negotiate(request);
        if (reply.Status != NtStatus.Success)
        {
            throw new SmbDisconnectException("SMB1 is not supported");
        }

        var header = new Header(Command.Negotiate) { Flags = HeaderFlags.ServerToRedir };
        header.Credits = GrantCredits(header);
        return new ResponseMessage(header, reply.Body).Encode();
    }

    private byte[] Decompress(byte[] frame)
    {
        if (_negotiated is not { Compression: { } compression } negotiated)
        {
            throw new SmbDisconnectException("compressed message without negotiated compression");
        }

        var max = (int)Math.Min(negotiated.MaxIO + (64L * 1024), Array.MaxLength);
        return Checked(() => compression.DecompressMessage(frame, max), "invalid compressed message");
    }

    private static List<ReadOnlyMemory<byte>> Split(ReadOnlyMemory<byte> plain, ulong? encryptedSession)
    {
        var messages = Checked(() => Framing.SplitCompound(plain), "malformed compound");
        for (var index = 0; index < messages.Count; index++)
        {
            var header = Checked(() => Header.Decode(messages[index].Span), "malformed header");
            if (encryptedSession is null)
            {
                continue;
            }

            // An encrypted message belongs to the session whose key decrypted it ([MS-SMB2] 3.3.5.2.1.1).
            if (header.IsRelated && index == 0)
            {
                throw new SmbDisconnectException("an encrypted chain starts with a related operation");
            }

            if (!header.IsRelated && header.SessionId != encryptedSession)
            {
                throw new SmbDisconnectException("the encrypted message names another session");
            }
        }

        return messages;
    }

    /// <summary>Checks and runs a request; null for one that gets no response.</summary>
    private Reply? Handle(ReadOnlyMemory<byte> raw, bool encrypted, bool compound, CompoundState state)
    {
        var header = Header.Decode(raw.Span);
        RequestBody? body;
        try
        {
            body = RequestMessage.Decode(raw).Body;
        }
        catch (WireFormatException)
        {
            body = null;
        }

        if (header.IsResponse)
        {
            throw new SmbDisconnectException("response sent to the server");
        }

        if (header.IsRelated)
        {
            header.SessionId = state.SessionId;
            header.TreeId = state.TreeId;
            if (!state.IsStarted)
            {
                // [MS-SMB2] 3.3.5.2.7.2: related to nothing.
                state.Failed = NtStatus.InvalidParameter;
            }
        }
        else
        {
            (state.Failed, state.FileId) = (null, null);
        }

        state.IsStarted = true;
        state.Named = body is null ? null : FileOf(body);
        if (header.IsRelated && state is { Failed: null, FileId: null } && state.Named == FileId.Related
            && body is not IoctlRequest)
        {
            state.Failed = NtStatus.InvalidHandle;
        }

        if (header.Command == Command.Cancel)
        {
            return null;
        }

        // [MS-SMB2] 3.3.5.2.3: a request spends the credits it is charged; the message ids it takes must be granted,
        // and new. A client that spends more is ended, so that it cannot pile up requests.
        if (!_window.Take(header.MessageId, header.CreditCharge))
        {
            throw new SmbDisconnectException("a message id not granted, or used before");
        }

        // [MS-SMB2] 3.3.5.2.6.
        if (!header.IsKnownCommand)
        {
            throw new SmbDisconnectException("unknown command");
        }

        if (_negotiated is null && header.Command != Command.Negotiate)
        {
            throw new SmbDisconnectException("request before NEGOTIATE");
        }

        (state.Header, state.Raw, state.IsEncrypted, state.IsCompound) = (header, raw, encrypted, compound);
        if (IsRefused(header, body, state) is { } status)
        {
            return Reply.Error(status);
        }

        return Attempt(() => CheckAndDispatch(header, body!, state));
    }

    /// <summary>The status of a request that fails before its session is looked at; null for the others.</summary>
    private NtStatus? IsRefused(Header header, RequestBody? body, CompoundState state)
    {
        if (body is null)
        {
            return NtStatus.InvalidParameter;
        }

        if (header.IsRelated && state.Failed is { } failed)
        {
            return failed;
        }

        // [MS-SMB2] 3.3.5.2.5: the charge covers the payload.
        var underpaid = _negotiated?.Dialect >= Dialect.Smb21
            && body.CreditCharge > Math.Max(header.CreditCharge, (ushort)1);

        // [MS-SMB2] 3.3.5.2.4: there is nothing to sign a NEGOTIATE with.
        var signedTooEarly = body is NegotiateRequest && header.IsSigned;

        // [MS-SMB2] 3.3.5.15, 3.3.5.18, 3.3.5.19, 3.3.5.20: no response larger than MaxTransactSize.
        var tooLarge = body is IoctlRequest or QueryDirectoryRequest or QueryInfoRequest or ChangeNotifyRequest
            or SetInfoRequest && body.PayloadSize > _negotiated?.MaxIO;
        return underpaid || signedTooEarly || tooLarge ? NtStatus.InvalidParameter : null;
    }

    /// <summary>Applies the session, signing, encryption and tree checks, then runs the command.</summary>
    private Reply CheckAndDispatch(Header header, RequestBody body, CompoundState state)
    {
        switch (body)
        {
            case NegotiateRequest negotiate:
                return Negotiate(negotiate);

            // [MS-SMB2] 3.3.5.7: the TREE_CONNECT of SMB 3.1.1 authenticates the connection, whatever signing it uses.
            case TreeConnectRequest when !state.IsEncrypted && !header.IsSigned
                && _negotiated?.Dialect == Dialect.Smb311
                && FindSession(header.SessionId) is not { IsUnproven: true }:
                throw new SmbDisconnectException("an unsigned TREE_CONNECT");
        }

        var goesOn = body is LogoffRequest or CloseRequest or LockRequest;
        var needsSession = body is not (SessionSetupRequest or EchoRequest);
        var session = FindSession(header.SessionId);
        if (session is not null)
        {
            CheckProtection(session, header, body, needsSession, state);

            // [MS-SMB2] 3.3.5.2.9: an expired session only accepts LOGOFF, CLOSE and LOCK, and reauthentication.
            if (session is { IsValid: true, IsExpired: true } && !goesOn && body is not SessionSetupRequest)
            {
                throw new StatusException(NtStatus.NetworkSessionExpired);
            }
        }

        switch (body)
        {
            case EchoRequest:
                return new Reply(new EchoResponse());
            case SessionSetupRequest setup:
                return SetUpSession(setup, header, state.Raw);
        }

        // [MS-SMB2] 3.3.5.2.9: LOGOFF, CLOSE and LOCK go on during a reauthentication.
        if (session is null || !(session.IsValid || (goesOn && session.IsReauthenticating)))
        {
            throw new StatusException(NtStatus.UserSessionDeleted);
        }

        switch (body)
        {
            case LogoffRequest:
                return LogOff(session);
            case TreeConnectRequest connect:
                return ConnectTree(session, connect);
        }

        var tree = session.Trees.GetValueOrDefault(header.TreeId)
            ?? throw new StatusException(NtStatus.NetworkNameDeleted);
        if (tree.Encrypt && !state.IsEncrypted)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        var request = new Request(header, state.Raw, state.IsEncrypted, state.IsCompound, session, tree);
        return DispatchCounted(request, Resolve(body, state.FileId));
    }

    private void CheckProtection(
        Session session, Header header, RequestBody body, bool needsSession, CompoundState state)
    {
        if (state.IsEncrypted)
        {
            return;
        }

        // A binding is signed with the session's key, which its handler checks.
        var binds = body is SessionSetupRequest { Flags: var flags } && (flags & SessionSetupFlags.Binding) != 0;
        if (header.IsSigned && !binds && session.SignerOf(this)?.Verify(state.Raw.Span) == false)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        if ((needsSession || session.IsReauthenticating) && session.Keys is not null
            && (session.EncryptData || (session.SigningRequired && !header.IsSigned)))
        {
            throw new StatusException(NtStatus.AccessDenied);
        }
    }

    /// <summary>The handle that a request names.</summary>
    private static FileId? FileOf(RequestBody body) => body switch
    {
        CloseRequest r => r.FileId,
        FlushRequest r => r.FileId,
        ReadRequest r => r.FileId,
        WriteRequest r => r.FileId,
        LockRequest r => r.FileId,
        IoctlRequest r => r.FileId,
        QueryDirectoryRequest r => r.FileId,
        QueryInfoRequest r => r.FileId,
        SetInfoRequest r => r.FileId,
        ChangeNotifyRequest r => r.FileId,
        _ => null,
    };

    /// <summary>
    /// The request with the file that the one before it in its compound created or named, when it names that one.
    /// </summary>
    private static RequestBody Resolve(RequestBody body, FileId? previous)
    {
        FileId Actual(FileId id) => id == FileId.Related && previous is { } file ? file : id;
        return body switch
        {
            CloseRequest r => r with { FileId = Actual(r.FileId) },
            FlushRequest r => r with { FileId = Actual(r.FileId) },
            ReadRequest r => r with { FileId = Actual(r.FileId) },
            WriteRequest r => r with { FileId = Actual(r.FileId) },
            LockRequest r => r with { FileId = Actual(r.FileId) },
            IoctlRequest r => r with { FileId = Actual(r.FileId) },
            QueryDirectoryRequest r => r with { FileId = Actual(r.FileId) },
            QueryInfoRequest r => r with { FileId = Actual(r.FileId) },
            SetInfoRequest r => r with { FileId = Actual(r.FileId) },
            ChangeNotifyRequest r => r with { FileId = Actual(r.FileId) },
            _ => body,
        };
    }

    /// <summary>Runs a request on an open among those counted in it.</summary>
    private Reply DispatchCounted(in Request request, RequestBody body)
    {
        // The open that a request works on, for the commands whose ChannelSequence the server verifies.
        FileId? sequenced = body switch
        {
            ReadRequest r => r.FileId,
            WriteRequest r => r.FileId,
            SetInfoRequest r => r.FileId,
            QueryInfoRequest r => r.FileId,
            IoctlRequest r when r.FileId != FileId.Related => r.FileId,
            LockRequest r => r.FileId,
            FlushRequest r => r.FileId,
            _ => null,
        };
        var counted = sequenced is { } id && request.Session.Opens.GetValueOrDefault(id.Volatile) is { } open
            ? VerifyChannelSequence(open, request.Header, body)
            : null;

        // An open that was used is no longer one whose CREATE went unanswered: that CREATE is not replayed any more.
        var used = body switch
        {
            QueryDirectoryRequest r => r.FileId,
            ChangeNotifyRequest r => r.FileId,
            OplockBreakAcknowledgment r => r.FileId,
            _ => sequenced,
        };
        if (used is { } usedId && request.Session.Opens.GetValueOrDefault(usedId.Volatile) is { } usedOpen)
        {
            usedOpen.ReplayGuid = null;
        }

        var goesAsync = false;
        try
        {
            var reply = Dispatch(request, body);
            if (reply.Pending is { } pending)
            {
                pending.Counted = counted;
                goesAsync = true;
            }

            return reply;
        }
        finally
        {
            if (!goesAsync)
            {
                Uncount(counted);
            }
        }
    }

    private Reply Dispatch(in Request request, RequestBody body) => body switch
    {
        TreeDisconnectRequest => DisconnectTree(request),
        CreateRequest create => Create(request, create),
        CloseRequest close => Close(request, close),
        FlushRequest flush => Flush(request, flush),
        ReadRequest read => Read(request, read),
        WriteRequest write => Write(request, write),
        LockRequest locks => LockRanges(request, locks),
        IoctlRequest ioctl => Ioctl(request, ioctl),
        QueryDirectoryRequest query => QueryDirectory(request, query),
        QueryInfoRequest query => QueryInfo(request, query),
        SetInfoRequest set => SetInfo(request, set),
        ChangeNotifyRequest notify => NotifyChanges(request, notify),
        OplockBreakAcknowledgment acknowledgment => AcknowledgeBreak(request, acknowledgment),
        LeaseBreakAcknowledgment acknowledgment => AcknowledgeBreak(acknowledgment),
        _ => throw new StatusException(NtStatus.InvalidParameter),
    };

    /// <summary>
    /// Verifies the <c>ChannelSequence</c> of a request on an open ([MS-SMB2] 3.3.5.2.10). A newer sequence (a channel
    /// was lost) becomes the open's, and the requests of the older one still outstanding count apart. A request that
    /// changes the file fails with <c>STATUS_FILE_NOT_AVAILABLE</c> when its sequence is older than the open's, or when
    /// it is a replay while requests of an older sequence are outstanding: the original may still be running.
    /// </summary>
    /// <returns>What to uncount at the final response.</returns>
    private CountedRequest? VerifyChannelSequence(Open open, Header header, RequestBody body)
    {
        if (_negotiated?.Dialect.IsSmb3() != true)
        {
            return null;
        }

        // The first half of the status field of a request.
        var sequence = (ushort)header.Status;
        var modifies = body is WriteRequest or SetInfoRequest or IoctlRequest;
        if (sequence != open.ChannelSequence)
        {
            if ((ushort)(sequence - open.ChannelSequence) > 0x7FFF)
            {
                // An older one gets no say in the sequence of the open.
                return modifies ? throw new StatusException(NtStatus.FileNotAvailable) : null;
            }

            open.OutstandingPre += open.Outstanding;
            open.ChannelSequence = sequence;
            open.Outstanding = 0;
        }

        if ((header.Flags & HeaderFlags.ReplayOperation) != 0 && open.OutstandingPre > 0 && modifies)
        {
            throw new StatusException(NtStatus.FileNotAvailable);
        }

        open.Outstanding++;
        return new CountedRequest(open, sequence);
    }

    /// <summary>The final response to a counted request goes out ([MS-SMB2] 3.3.4.1).</summary>
    private static void Uncount(CountedRequest? counted)
    {
        if (counted is not { Open: var open })
        {
            return;
        }

        if (counted.Sequence == open.ChannelSequence)
        {
            open.Outstanding = Math.Max(open.Outstanding - 1, 0);
        }
        else
        {
            open.OutstandingPre = Math.Max(open.OutstandingPre - 1, 0);
        }
    }

    /// <summary>Encodes the response to the request that <paramref name="state"/> is at.</summary>
    private Outgoing Respond(Reply reply, CompoundState state)
    {
        var received = state.Header;
        if (received.Command == Command.Create && reply is { Body: ErrorResponse, Pending: null })
        {
            state.Failed = reply.Status;
        }

        var header = new Header(received.Command)
        {
            CreditCharge = received.CreditCharge,
            Status = reply.Status,
            Credits = GrantCredits(received),
            Flags = received.Flags & (HeaderFlags.RelatedOperations | HeaderFlags.PriorityMask),
            MessageId = received.MessageId,
            TreeId = reply.TreeId ?? received.TreeId,
            SessionId = reply.SessionId ?? received.SessionId,
        };
        (state.SessionId, state.TreeId) = (header.SessionId, header.TreeId);
        var named = state.Named == FileId.Related ? null : state.Named;
        state.FileId = reply.FileId ?? named ?? state.FileId;
        if (reply.Pending is { } pending)
        {
            header.Flags |= HeaderFlags.AsyncCommand;
            header.AsyncId = pending.AsyncId;
        }

        var bytes = new ResponseMessage(header, reply.Body).Encode();
        HashExchange(header, state.Raw.Span, bytes);

        // Interim responses are not signed ([MS-SMB2] 3.3.4.1.1).
        Signer? signer = null;
        if (!state.IsEncrypted && reply.Pending is null)
        {
            signer = reply.Signer
                ?? (FindSession(header.SessionId) is { Keys: not null } session
                    && (reply.ForceSign || (session.IsValid && (received.IsSigned || session.SigningRequired)))
                    ? session.SignerOf(this)
                    : null);
        }

        // [MS-SMB2] 3.3.5.12: a READ that asks for it gets a compressed response.
        const int ReadFlagsOffset = Header.Size + 3;
        var compress = received.Command == Command.Read && state.Raw.Length > ReadFlagsOffset
            && ((ReadFlags)state.Raw.Span[ReadFlagsOffset] & ReadFlags.RequestCompressed) != 0;
        return new Outgoing(bytes, signer, compress);
    }

    /// <summary>
    /// Updates the preauthentication hashes with the NEGOTIATE and SESSION_SETUP exchanges (3.1.1).
    /// </summary>
    private void HashExchange(in Header header, ReadOnlySpan<byte> request, byte[] response)
    {
        if (_negotiated?.Dialect != Dialect.Smb311)
        {
            return;
        }

        if (header is { Command: Command.Negotiate, Status: NtStatus.Success })
        {
            _preauth = new PreauthHash().Append(request).Append(response);
        }
        else if (header is { Command: Command.SessionSetup, Status: NtStatus.MoreProcessingRequired })
        {
            if (_bindings.TryGetValue(header.SessionId, out var binding))
            {
                // The session's key signs these responses: the client hashes them as it receives them, signed.
                if (_state.Sessions.GetValueOrDefault(header.SessionId)?.Keys is { Signer: var signer })
                {
                    var signed = response.ToArray();
                    Sign(signed, signer);
                    binding.Preauth = binding.Preauth.Append(signed);
                }
            }
            else if (FindSession(header.SessionId) is { Keys: null } session)
            {
                // Not for a reauthentication, which derives no keys.
                session.Preauth = session.Preauth.Append(response);
            }
        }
    }

    /// <summary>The credits granted with a response, whose charge its request already spent.</summary>
    private ushort GrantCredits(in Header header)
    {
        var most = _options.MaxCredits;
        var granted = Math.Min(Math.Max(header.Credits, (ushort)1), most - Math.Min(_window.Credits, most));
        if (_window.Credits + granted == 0)
        {
            granted = 1;
        }

        _window.Grant(granted);
        return (ushort)granted;
    }

    /// <summary>Chains, signs, compresses and encrypts the responses of a frame.</summary>
    private byte[] Seal(List<Outgoing> outgoing, ulong? encryptedSession)
    {
        var messages = outgoing.Select(response => response.Message).ToArray();
        Framing.ChainCompound(messages);
        if (encryptedSession is null)
        {
            for (var index = 0; index < messages.Length; index++)
            {
                if (outgoing[index].Signer is { } signer)
                {
                    Sign(messages[index], signer);
                }
            }
        }

        var chain = messages.Length == 1 ? messages[0] : messages.SelectMany(message => message).ToArray();

        // The header and the fixed part of a READ response stay uncompressed, as with Windows.
        if (_negotiated?.Compression is { } compression && outgoing.Exists(response => response.Compress))
        {
            chain = compression.CompressMessage(chain, Header.Size + 16) ?? chain;
        }

        if (encryptedSession is not { } sessionId)
        {
            return chain;
        }

        var key = FindSession(sessionId)?.Keys?.ServerToClient
            ?? throw new SmbDisconnectException("no encryption key");
        return key.Encrypt(sessionId, chain);
    }

    private static void Sign(byte[] message, Signer signer)
    {
        var flags = message.AsSpan(FlagsOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(
            flags, BinaryPrimitives.ReadUInt32LittleEndian(flags) | (uint)HeaderFlags.Signed);
        signer.Sign(message);
    }

    private const int FlagsOffset = 16;

    /// <summary>What a malformed frame fails with ends the connection.</summary>
    private static T Checked<T>(Func<T> decode, string reason)
    {
        try
        {
            return decode();
        }
        catch (WireFormatException)
        {
            throw new SmbDisconnectException(reason);
        }
    }

    /// <summary>A response before its protection.</summary>
    private sealed record Outgoing(byte[] Message, Signer? Signer, bool Compress);

    /// <summary>
    /// The request at hand, and what a related one inherits from the one before it in its compound.
    /// </summary>
    private sealed class CompoundState
    {
        public Header Header { get; set; }

        public ReadOnlyMemory<byte> Raw { get; set; }

        public bool IsEncrypted { get; set; }

        public bool IsCompound { get; set; }

        public ulong SessionId { get; set; }

        public uint TreeId { get; set; }

        /// <summary>The handle that the previous request opened or named.</summary>
        public FileId? FileId { get; set; }

        /// <summary>The handle that the request at hand names.</summary>
        public FileId? Named { get; set; }

        public bool IsStarted { get; set; }

        /// <summary>
        /// The status of a failed CREATE, or of a chain that cannot be, which fails the related requests that follow.
        /// </summary>
        public NtStatus? Failed { get; set; }
    }
}
