using System.Buffers.Binary;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Server;

namespace Devolutions.IronSmb.Proxy;

/// <summary>A request from the client, to make again on the proxy's own session.</summary>
/// <param name="Header">
/// The client's: its message id, session and tree, and the credits it asks for.
/// </param>
/// <param name="Body">The request.</param>
/// <param name="IsRelated">
/// Whether it is related to the previous call of its frame ([MS-SMB2] 3.2.4.1.4): a handle of
/// <see cref="FileId.Related"/>
/// is then the one the previous call opened.
/// </param>
/// <param name="IsEncrypted">Whether the client encrypted it: its answer is encrypted too.</param>
/// <param name="User">Whom the client authenticated as.</param>
internal sealed record Call(Header Header, RequestBody Body, bool IsRelated, bool IsEncrypted, string User);

/// <summary>What to do after a frame from the client.</summary>
internal abstract record ClientEvent
{
    /// <summary>Send this frame to the client.</summary>
    public sealed record Send(byte[] Frame) : ClientEvent;

    /// <summary>Make these calls, in order when related. Answer each with <see cref="Terminator.Respond"/>.</summary>
    public sealed record Calls(List<Call> Items) : ClientEvent;

    /// <summary>
    /// The client cancels a call ([MS-SMB2] 3.3.5.16), by message id, or by the async id of its interim response.
    /// </summary>
    public sealed record Cancel(ulong SessionId, ulong MessageId, ulong? AsyncId) : ClientEvent;

    /// <summary>
    /// The client logged this session off: end what it left on the server, then send the answer.
    /// </summary>
    public sealed record LoggedOff(ulong SessionId, byte[] Answer) : ClientEvent;
}

/// <summary>
/// The client side of a terminated connection, without the I/O: it negotiates, authenticates the client and protects
/// the messages itself, and hands every other request over as a <see cref="Call"/>.
/// </summary>
internal sealed class Terminator(InboundOptions options) : IDisposable
{
    /// <summary>The credits a client may hold.</summary>
    private const uint MaxCredits = 512;

    /// <summary>
    /// The sessions a client may be setting up at the same time: they cost memory before anybody authenticated.
    /// </summary>
    private const int MaxAuthenticating = 64;

    /// <summary>The answers come from the calls, while the next frame is read.</summary>
    private readonly object _gate = new();

    private readonly Dictionary<ulong, InboundSession> _sessions = [];

    /// <summary>The message ids the client may use: its credits.</summary>
    private readonly SequenceWindow _window = new();

    /// <summary>The credits that the calls without any response cost.</summary>
    private uint _inFlight;

    private Negotiated? _negotiated;
    private PreauthHash _preauth = new();
    private ulong _nextSessionId = 0x0000_1000_0000_0041;
    private ulong _nextAsyncId = 1;

    /// <summary>Whether somebody has logged in, since the start.</summary>
    public bool HasLoggedIn { get; private set; }

    /// <summary>Handles a frame of the client. One frame at a time.</summary>
    /// <exception cref="WireFormatException">The connection has to end.</exception>
    public async ValueTask<List<ClientEvent>> ReceiveAsync(byte[] frame, CancellationToken cancellationToken)
    {
        var events = new List<ClientEvent>();
        var calls = new List<Call>();
        List<ReadOnlyMemory<byte>> messages;
        ulong? encryptedSession;
        lock (_gate)
        {
            if (FrameKinds.Detect(frame) == FrameKind.Smb1)
            {
                return [NegotiateSmb1(frame)];
            }

            (var plain, encryptedSession) = Unwrap(frame);
            messages = Framing.SplitCompound(plain);

            // The whole chain is paid with the credits the client holds now ([MS-SMB2] 3.3.5.2.3).
            var charged = messages.Select(message => Header.Decode(message.Span))
                .Where(header => header.Command != Command.Cancel)
                .Sum(header => Math.Max((int)header.CreditCharge, 1));
            if (charged > _window.Credits)
            {
                throw new SmbProtocolException("requests beyond the credits granted");
            }
        }

        Header? previous = null;
        foreach (var raw in messages)
        {
            var header = Header.Decode(raw.Span);
            if (header.IsRelated && previous is { } last)
            {
                (header.SessionId, header.TreeId) = (last.SessionId, last.TreeId);
            }

            // An encrypted message belongs to the session whose key decrypted it ([MS-SMB2] 3.3.5.2.1.1).
            if (encryptedSession is { } sessionId && sessionId != header.SessionId)
            {
                throw new SmbProtocolException("the encrypted message names another session");
            }

            previous = header;
            if (header.Command == Command.Cancel)
            {
                events.Add(new ClientEvent.Cancel(
                    header.SessionId, header.MessageId, header.IsAsync ? header.AsyncId : null));
                continue;
            }

            Pay(header);
            var request = new Incoming(raw, header, encryptedSession is not null);
            switch (Check(request, out var body))
            {
                case { } status:
                    events.Add(new ClientEvent.Send(Fail(request, status)));
                    break;
                case null when body is SessionSetupRequest setup:
                    events.Add(new ClientEvent.Send(
                        await SetUpSessionAsync(request, setup, cancellationToken).ConfigureAwait(false)));
                    break;
                case null when Local(request, body!) is { } answer:
                    events.Add(answer);
                    break;
                default:
                    string user;
                    lock (_gate)
                    {
                        _inFlight += CostOf(header);
                        user = _sessions.GetValueOrDefault(header.SessionId)?.User ?? "";
                    }

                    calls.Add(new Call(request.Header, body!, header.IsRelated, request.IsEncrypted, user));
                    break;
            }
        }

        // Those of a session that this frame logged off end unanswered, like its other calls.
        lock (_gate)
        {
            foreach (var call in calls.Where(call => !_sessions.ContainsKey(call.Header.SessionId)))
            {
                _inFlight -= CostOf(call.Header);
            }

            calls.RemoveAll(call => !_sessions.ContainsKey(call.Header.SessionId));
        }

        if (calls.Count != 0)
        {
            events.Add(new ClientEvent.Calls(calls));
        }

        return events;
    }

    /// <summary>
    /// An interim response (<c>STATUS_PENDING</c>) for a call that takes time, and its async id, which the final
    /// response needs.
    /// </summary>
    public (ulong AsyncId, byte[] Frame) Interim(Call call)
    {
        lock (_gate)
        {
            var asyncId = _nextAsyncId++;
            var header = ResponseHeader(call.Header, NtStatus.Pending, Settle(call)) with
            {
                Flags = HeaderFlags.AsyncCommand,
                AsyncId = asyncId,
            };
            var message = new ResponseMessage(header, new ErrorResponse()).Encode();

            // Interim responses are not signed ([MS-SMB2] 3.3.4.1.1).
            var encrypts = call.IsEncrypted
                || _sessions.GetValueOrDefault(call.Header.SessionId) is { EncryptData: true };
            return (asyncId, encrypts ? Seal(message, call.Header.SessionId, true) : message);
        }
    }

    /// <summary>The final response to a call.</summary>
    /// <param name="call">The call.</param>
    /// <param name="status">Its status.</param>
    /// <param name="treeId">The tree in the server's response: the new one of a TREE_CONNECT.</param>
    /// <param name="body">What the server answered.</param>
    /// <param name="asyncId">That of the interim response, if one was sent.</param>
    public byte[] Respond(Call call, NtStatus status, uint treeId, ResponseBody body, ulong? asyncId)
    {
        lock (_gate)
        {
            // The interim response granted the credits.
            var header = ResponseHeader(call.Header, status, asyncId is null ? Settle(call) : (ushort)0);
            if (asyncId is { } id)
            {
                header.Flags = HeaderFlags.AsyncCommand;
                header.AsyncId = id;
            }
            else
            {
                header.TreeId = treeId;
            }

            return Seal(new ResponseMessage(header, body).Encode(), call.Header.SessionId, call.IsEncrypted);
        }
    }

    /// <summary>The final error response to a call.</summary>
    public byte[] RespondError(Call call, NtStatus status, ulong? asyncId) =>
        Respond(call, status, call.Header.TreeId, new ErrorResponse(), asyncId);

    /// <summary>Forgets a call that ends unanswered.</summary>
    /// <param name="call">The call.</param>
    /// <param name="asyncId">That of the interim response, if one was sent.</param>
    public void Abandon(Call call, ulong? asyncId)
    {
        lock (_gate)
        {
            _inFlight -= asyncId is null ? CostOf(call.Header) : 0;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            foreach (var session in _sessions.Values)
            {
                session.Acceptor.Dispose();
            }

            _sessions.Clear();
        }
    }

    /// <summary>The credits that the first response to a call grants.</summary>
    private ushort Settle(Call call)
    {
        _inFlight -= CostOf(call.Header);
        return Grant(call.Header);
    }

    private static uint CostOf(in Header request) => Math.Max(request.CreditCharge, (ushort)1);

    private static Header ResponseHeader(in Header request, NtStatus status, ushort credits) => new(request.Command)
    {
        CreditCharge = request.CreditCharge,
        Status = status,
        Credits = credits,
        MessageId = request.MessageId,
        SessionId = request.SessionId,
    };

    private (ReadOnlyMemory<byte> Plain, ulong? EncryptedSession) Unwrap(byte[] frame)
    {
        switch (FrameKinds.Detect(frame))
        {
            case FrameKind.Smb2:
                return (frame, null);
            case FrameKind.Transform:
                var sessionId = EncryptionKey.TransformSessionId(frame)
                    ?? throw new SmbProtocolException("short transform header");
                var key = _sessions.GetValueOrDefault(sessionId)?.Keys?.ClientToServer
                    ?? throw new SmbProtocolException("encrypted message for an unknown session");
                return (key.Decrypt(frame), sessionId);
            default:
                throw new SmbProtocolException("compressed message without negotiated compression");
        }
    }

    /// <summary>Takes the credits a request costs.</summary>
    private void Pay(Header header)
    {
        lock (_gate)
        {
            if (!_window.Take(header.MessageId, header.CreditCharge))
            {
                throw new SmbProtocolException("a message id not granted, or used before");
            }

            if (!header.IsKnownCommand)
            {
                throw new SmbProtocolException("unknown command");
            }
        }
    }

    /// <summary>Grants the credits a request asks for, as far as its client may hold them.</summary>
    private ushort Grant(in Header request)
    {
        // A client gets back the credits of a call with its answer, not before: they bound what the proxy holds.
        var held = Math.Min((uint)_window.Credits + _inFlight, MaxCredits);
        var granted = Math.Min(Math.Max(request.Credits, (ushort)1), MaxCredits - held);
        if (_window.Credits + granted == 0)
        {
            granted = 1;
        }

        _window.Grant(granted);
        return (ushort)granted;
    }

    /// <summary>
    /// The checks every request goes through; the status of one that fails them, null for the others.
    /// </summary>
    private NtStatus? Check(in Incoming request, out RequestBody? body)
    {
        var header = request.Header;
        try
        {
            body = RequestMessage.Decode(request.Raw).Body;
        }
        catch (WireFormatException)
        {
            body = null;
            return NtStatus.InvalidParameter;
        }

        lock (_gate)
        {
            // [MS-SMB2] 3.3.5.2.5: the charge covers the payload, which is no larger than the client was told.
            if (body.PayloadSize > _negotiated?.Response.MaxTransactSize
                || (_negotiated?.Dialect >= Dialect.Smb21 && body.CreditCharge > CostOf(header)))
            {
                return NtStatus.InvalidParameter;
            }

            if (body is NegotiateRequest or SessionSetupRequest or EchoRequest)
            {
                return null;
            }

            if (_sessions.GetValueOrDefault(header.SessionId) is not { Keys: { } keys } session)
            {
                return NtStatus.UserSessionDeleted;
            }

            if (request.IsEncrypted)
            {
                return null;
            }

            // [MS-SMB2] 3.3.5.7: a TREE_CONNECT of SMB 3.1.1 is signed whatever the session requires.
            var mustSign = session.SigningRequired
                || (body is TreeConnectRequest && _negotiated?.Dialect == Dialect.Smb311);
            var isValid = header.IsSigned ? keys.Signer.Verify(request.Raw.Span) : !mustSign;
            return session.EncryptData || !isValid ? NtStatus.AccessDenied : null;
        }
    }

    /// <summary>What the proxy answers itself; null for a request to make on the server.</summary>
    private ClientEvent? Local(in Incoming request, RequestBody body)
    {
        lock (_gate)
        {
            switch (body)
            {
                case NegotiateRequest negotiate:
                    return Negotiate(request, negotiate);
                case EchoRequest:
                    return Answer(request, new EchoResponse());
                case LogoffRequest:
                    // The session goes once its answer is signed.
                    var sessionId = request.Header.SessionId;
                    var answer = Seal(request, NtStatus.Success, new LogoffResponse());
                    _sessions.Remove(sessionId);
                    return new ClientEvent.LoggedOff(sessionId, answer);
                case IoctlRequest { ControlCode: ControlCode.ValidateNegotiateInfo } ioctl:
                    return ValidateNegotiation(request, ioctl);

                // The proxy has no multichannel: the interfaces are its own, not those of the server.
                case IoctlRequest { ControlCode: ControlCode.QueryNetworkInterfaceInfo }:
                    return Refuse(request, NtStatus.NotSupported);

                // Nor oplocks to break.
                case OplockBreakAcknowledgment or LeaseBreakAcknowledgment:
                    return Refuse(request, NtStatus.InvalidOplockProtocol);
                default:
                    return null;
            }
        }
    }

    /// <summary>
    /// The answer to an SMB1 NEGOTIATE that offers SMB2 ([MS-SMB2] 3.3.5.3): the client negotiates again, in SMB2,
    /// unless SMB 2.0.2 is all there is.
    /// </summary>
    private ClientEvent.Send NegotiateSmb1(byte[] frame)
    {
        if (NegotiateRequest.FromSmb1(frame) is not { } negotiate)
        {
            throw new SmbProtocolException("SMB1 is not supported");
        }

        var request = new Incoming(frame, new Header(Command.Negotiate), false);
        if (_negotiated is not null || !_window.Take(0, 1))
        {
            throw new SmbProtocolException("an SMB1 NEGOTIATE on a connection that has begun");
        }

        if (negotiate.Dialects.Contains(Dialect.Wildcard) && options.Dialects.Any(ours => ours >= Dialect.Smb21))
        {
            return new ClientEvent.Send(Encode(
                request.Header,
                NtStatus.Success,
                Response(Dialect.Wildcard, Capabilities.Dfs | Capabilities.LargeMtu, (uint)options.MaxIOSize, [])));
        }

        var answer = Negotiate(request, negotiate);
        return _negotiated is null ? throw new SmbProtocolException("SMB1 is not supported") : answer;
    }

    private NegotiateResponse Response(
        Dialect dialect, Capabilities capabilities, uint maxIO, IReadOnlyList<NegotiateContext> contexts) => new()
        {
            SecurityMode = SecurityMode.SigningEnabled | (options.RequireSigning ? SecurityMode.SigningRequired : 0),
            Dialect = dialect,
            ServerGuid = options.ServerGuid,
            Capabilities = capabilities,
            MaxTransactSize = maxIO,
            MaxReadSize = maxIO,
            MaxWriteSize = maxIO,
            SystemTime = FileTime.Now,
            Contexts = contexts,
        };

    private ClientEvent.Send Negotiate(in Incoming request, NegotiateRequest negotiate)
    {
        if (_negotiated is not null)
        {
            return Refuse(request, NtStatus.InvalidParameter);
        }

        var dialect = negotiate.Dialects
            .Where(dialect => dialect.IsKnown() && options.Dialects.Contains(dialect))
            .DefaultIfEmpty()
            .Max();
        if (dialect == 0)
        {
            return Refuse(request, NtStatus.NotSupported);
        }

        var largeMtu = dialect >= Dialect.Smb21;
        var capabilities = Capabilities.Dfs | (largeMtu ? Capabilities.LargeMtu : 0);
        Cipher? cipher = null;
        var signing = SigningAlgorithms.ForDialect(dialect, null);
        var contexts = new List<NegotiateContext>();
        if (dialect == Dialect.Smb311)
        {
            var hashes = false;
            contexts.Add(new PreauthIntegrityCapabilities { Salt = RandomNumberGenerator.GetBytes(32) });
            foreach (var context in negotiate.Contexts)
            {
                switch (context)
                {
                    case PreauthIntegrityCapabilities offer:
                        hashes = offer.HashAlgorithms.Contains(HashAlgorithmId.Sha512);
                        break;
                    case EncryptionCapabilities offer:
                        cipher = options.Ciphers.Where(ours => offer.Ciphers.Contains(ours.Id()))
                            .Select(ours => (Cipher?)ours).FirstOrDefault();
                        contexts.Add(new EncryptionCapabilities { Ciphers = [cipher?.Id() ?? CipherId.None] });
                        break;
                    case SigningCapabilities offer:
                        signing = options.SigningAlgorithms.Where(ours => offer.Algorithms.Contains(ours.Id()))
                            .DefaultIfEmpty(SigningAlgorithm.AesCmac).First();
                        contexts.Add(new SigningCapabilities { Algorithms = [signing.Id()] });
                        break;
                }
            }

            if (!hashes)
            {
                return Refuse(request, NtStatus.InvalidParameter);
            }
        }
        else if (dialect.IsSmb3() && (negotiate.Capabilities & Capabilities.Encryption) != 0
            && options.Ciphers.Contains(Cipher.Aes128Ccm))
        {
            cipher = Cipher.Aes128Ccm;
            capabilities |= Capabilities.Encryption;
        }

        var maxIO = (uint)(largeMtu ? options.MaxIOSize : Math.Min(options.MaxIOSize, 65536));
        var response = Response(dialect, capabilities, maxIO, contexts);
        _negotiated = new Negotiated(negotiate, response, cipher, signing);
        var message = Encode(request.Header, NtStatus.Success, response);
        if (dialect == Dialect.Smb311)
        {
            _preauth = _preauth.Append(request.Raw.Span).Append(message);
        }

        return new ClientEvent.Send(message);
    }

    /// <summary>
    /// FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 3.3.5.15.12): the connection ends when somebody changed the NEGOTIATE.
    /// </summary>
    private ClientEvent.Send ValidateNegotiation(in Incoming request, IoctlRequest ioctl)
    {
        var info = ValidateNegotiateInfoRequest.Decode(ioctl.Input.Span);
        if (_negotiated is not { Dialect: not Dialect.Smb311, Request: var sent, Response: var answered }
            || info.Capabilities != sent.Capabilities || info.Guid != sent.ClientGuid
            || info.SecurityMode != sent.SecurityMode || !info.Dialects.SequenceEqual(sent.Dialects))
        {
            throw new SmbProtocolException("VALIDATE_NEGOTIATE_INFO mismatch");
        }

        return Answer(request, new IoctlResponse
        {
            ControlCode = ioctl.ControlCode,
            FileId = ioctl.FileId,
            Output = new ValidateNegotiateInfoResponse
            {
                Capabilities = answered.Capabilities,
                Guid = answered.ServerGuid,
                SecurityMode = answered.SecurityMode,
                Dialect = answered.Dialect,
            }.Encode(),
        });
    }

    private async ValueTask<byte[]> SetUpSessionAsync(
        Incoming request, SessionSetupRequest setup, CancellationToken cancellationToken)
    {
        InboundSession session;
        lock (_gate)
        {
            if (_negotiated is null)
            {
                return Fail(request, NtStatus.InvalidParameter);
            }

            var header = request.Header;
            if ((setup.Flags & SessionSetupFlags.Binding) != 0)
            {
                return Fail(request, NtStatus.RequestNotAccepted);
            }

            if (header.SessionId == 0)
            {
                if (_sessions.Values.Count(other => other.Keys is null) >= MaxAuthenticating)
                {
                    return Fail(request, NtStatus.InsufficientResources);
                }

                header.SessionId = _nextSessionId++;
                request = request with { Header = header };
                session = new InboundSession(new Acceptor(options.SecurityContextFactory, options.Security))
                {
                    Preauth = _preauth,
                };
                _sessions.Add(header.SessionId, session);
            }
            else if (!_sessions.TryGetValue(header.SessionId, out session!))
            {
                return Fail(request, NtStatus.UserSessionDeleted);
            }
            else if (session.Keys is not null)
            {
                // No reauthentication: the proxy's own session stays as it is.
                return Fail(request, NtStatus.RequestNotAccepted);
            }

            if (_negotiated.Dialect == Dialect.Smb311)
            {
                session.Preauth = session.Preauth.Append(request.Raw.Span);
            }
        }

        SecurityStep? step;
        try
        {
            step = await session.Acceptor.StepAsync(setup.SecurityBuffer, cancellationToken).ConfigureAwait(false);
        }
        catch (SecurityContextException)
        {
            step = null;
        }

        lock (_gate)
        {
            return Authenticated(request, setup, session, step);
        }
    }

    private byte[] Authenticated(
        in Incoming request, SessionSetupRequest setup, InboundSession session, SecurityStep? result)
    {
        var negotiated = _negotiated!;
        if (result is { IsComplete: false } more)
        {
            var message = Encode(
                request.Header,
                NtStatus.MoreProcessingRequired,
                new SessionSetupResponse { SecurityBuffer = more.Token });
            if (negotiated.Dialect == Dialect.Smb311)
            {
                session.Preauth = session.Preauth.Append(message);
            }

            return message;
        }

        var identity = result is null ? null : session.Acceptor.Result();
        session.Acceptor.Dispose();
        var status = identity is null ? NtStatus.LogonFailure
            : options.EncryptSessions && negotiated.Cipher is null ? NtStatus.AccessDenied
            : NtStatus.Success;
        if (status != NtStatus.Success || identity is not { SessionKey: var sessionKey })
        {
            _sessions.Remove(request.Header.SessionId);
            return Fail(request, status);
        }

        session.Keys = SessionKeys.Derive(
            negotiated.Dialect, sessionKey, session.Preauth, negotiated.Cipher, negotiated.Signing);
        CryptographicOperations.ZeroMemory(sessionKey);
        session.User = identity.User;
        HasLoggedIn = true;
        session.SigningRequired =
            options.RequireSigning || (setup.SecurityMode & SecurityMode.SigningRequired) != 0;
        session.EncryptData = options.EncryptSessions;

        // [MS-SMB2] 3.3.5.5.3: the final response is signed, not encrypted: the client has no keys before it.
        var final = Encode(request.Header, NtStatus.Success, new SessionSetupResponse
        {
            SessionFlags = options.EncryptSessions ? SessionFlags.EncryptData : 0,
            SecurityBuffer = result!.Value.Token,
        });
        Sign(final, session.Keys.Signer);
        return final;
    }

    private ClientEvent.Send Answer(in Incoming request, ResponseBody body) =>
        new(Seal(request, NtStatus.Success, body));

    private ClientEvent.Send Refuse(in Incoming request, NtStatus status) => new(Fail(request, status));

    private byte[] Fail(in Incoming request, NtStatus status)
    {
        lock (_gate)
        {
            return Seal(request, status, new ErrorResponse());
        }
    }

    private byte[] Seal(in Incoming request, NtStatus status, ResponseBody body) =>
        Seal(Encode(request.Header, status, body), request.Header.SessionId, request.IsEncrypted);

    private byte[] Encode(in Header request, NtStatus status, ResponseBody body) =>
        new ResponseMessage(ResponseHeader(request, status, Grant(request)) with { TreeId = request.TreeId }, body)
            .Encode();

    /// <summary>Signs or encrypts a response of a session.</summary>
    private byte[] Seal(byte[] message, ulong sessionId, bool encrypted)
    {
        if (_sessions.GetValueOrDefault(sessionId) is not { Keys: { } keys } session)
        {
            return message;
        }

        if (encrypted || session.EncryptData)
        {
            var key = keys.ServerToClient ?? throw new SmbProtocolException("no encryption key");
            return key.Encrypt(sessionId, message);
        }

        if (session.SigningRequired || _negotiated?.Dialect.IsSmb3() == true)
        {
            Sign(message, keys.Signer);
        }

        return message;
    }

    private static void Sign(byte[] message, Signer signer)
    {
        var flags = message.AsSpan(Header.FlagsOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(
            flags, BinaryPrimitives.ReadUInt32LittleEndian(flags) | (uint)HeaderFlags.Signed);
        signer.Sign(message);
    }

    private sealed record Negotiated(
        NegotiateRequest Request, NegotiateResponse Response, Cipher? Cipher, SigningAlgorithm Signing)
    {
        public Dialect Dialect => Response.Dialect;
    }

    private readonly record struct Incoming(ReadOnlyMemory<byte> Raw, Header Header, bool IsEncrypted);

    private sealed class InboundSession(Acceptor acceptor)
    {
        public Acceptor Acceptor { get; } = acceptor;

        public PreauthHash Preauth { get; set; } = new();

        public SessionKeys? Keys { get; set; }

        /// <summary>Set with the keys.</summary>
        public string User { get; set; } = "";

        public bool SigningRequired { get; set; }

        public bool EncryptData { get; set; }
    }
}
