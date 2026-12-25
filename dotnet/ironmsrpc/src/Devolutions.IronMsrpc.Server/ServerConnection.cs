using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Server;

/// <summary>A call to dispatch.</summary>
/// <param name="Stub">
/// The stub data. When a verification trailer followed it, the trailer is removed, but not the 0 to 3 bytes that aligned it:
/// the server cannot tell them from the stub before it unmarshals it, and NDR ignores them.
/// </param>
/// <param name="Verification">
/// The verification trailer of the request (MS-RPCE 2.2.2.13), checked against the bind and the request.
/// </param>
public sealed record IncomingCall(
    uint CallId, PresentationContext Context, ushort Opnum, Guid? Object, byte[] Stub, VerificationTrailer? Verification);

/// <summary>What the driver of a <see cref="ServerConnection"/> does after a PDU.</summary>
public abstract record ServerEvent
{
    private ServerEvent()
    {
    }

    /// <summary>Send this PDU.</summary>
    public sealed record Send(byte[] Pdu) : ServerEvent;

    /// <summary>Dispatch this call, then send what <see cref="ServerConnection.Respond"/> returns.</summary>
    public sealed record Call(IncomingCall Incoming) : ServerEvent;

    /// <summary>
    /// A streaming call starts: its stub is that of its first fragment, the whole request when <paramref name="IsLast"/>.
    /// Answer with <see cref="ServerConnection.StartResponse"/>.
    /// </summary>
    public sealed record StreamStart(IncomingCall Incoming, bool IsLast) : ServerEvent;

    /// <summary>More of the request of a streaming call.</summary>
    public sealed record StreamPart(uint CallId, byte[] Stub, bool IsLast) : ServerEvent;

    /// <summary>
    /// A streaming call ends without its response: the client orphaned it, or its verification trailer failed (a refusal
    /// follows then). An orphaned call whose request was whole gives one too, streaming or not, answered or not: ignore it
    /// then, unless its answer is still being sent.
    /// </summary>
    public sealed record StreamAborted(uint CallId) : ServerEvent;

    /// <summary>
    /// Refuse this call: send what <see cref="ServerConnection.Refuse"/> returns. It is protected then, and not before, as
    /// the PDUs of an association are numbered in the order they are sent.
    /// </summary>
    public sealed record Refuse(uint CallId, ushort ContextId, uint Status) : ServerEvent;

    /// <summary>Close the connection, after sending what came before.</summary>
    public sealed record Close : ServerEvent;
}

/// <summary>
/// A response sent as it is produced: <see cref="ServerConnection.ResponsePart"/>, then
/// <see cref="ServerConnection.FinishResponse"/>.
/// </summary>
public sealed class ResponseStream
{
    internal ResponseStream(uint callId, ushort contextId) => (CallId, ContextId) = (callId, contextId);

    public uint CallId { get; }

    internal ushort ContextId { get; }

    /// <summary>Stub data that does not fill a fragment yet.</summary>
    internal byte[] Pending { get; set; } = [];

    internal bool IsFirst { get; set; } = true;
}

/// <summary>
/// The server side of a connection-oriented association, without I/O (C706 12.4, MS-RPCE 3.3.3): it takes each PDU of the
/// client and says what to do, with the calls reassembled and unprotected; and it turns the results into protected fragments.
/// Not thread-safe.
/// </summary>
/// <remarks>
/// A client that breaks the protocol fails with <see cref="WireFormatException"/> or <see cref="SecurityContextException"/>:
/// close the connection then.
/// </remarks>
public sealed class ServerConnection : IDisposable
{
    private const int ObjectSize = 16;

    /// <summary>The most calls whose request fragments are being reassembled at a time.</summary>
    internal const int MaxPartialCalls = 32;

    private readonly RpcServerOptions _options;
    private readonly IReadOnlyList<SyntaxId> _interfaces;
    private readonly Func<SyntaxId, ushort, bool> _isStreaming;
    private readonly string _secondaryAddress;
    private readonly List<PresentationContext> _contexts = [];
    private readonly Dictionary<uint, Partial> _partial = [];
    private State _state;
    private Security? _security;

    /// <param name="options">What the server offers.</param>
    /// <param name="interfaces">The interfaces that clients may bind.</param>
    /// <param name="associationGroupId">The group that a bind joins when it asks for none.</param>
    /// <param name="isStreaming">
    /// Which operations stream: their requests come fragment by fragment. None when null.
    /// </param>
    public ServerConnection(
        RpcServerOptions options,
        IReadOnlyList<SyntaxId> interfaces,
        uint associationGroupId,
        Func<SyntaxId, ushort, bool>? isStreaming = null)
        : this(options, interfaces, associationGroupId, isStreaming, options?.SecondaryAddress ?? "")
    {
    }

    internal ServerConnection(
        RpcServerOptions options,
        IReadOnlyList<SyntaxId> interfaces,
        uint associationGroupId,
        Func<SyntaxId, ushort, bool>? isStreaming,
        string secondaryAddress)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(interfaces);
        _options = options;
        _interfaces = interfaces;
        _isStreaming = isStreaming ?? ((_, _) => false);
        _secondaryAddress = secondaryAddress;
        AssociationGroupId = associationGroupId;
        MaxTransmitFragment = MaxReceiveFragment = Math.Max(options.MaxFragment, Bind.MinMaxFragment);
    }

    private enum State
    {
        AwaitingBind,
        Bound,
        Closed,
    }

    /// <summary>The presentation contexts accepted so far.</summary>
    public IReadOnlyList<PresentationContext> Contexts => _contexts;

    public uint AssociationGroupId { get; private set; }

    /// <summary>The level of the client's authentication; <see cref="AuthLevel.None"/> without one.</summary>
    public AuthLevel AuthLevel => _security?.Level ?? AuthLevel.None;

    /// <summary>The authenticated client, once it is.</summary>
    public string? ClientName => _security is { Protection: not null, HasFailed: false } s ? s.Context.ClientName : null;

    /// <summary>How the client authenticated, once it did.</summary>
    public AuthType? AuthType => _security is { Protection: not null, HasFailed: false } s ? s.AuthType : null;

    /// <summary>
    /// The client has bound, and authenticated if it started to or must: <see cref="RpcServerOptions.LoginTimeout"/> is over.
    /// </summary>
    public bool IsLoggedIn => _state == State.Bound
        && (_security is null ? _options.MinimumAuthLevel == AuthLevel.None : AuthType is not null);

    /// <summary>The bind time features that both sides support.</summary>
    public BindTimeFeatures BindTimeFeatures { get; private set; }

    /// <summary>Whether header signing was negotiated.</summary>
    public bool IsHeaderSigned => _security is { SignsHeader: true };

    /// <summary>The largest fragment the server sends.</summary>
    public ushort MaxTransmitFragment { get; private set; }

    /// <summary>The largest fragment the client sends.</summary>
    public ushort MaxReceiveFragment { get; private set; }

    /// <summary>Set while the packets of the association are protected.</summary>
    private PacketProtection? Protection =>
        _security?.Protection is { ProtectsPackets: true } protection ? protection : null;

    /// <summary>Processes one PDU of the client.</summary>
    public async ValueTask<IReadOnlyList<ServerEvent>> ReceiveAsync(
        ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default)
    {
        if (_state == State.Closed)
        {
            throw new WireFormatException("the connection is closed");
        }

        if (pdu.Length > 2 && pdu.Span[2] == (byte)PacketType.Request)
        {
            // Unprotected before it is decoded.
            return ReceiveRequest(pdu.Span);
        }

        var decoded = RpcPdu.Decode(pdu.Span);
        switch (decoded.PacketType)
        {
            case PacketType.Bind when _state == State.AwaitingBind:
                return await BindAsync(decoded, (Bind)decoded.Body, cancellationToken).ConfigureAwait(false);
            case PacketType.Bind:
                throw new WireFormatException("second bind on the connection");
            case var _ when _state == State.AwaitingBind:
                throw new WireFormatException("the first PDU of a connection must be a bind");
            case PacketType.AlterContext:
                return await AlterContextAsync(decoded, (Bind)decoded.Body, cancellationToken).ConfigureAwait(false);
            case PacketType.Auth3:
                // Not answered: a failure shows when the calls are denied.
                await ContinueAuthenticationAsync(decoded.Auth, cancellationToken).ConfigureAwait(false);
                return [];
            case PacketType.CoCancel:
                // The client asks for the call to end early, and waits for its answer: it goes on.
                return [];
            case PacketType.Orphaned:
                // One whose request is whole may be streaming its answer.
                return !_partial.Remove(decoded.CallId, out var partial) || partial.IsStreaming
                    ? [new ServerEvent.StreamAborted(decoded.CallId)]
                    : [];
            default:
                throw new WireFormatException($"unexpected {decoded.PacketType} PDU from a client");
        }
    }

    /// <summary>The fragments of the response to a call.</summary>
    public IReadOnlyList<byte[]> Respond(IncomingCall call, ReadOnlySpan<byte> stub) =>
        FinishResponse(StartResponse(call), stub);

    /// <summary>The fault that answers a call.</summary>
    public byte[] Fault(uint callId, ushort contextId, uint status) =>
        Fault(callId, contextId, status, PfcFlags.SingleFragment);

    /// <summary>The fault of a call refused before it ran (<see cref="ServerEvent.Refuse"/>), to send at once.</summary>
    public byte[] Refuse(uint callId, ushort contextId, uint status) =>
        Fault(callId, contextId, status, PfcFlags.SingleFragment | PfcFlags.DidNotExecute);

    /// <summary>Starts a response whose stub data is sent as it is produced.</summary>
    public ResponseStream StartResponse(IncomingCall call)
    {
        ArgumentNullException.ThrowIfNull(call);
        return new ResponseStream(call.CallId, call.Context.ContextId);
    }

    /// <summary>
    /// Adds stub data to a response: the fragments that it completes. The last one waits for <see cref="FinishResponse"/>.
    /// </summary>
    public IReadOnlyList<byte[]> ResponsePart(ResponseStream stream, ReadOnlySpan<byte> stub)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var size = ChunkSize();
        byte[] pending = [.. stream.Pending, .. stub];
        var fragments = new List<byte[]>();
        var offset = 0;
        for (; pending.Length - offset > size; offset += size)
        {
            fragments.Add(ResponseFragment(stream, pending.AsSpan(offset, size), isLast: false, 0));
        }

        stream.Pending = pending[offset..];
        return fragments;
    }

    /// <summary>Ends a response with its last stub data.</summary>
    public IReadOnlyList<byte[]> FinishResponse(ResponseStream stream, ReadOnlySpan<byte> stub)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var size = ChunkSize();
        byte[]? joined = stream.Pending.Length == 0 ? null : [.. stream.Pending, .. stub];
        var pending = joined is null ? stub : joined;
        stream.Pending = [];
        var fragments = new List<byte[]>((pending.Length / size) + 1);
        while (true)
        {
            var chunk = pending[..Math.Min(size, pending.Length)];
            var isLast = chunk.Length == pending.Length;
            fragments.Add(ResponseFragment(stream, chunk, isLast, pending.Length));
            if (isLast)
            {
                return fragments;
            }

            pending = pending[size..];
        }
    }

    /// <summary>A <c>shutdown</c> PDU, which asks the client to close the connection.</summary>
    public byte[] Shutdown()
    {
        _state = State.Closed;
        return new RpcPdu(0, new EmptyBody(PacketType.Shutdown)).Encode();
    }

    public void Dispose() => _security?.Context.Dispose();

    private static ServerEvent[] Nak(uint callId, RejectReason reason) =>
    [
        new ServerEvent.Send(
            new RpcPdu(callId, new BindNak { RejectReason = reason, Versions = [(PduHeader.RpcVersion, 0)] }).Encode()),
        new ServerEvent.Close(),
    ];

    /// <summary>
    /// Checks a verification trailer against what the server received (MS-RPCE 2.2.2.13): the header signing offer of the
    /// bind, the presentation context of the request, its header.
    /// </summary>
    private static bool Matches(
        VerificationTrailer trailer, bool bindOfferedHeaderSigning, PresentationContext context, VerificationHeader header) =>
        !trailer.HasUnknownMandatoryCommand
        && (((trailer.Bitmask ?? 0) & VerificationTrailer.ClientSupportHeaderSigning) == 0 || bindOfferedHeaderSigning)
        && (trailer.PresentationContext is not { } sent
            || (sent.Interface == context.Interface && sent.TransferSyntax == SyntaxId.From(context.Syntax)))
        && (trailer.Header is not { } sentHeader || sentHeader == header);

    /// <summary>The options are null for Netlogon, which has no accounts here.</summary>
    private (ISecurityContext Context, ServerSecurityOptions? Options)? CreateSecurityContext(AuthType authType)
    {
        if (authType == Pdu.AuthType.Netlogon)
        {
            return _options.NetlogonContextFactory is { } create ? (create(), null) : null;
        }

        SecurityPackage? package = authType switch
        {
            Pdu.AuthType.WinNt => SecurityPackage.Ntlm,
            Pdu.AuthType.GssNegotiate => SecurityPackage.Negotiate,
            Pdu.AuthType.GssKerberos => SecurityPackage.Kerberos,
            _ => null,
        };
        if (package is null || _options.Accounts is null)
        {
            return null;
        }

        try
        {
            var options = new ServerSecurityOptions
            {
                Package = package.Value,
                Accounts = _options.Accounts,
                KerberosKey = _options.KerberosKey,
                NetBiosDomainName = _options.NetBiosDomainName,
                NetBiosComputerName = _options.NetBiosComputerName,
                DnsDomainName = _options.DnsDomainName,
                DnsComputerName = _options.DnsComputerName,
                DceStyle = true,
            };
            return (_options.SecurityContextFactory!.CreateServer(options), options);
        }
        catch (NotSupportedException)
        {
            return null;
        }
    }

    private async ValueTask<IReadOnlyList<ServerEvent>> BindAsync(
        RpcPdu pdu, Bind bind, CancellationToken cancellationToken)
    {
        // Closed unless it all succeeds.
        _state = State.Closed;
        if (bind.MaxTransmitFragment < Bind.MinMaxFragment || bind.MaxReceiveFragment < Bind.MinMaxFragment)
        {
            return Nak(pdu.CallId, RejectReason.LocalLimitExceeded);
        }

        AuthVerifier? answer = null;
        if (pdu.Auth is { } auth)
        {
            if (CreateSecurityContext(auth.AuthType) is not var (context, options))
            {
                return Nak(pdu.CallId, RejectReason.AuthenticationTypeNotRecognized);
            }

            _security = new Security(context, options, auth, pdu.Flags.HasFlag(PfcFlags.SupportHeaderSign));
            if (auth.AuthLevel is < AuthLevel.Connect or > AuthLevel.PacketPrivacy
                || await _security.StepAsync(auth.Token, cancellationToken).ConfigureAwait(false) is not { } token)
            {
                return Nak(pdu.CallId, RejectReason.NotSpecified);
            }

            answer = _security.Verifier(token);
        }

        MaxTransmitFragment = Math.Min(MaxTransmitFragment, bind.MaxReceiveFragment);
        MaxReceiveFragment = Math.Min(MaxReceiveFragment, bind.MaxTransmitFragment);
        if (bind.AssociationGroupId != 0)
        {
            AssociationGroupId = bind.AssociationGroupId;
        }

        var flags = PfcFlags.SingleFragment | (pdu.Flags & PfcFlags.ConcurrentMultiplexing);
        var acknowledgment = Acknowledge(pdu.CallId, bind, PacketType.BindAck, _secondaryAddress, flags, answer);
        _state = State.Bound;
        return [acknowledgment];
    }

    private async ValueTask<IReadOnlyList<ServerEvent>> AlterContextAsync(
        RpcPdu pdu, Bind alter, CancellationToken cancellationToken)
    {
        var token = await ContinueAuthenticationAsync(pdu.Auth, cancellationToken).ConfigureAwait(false);

        // Without a security context since the bind, there is none to go on with either.
        if (pdu.Auth is not null && _security is null or { HasFailed: true })
        {
            return [new ServerEvent.Send(Fault(pdu.CallId, 0, RpcStatus.ErrorAccessDenied))];
        }

        var answer = token is { Length: > 0 } ? _security?.Verifier(token) : null;
        return
        [
            Acknowledge(pdu.CallId, alter, PacketType.AlterContextResponse, "", PfcFlags.SingleFragment, answer),
        ];
    }

    private ServerEvent.Send Acknowledge(
        uint callId, Bind bind, PacketType type, string secondaryAddress, PfcFlags flags, AuthVerifier? auth)
    {
        var body = new BindAck(type)
        {
            MaxTransmitFragment = MaxTransmitFragment,
            MaxReceiveFragment = MaxReceiveFragment,
            AssociationGroupId = AssociationGroupId,
            SecondaryAddress = secondaryAddress,
            Results = [.. bind.Contexts.Select(Negotiate)],
        };
        return new ServerEvent.Send(new RpcPdu(callId, body)
        {
            Flags = IsHeaderSigned ? flags | PfcFlags.SupportHeaderSign : flags,
            Auth = auth,
        }.Encode());
    }

    /// <summary>The answer to a context of a bind or alter_context, which it adds if it accepts it.</summary>
    private ContextResult Negotiate(ContextElement element)
    {
        foreach (var syntax in element.TransferSyntaxes)
        {
            if (syntax.BindTimeFeatures is { } offered)
            {
                BindTimeFeatures = offered & _options.BindTimeFeatures;
                return ContextResult.NegotiateAck(BindTimeFeatures);
            }
        }

        var wanted = element.AbstractSyntax;
        if (!_options.AcceptAnyInterface
            && !_interfaces.Any(i => i.Uuid == wanted.Uuid && i.Major == wanted.Major))
        {
            return ContextResult.Rejected(ProviderReason.AbstractSyntaxNotSupported);
        }

        foreach (var id in element.TransferSyntaxes)
        {
            if (id.NdrSyntax is not { } syntax || !_options.Syntaxes.Contains(syntax))
            {
                continue;
            }

            var context = new PresentationContext(element.ContextId, wanted, syntax);
            var existing = _contexts.FindIndex(c => c.ContextId == element.ContextId);
            if (existing < 0)
            {
                _contexts.Add(context);
            }
            else if (_contexts[existing] != context)
            {
                // A context ID keeps its meaning for the life of the association.
                break;
            }

            return ContextResult.Accepted(id);
        }

        return ContextResult.Rejected(ProviderReason.ProposedTransferSyntaxesNotSupported);
    }

    /// <summary>
    /// Runs a leg of the authentication, of an auth3 or alter_context. Returns the token to answer with, null when there is
    /// no leg or it failed.
    /// </summary>
    private async ValueTask<byte[]?> ContinueAuthenticationAsync(AuthVerifier? auth, CancellationToken cancellationToken)
    {
        if (auth is null || _security is not { } security)
        {
            return null;
        }

        // The legs of an exchange are those of one security context: a client that names another one, or another level, would
        // have a proxy believe that its calls are protected as they are not.
        if (security.Protection is not null || security.HasFailed || !security.IsNamedBy(auth))
        {
            security.HasFailed = true;
            return null;
        }

        return await security.StepAsync(auth.Token, cancellationToken).ConfigureAwait(false);
    }

    private IReadOnlyList<ServerEvent> ReceiveRequest(ReadOnlySpan<byte> input)
    {
        if (_state != State.Bound)
        {
            throw new WireFormatException("request before the bind");
        }

        if (input.Length < PduHeader.Size)
        {
            throw new WireFormatException("the RPC PDU is too short");
        }

        var bytes = input.ToArray();
        if (Protection is { } protection)
        {
            if (BinaryPrimitives.ReadUInt16LittleEndian(input[PduHeader.AuthLengthOffset..]) == 0)
            {
                throw new WireFormatException("unprotected request on a protected association");
            }

            var hasObject = ((PfcFlags)input[3]).HasFlag(PfcFlags.ObjectUuid);
            protection.Unprotect(bytes, PduHeader.RequestSize + (hasObject ? ObjectSize : 0));
        }

        var pdu = RpcPdu.Decode(bytes);
        var request = (Request)pdu.Body;
        if (Protection is not null && pdu.Auth?.AuthLevel != AuthLevel)
        {
            throw new WireFormatException("request at another authentication level");
        }

        if (_security is { Protection: null } or { HasFailed: true } || AuthLevel < _options.MinimumAuthLevel)
        {
            return Refused(pdu, request, RpcStatus.ErrorAccessDenied);
        }

        var index = _contexts.FindIndex(c => c.ContextId == request.ContextId);
        if (index < 0)
        {
            return Refused(pdu, request, RpcStatus.NcaSUnkIf);
        }

        var partial = Reassemble(pdu, request, _contexts[index]);
        if (partial.IsStreaming && !pdu.IsLastFragment)
        {
            // The verification trailer is whole in the last fragment.
            var stub = pdu.StubData.ToArray();
            return
            [
                pdu.IsFirstFragment
                    ? new ServerEvent.StreamStart(partial.ToCall(pdu.CallId, stub, null), IsLast: false)
                    : new ServerEvent.StreamPart(pdu.CallId, stub, IsLast: false),
            ];
        }

        return pdu.IsLastFragment ? Complete(pdu, request, partial, input) : [];
    }

    /// <summary>The refusal of a call, once its last fragment came.</summary>
    private IReadOnlyList<ServerEvent> Refused(RpcPdu pdu, Request request, uint status)
    {
        _partial.Remove(pdu.CallId);
        return pdu.IsLastFragment ? [new ServerEvent.Refuse(pdu.CallId, request.ContextId, status)] : [];
    }

    /// <summary>The call of a fragment, whose stub data it adds unless the call streams.</summary>
    private Partial Reassemble(RpcPdu pdu, Request request, PresentationContext context)
    {
        if (pdu.IsFirstFragment)
        {
            if (!_partial.ContainsKey(pdu.CallId) && _partial.Count >= MaxPartialCalls)
            {
                throw new WireFormatException($"more than {MaxPartialCalls} calls in fragments at once");
            }

            _partial[pdu.CallId] =
                new Partial(context, request.Opnum, request.Object, _isStreaming(context.Interface, request.Opnum));
        }

        if (!_partial.TryGetValue(pdu.CallId, out var partial))
        {
            throw new WireFormatException($"request fragment of unknown call {pdu.CallId}");
        }

        if (partial.Context != context || partial.Opnum != request.Opnum)
        {
            throw new WireFormatException("request fragments of different calls share a call ID");
        }

        if (!partial.IsStreaming || pdu.IsLastFragment)
        {
            if (partial.Stub.Length + pdu.StubData.Length > Association.MaxStubSize)
            {
                throw new WireFormatException("the request is too large");
            }

            partial.Stub.WriteBytes(pdu.StubData.Span);
        }

        return partial;
    }

    private IReadOnlyList<ServerEvent> Complete(
        RpcPdu pdu, Request request, Partial partial, ReadOnlySpan<byte> header)
    {
        _partial.Remove(pdu.CallId);
        var continuesStream = partial.IsStreaming && !pdu.IsFirstFragment;
        var stub = partial.Stub.WrittenSpan;

        // Only under packet protection: elsewhere a trailer protects nothing, and stub data may look like one.
        VerificationTrailer? trailer = null;
        if (Protection is { } protection && VerificationTrailer.Find(stub, out var offset) is { } found)
        {
            var received = new VerificationHeader(
                header[2],
                BinaryPrimitives.ReadUInt32LittleEndian(header[4..]),
                pdu.CallId,
                request.ContextId,
                request.Opnum);
            if (!Matches(found, protection.SignsHeader, partial.Context, received))
            {
                var refusal = new ServerEvent.Refuse(pdu.CallId, request.ContextId, RpcStatus.ErrorAccessDenied);
                return continuesStream ? [new ServerEvent.StreamAborted(pdu.CallId), refusal] : [refusal];
            }

            trailer = found;
            stub = stub[..offset];
        }

        if (continuesStream)
        {
            return [new ServerEvent.StreamPart(pdu.CallId, stub.ToArray(), IsLast: true)];
        }

        var call = partial.ToCall(pdu.CallId, stub.ToArray(), trailer);
        return [partial.IsStreaming ? new ServerEvent.StreamStart(call, IsLast: true) : new ServerEvent.Call(call)];
    }

    /// <summary>The stub data of each fragment of a response but the last one.</summary>
    private int ChunkSize()
    {
        var size = MaxTransmitFragment - PduHeader.ResponseSize;
        if (Protection is { } protection)
        {
            size -= PduHeader.SecTrailerSize + protection.TokenSize;
            size -= size % PduHeader.AuthPadAlignment;
        }

        return size >= PduHeader.AuthPadAlignment
            ? size
            : throw new WireFormatException($"max_recv_frag is too small for a response: {MaxTransmitFragment}");
    }

    private byte[] ResponseFragment(ResponseStream stream, ReadOnlySpan<byte> chunk, bool isLast, int allocHint)
    {
        var flags = (stream.IsFirst ? PfcFlags.FirstFragment : 0) | (isLast ? PfcFlags.LastFragment : 0);
        stream.IsFirst = false;
        var padLength = Protection is null ? (byte)0 : AuthVerifier.PadLengthFor(chunk.Length);
        var stub = new byte[chunk.Length + padLength];
        chunk.CopyTo(stub);
        var response = new Response { AllocHint = (uint)allocHint, ContextId = stream.ContextId, StubData = stub };
        return Protect(stream.CallId, response, flags, padLength, PduHeader.ResponseSize);
    }

    private byte[] Fault(uint callId, ushort contextId, uint status, PfcFlags flags) =>
        Protect(callId, new Fault { ContextId = contextId, Status = status }, flags, 0, Pdu.Fault.HeaderSize);

    /// <summary>Encodes a response or a fault, protected when the association protects its packets.</summary>
    private byte[] Protect(uint callId, PduBody body, PfcFlags flags, byte padLength, int headerLength)
    {
        var bytes = new RpcPdu(callId, body)
        {
            Flags = flags,
            Auth = Protection?.CreateVerifier(padLength, _security!.ContextId),
        }.Encode();
        Protection?.Protect(bytes, headerLength);
        return bytes;
    }

    /// <summary>The security context of the association.</summary>
    private sealed class Security(
        ISecurityContext context, ServerSecurityOptions? options, AuthVerifier first, bool signsHeader)
    {
        public ISecurityContext Context => context;

        public AuthType AuthType => first.AuthType;

        public AuthLevel Level => first.AuthLevel;

        /// <summary>The number that the client gave it.</summary>
        public uint ContextId => first.ContextId;

        public bool SignsHeader => signsHeader;

        /// <summary>Set once the client is authenticated.</summary>
        public PacketProtection? Protection { get; private set; }

        /// <summary>The exchange failed: calls are denied.</summary>
        public bool HasFailed { get; set; }

        public bool IsNamedBy(AuthVerifier auth) =>
            auth.AuthType == AuthType && auth.AuthLevel == Level && auth.ContextId == ContextId;

        /// <summary>The token that answers the client's; null when the exchange failed.</summary>
        [SuppressMessage("Design", "CA1031", Justification = "whatever fails, the client is not authenticated")]
        public async ValueTask<byte[]?> StepAsync(byte[] token, CancellationToken cancellationToken)
        {
            try
            {
                var step = await context.StepAsync(token, cancellationToken).ConfigureAwait(false);
                if (step.IsComplete)
                {
                    if (options is not null && ClientAccounts.Find(context, options) is null)
                    {
                        HasFailed = true;
                        return null;
                    }

                    Protection = new PacketProtection(context, AuthType, Level, signsHeader);
                }

                return step.Token.ToArray();
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                HasFailed = true;
                return null;
            }
        }

        public AuthVerifier Verifier(byte[] token) => new()
        {
            AuthType = AuthType,
            AuthLevel = Level,
            ContextId = ContextId,
            Token = token,
        };
    }

    /// <summary>A request being reassembled, or received fragment by fragment when it streams.</summary>
    private sealed class Partial(PresentationContext context, ushort opnum, Guid? objectId, bool isStreaming)
    {
        public PresentationContext Context => context;

        public ushort Opnum => opnum;

        public bool IsStreaming => isStreaming;

        public WireWriter Stub { get; } = new();

        public IncomingCall ToCall(uint callId, byte[] stub, VerificationTrailer? trailer) =>
            new(callId, context, opnum, objectId, stub, trailer);
    }
}
