using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Connector;

/// <summary>
/// A presentation context of the association: an interface and the transfer syntax its calls use.
/// </summary>
public readonly record struct PresentationContext(ushort ContextId, SyntaxId Interface, NdrSyntax Syntax);

/// <summary>
/// The fragments of one request, to be sent in order: protected fragments carry sequence numbers.
/// </summary>
public readonly record struct Call(uint CallId, IReadOnlyList<byte[]> Fragments);

/// <summary>
/// A request whose stub data is sent as it is produced (<see cref="Association.StartRequest"/>), for <c>[in]</c> pipes.
/// </summary>
public sealed class RequestStream
{
    internal RequestStream(uint callId, ushort contextId, ushort opnum, Guid? objectId)
    {
        CallId = callId;
        ContextId = contextId;
        Opnum = opnum;
        Object = objectId;
    }

    public uint CallId { get; }

    internal ushort ContextId { get; }

    internal ushort Opnum { get; }

    internal Guid? Object { get; }

    /// <summary>Stub data not sent yet: at least the last fragment's.</summary>
    internal byte[] Pending { get; set; } = [];

    internal bool IsFirst { get; set; } = true;
}

/// <summary>What a received PDU amounts to.</summary>
public abstract record Received
{
    private Received()
    {
    }

    /// <summary>
    /// A fragment of a response: more follow. Also the answer, or part of it, to a call abandoned with
    /// <see cref="Association.Orphan"/>, which is discarded.
    /// </summary>
    public sealed record Fragment(uint CallId) : Received;

    /// <summary>The whole response of a call, reassembled and unprotected.</summary>
    public sealed record Response(uint CallId, ushort ContextId, byte[] StubData) : Received;

    /// <summary>
    /// A fragment of the response of a call whose response streams (<see cref="Association.StreamResponse"/>): its stub data,
    /// unprotected, and whether it is the last.
    /// </summary>
    public sealed record ResponsePart(uint CallId, byte[] StubData, bool IsLast) : Received;

    /// <summary>
    /// The call failed. With <see cref="RpcStatus.NcaSOutArgsTooBig"/> the server may still be sending a response over
    /// <see cref="Association.MaxStubSize"/>, whose rest is discarded: <see cref="Association.Orphan"/> gives what tells it to
    /// stop.
    /// </summary>
    public sealed record Fault(uint CallId, uint Status) : Received;

    /// <summary>
    /// The server answered an alter_context: these contexts were added (none if it rejected the interface).
    /// </summary>
    public sealed record ContextsAltered(IReadOnlyList<PresentationContext> Added) : Received;

    /// <summary>The server asks the client to close the connection.</summary>
    public sealed record Shutdown : Received;
}

/// <summary>
/// A bound association (C706 12.4, MS-RPCE 3.3.1.5): presentation contexts, negotiated fragment sizes, the security context,
/// and the calls, their fragments and their protection. Not thread-safe.
/// </summary>
public sealed class Association : IDisposable
{
    /// <summary>Upper bound of a reassembled stub, against servers that never send the last fragment.</summary>
    public const int MaxStubSize = 64 * 1024 * 1024;

    /// <summary>Size of an object UUID in a request.</summary>
    private const int ObjectSize = 16;

    private readonly BindConfig _config;
    private readonly List<PresentationContext> _contexts;

    /// <summary>
    /// The contexts that others of the same interface replaced: the server still knows them, and calls that started on them go
    /// on.
    /// </summary>
    private readonly List<PresentationContext> _replaced = [];
    private readonly PacketProtection? _protection;
    private readonly Dictionary<uint, Outstanding> _outstanding = [];

    /// <summary>Calls abandoned before their answer, whose answer is discarded.</summary>
    private readonly HashSet<uint> _orphaned = [];

    /// <summary>The contexts a verification trailer stated: on the first request of each, as Windows does.</summary>
    private readonly HashSet<ushort> _statedContexts = [];

    /// <summary>A verification trailer stated the bitmask: on the first request only, as Windows does.</summary>
    private bool _statedBitmask;
    private uint _nextCallId = 2;
    private ushort _nextContextId;
    private (uint CallId, IReadOnlyList<ContextElement> Offered)? _alter;

    internal Association(
        BindConfig config,
        List<PresentationContext> contexts,
        BindAck ack,
        PacketProtection? protection,
        ushort nextContextId)
    {
        _config = config;
        _contexts = contexts;
        _protection = protection;
        _nextContextId = nextContextId;
        AssociationGroupId = ack.AssociationGroupId;
        SecondaryAddress = ack.SecondaryAddress;

        // The server receives at most its max_recv_frag and sends at most its max_xmit_frag.
        MaxTransmitFragment = Math.Min(config.MaxTransmitFragment, ack.MaxReceiveFragment);
        MaxReceiveFragment = Math.Min(config.MaxReceiveFragment, ack.MaxTransmitFragment);
        BindTimeFeatures = (ack.BindTimeFeatures ?? BindTimeFeatures.None) & config.BindTimeFeatures;
    }

    /// <summary>The presentation contexts, one per interface.</summary>
    public IReadOnlyList<PresentationContext> Contexts => _contexts;

    /// <summary>The association group, to join from another connection.</summary>
    public uint AssociationGroupId { get; }

    /// <summary>The server's secondary address (its port or pipe name).</summary>
    public string SecondaryAddress { get; }

    /// <summary>Largest fragment the client sends.</summary>
    public ushort MaxTransmitFragment { get; }

    /// <summary>Largest fragment the server sends.</summary>
    public ushort MaxReceiveFragment { get; }

    /// <summary>The bind time features both sides support.</summary>
    public BindTimeFeatures BindTimeFeatures { get; }

    /// <summary>The authentication level; <see cref="AuthLevel.None"/> without a security context.</summary>
    public AuthLevel AuthLevel => _protection?.Level ?? AuthLevel.None;

    /// <summary>Whether header signing was negotiated.</summary>
    public bool IsHeaderSigned => _protection is { SignsHeader: true };

    /// <summary>Calls sent and not answered yet.</summary>
    public int OutstandingCalls => _outstanding.Count;

    /// <summary>The presentation context of <paramref name="syntax"/>, or null if the server did not accept it.</summary>
    public PresentationContext? Context(SyntaxId syntax)
    {
        var index = _contexts.FindIndex(c => c.Interface == syntax);
        return index < 0 ? null : _contexts[index];
    }

    /// <summary>Splits a request into fragments and protects them.</summary>
    /// <param name="objectId">The object UUID (an IPID for DCOM).</param>
    public Call Request(ushort contextId, ushort opnum, Guid? objectId, ReadOnlySpan<byte> stub)
    {
        var stream = StartRequest(contextId, opnum, objectId);
        return new Call(stream.CallId, FinishRequest(stream, stub));
    }

    /// <summary>
    /// Starts a request whose stub data is sent in parts (<see cref="RequestPart"/>, then <see cref="FinishRequest"/>), as
    /// <c>[in]</c> pipes are: the fragments of the call must go out in order, and no other request's fragment between them.
    /// </summary>
    public RequestStream StartRequest(ushort contextId, ushort opnum, Guid? objectId)
    {
        _ = ContextOf(contextId) ?? throw new ArgumentException($"no presentation context {contextId}", nameof(contextId));

        _ = ChunkSize(objectId is not null);
        var callId = NextCallId();
        _outstanding.Add(callId, new Outstanding(contextId));
        return new RequestStream(callId, contextId, opnum, objectId);
    }

    /// <summary>
    /// Adds stub data to a request: returns the fragments it completes (possibly none), protected. The last fragment is held
    /// back until <see cref="FinishRequest"/>.
    /// </summary>
    public IReadOnlyList<byte[]> RequestPart(RequestStream stream, ReadOnlySpan<byte> stub)
    {
        byte[] pending = [.. stream.Pending, .. stub];

        // Whole fragments, as long as more than a fragment's worth remains (the verification trailer goes in the last one,
        // with what is left).
        var size = ChunkSize(stream.Object is not null);
        var whole = Math.Max(pending.Length - 1, 0) / size * size;
        stream.Pending = pending[whole..];
        var fragments = new List<byte[]>();
        for (var offset = 0; offset < whole; offset += size)
        {
            // The size of the request is not known yet: an allocation hint of 0.
            fragments.Add(RequestFragment(stream, pending.AsSpan(offset, size), false, 0));
        }

        return fragments;
    }

    /// <summary>Ends a request with its last stub data: returns its remaining fragments, the last one flagged.</summary>
    public IReadOnlyList<byte[]> FinishRequest(RequestStream stream, ReadOnlySpan<byte> stub)
    {
        byte[] pending = [.. stream.Pending, .. stub];
        stream.Pending = [];
        var size = ChunkSize(stream.Object is not null);

        // The verification trailer goes whole in the last fragment (MS-RPCE 2.2.2.13): the fragment before it is then shorter,
        // still a multiple of the padding alignment.
        var tail = int.MaxValue;
        if (CreateTrailer(stream) is { } trailer)
        {
            tail = pending.Length - pending.Length % PduHeader.AuthPadAlignment;
            pending = trailer.AppendTo(pending);
            if (pending.Length - tail > size)
            {
                tail = int.MaxValue;
            }
        }

        var fragments = new List<byte[]>();
        var offset = 0;
        do
        {
            var remaining = pending.Length - offset;
            var length = Math.Min(remaining, size);
            if (offset < tail && offset + length > tail && length < remaining)
            {
                length = tail - offset;
            }

            fragments.Add(RequestFragment(stream, pending.AsSpan(offset, length), length == remaining, remaining));
            offset += length;
        }
        while (offset < pending.Length);
        return fragments;
    }

    /// <summary>
    /// Hands the response of a call over fragment by fragment (<see cref="Received.ResponsePart"/>) instead of reassembled, as
    /// <c>[out]</c> pipes are read: its size is then not limited to <see cref="MaxStubSize"/>.
    /// </summary>
    public void StreamResponse(uint callId)
    {
        if (!_outstanding.TryGetValue(callId, out var outstanding))
        {
            throw new ArgumentException($"no outstanding call {callId}", nameof(callId));
        }

        outstanding.IsStreaming = true;
    }

    /// <summary>
    /// Abandons a call sent and not answered yet (its caller gave up, after a timeout): its answer will be discarded. Returns
    /// the orphaned PDU to send when the server keeps the connection open after one
    /// (<see cref="BindTimeFeatures.KeepConnectionOnOrphan"/>, MS-RPCE 3.3.1.5.10), so that it can stop the call; null
    /// otherwise, or when the call is not outstanding.
    /// </summary>
    /// <remarks>
    /// Without that bind time feature, a client that sends an orphaned PDU must close the connection; this one sends none and
    /// keeps the connection, whose server still answers the call.
    /// </remarks>
    public byte[]? Orphan(uint callId)
    {
        if (!_outstanding.Remove(callId))
        {
            return null;
        }

        _orphaned.Add(callId);
        return BindTimeFeatures.HasFlag(BindTimeFeatures.KeepConnectionOnOrphan)
            ? new RpcPdu(callId, new EmptyBody(PacketType.Orphaned)).Encode()
            : null;
    }

    /// <summary>
    /// Adds a presentation context for <paramref name="syntax"/> with an alter_context PDU, offering NDR 2.0 and, with
    /// <paramref name="ndr64"/>, NDR64; the answer comes back through <see cref="Receive"/> as
    /// <see cref="Received.ContextsAltered"/>, empty when the server rejected the interface.
    /// </summary>
    /// <remarks>
    /// One interface per alter_context: Windows accepts at most one context of those offered together (MS-RPCE 3.3.1.5.6).
    /// </remarks>
    /// <param name="callId">The call ID of the exchange, which a fault may answer.</param>
    public byte[] AlterContext(SyntaxId syntax, bool ndr64, out uint callId)
    {
        if (_alter is not null)
        {
            throw new InvalidOperationException("an alter_context is already in progress");
        }

        var offered = Binder.AlterOffers(syntax, ndr64, ref _nextContextId);
        callId = NextCallId();
        _alter = (callId, offered);
        var bind = new Bind(PacketType.AlterContext)
        {
            MaxTransmitFragment = MaxTransmitFragment,
            MaxReceiveFragment = MaxReceiveFragment,
            AssociationGroupId = AssociationGroupId,
            Contexts = offered,
        };
        return new RpcPdu(callId, bind).Encode();
    }

    /// <summary>Processes one PDU from the server, which it decrypts in place.</summary>
    public Received Receive(Span<byte> input)
    {
        var isVerified = Unprotect(input);
        var pdu = RpcPdu.Decode(input);
        if (isVerified && pdu.Auth?.AuthLevel != AuthLevel)
        {
            throw new WireFormatException("the server answered at another authentication level");
        }

        switch (pdu.Body)
        {
            case Response or Fault when _orphaned.Contains(pdu.CallId):
                // The answer to an abandoned call (unprotected above, which keeps the sequence numbers in step).
                if (pdu.IsLastFragment || pdu.Body is Fault)
                {
                    _orphaned.Remove(pdu.CallId);
                }

                return new Received.Fragment(pdu.CallId);

            case Response response:
                return ReceiveResponse(pdu, response);

            case Fault fault:
                if (_alter?.CallId == pdu.CallId)
                {
                    _alter = null;
                }
                else if (!_outstanding.Remove(pdu.CallId) && pdu.CallId != 0)
                {
                    throw new WireFormatException($"fault for unknown call {pdu.CallId}");
                }

                return new Received.Fault(pdu.CallId, fault.Status);

            case BindAck { PacketType: PacketType.AlterContextResponse } ack:
                if (_alter is not { } alter || alter.CallId != pdu.CallId)
                {
                    throw new WireFormatException("unexpected alter_context_resp");
                }

                _alter = null;
                var added = Binder.SelectAltered(alter.Offered, ack.Results);
                foreach (var context in added)
                {
                    _replaced.AddRange(_contexts.Where(c => c.Interface == context.Interface));
                    _contexts.RemoveAll(c => c.Interface == context.Interface);
                    _contexts.Add(context);
                }

                return new Received.ContextsAltered(added);

            case EmptyBody { PacketType: PacketType.Shutdown }:
                return new Received.Shutdown();

            default:
                throw new WireFormatException($"unexpected {pdu.PacketType} PDU on an association");
        }
    }

    public void Dispose() => _protection?.Dispose();

    /// <summary>
    /// Checks and decrypts a response or a fault. False when there is nothing to check, or when a fault does not pass: a fault
    /// may come unprotected, and tells no more than that the call failed.
    /// </summary>
    private bool Unprotect(Span<byte> input)
    {
        if (_protection is not { ProtectsPackets: true } protection || input.Length < PduHeader.Size)
        {
            return false;
        }

        var type = (PacketType)input[2];
        if (type is not (PacketType.Response or PacketType.Fault))
        {
            return false;
        }

        if (BinaryPrimitives.ReadUInt16LittleEndian(input[PduHeader.AuthLengthOffset..]) == 0)
        {
            return type == PacketType.Fault
                ? false
                : throw new WireFormatException("unprotected response on a protected association");
        }

        if (type == PacketType.Response)
        {
            protection.Unprotect(input, PduHeader.ResponseSize);
            return true;
        }

        // The check clears what it decrypts when it fails, but the status of a fault is in its header.
        try
        {
            protection.Unprotect(input, Fault.HeaderSize);
            return true;
        }
        catch (Exception e) when (e is SecurityContextException or WireFormatException)
        {
            return false;
        }
    }

    private Received ReceiveResponse(RpcPdu pdu, Response response)
    {
        if (!_outstanding.TryGetValue(pdu.CallId, out var outstanding))
        {
            throw new WireFormatException($"response to unknown call {pdu.CallId}");
        }

        if (response.ContextId != outstanding.ContextId)
        {
            throw new WireFormatException("response on another presentation context");
        }

        if (pdu.IsFirstFragment)
        {
            outstanding.Stub.Clear();
            outstanding.IsStarted = true;
        }
        else if (!outstanding.IsStarted)
        {
            throw new WireFormatException("response fragment without its first fragment");
        }

        var stub = pdu.StubData.Span;
        if (pdu.IsLastFragment)
        {
            _outstanding.Remove(pdu.CallId);
        }

        if (outstanding.IsStreaming)
        {
            return new Received.ResponsePart(pdu.CallId, stub.ToArray(), pdu.IsLastFragment);
        }

        if (outstanding.IsTooBig)
        {
            return new Received.Fragment(pdu.CallId);
        }

        if (outstanding.Stub.Length + stub.Length > MaxStubSize)
        {
            outstanding.IsTooBig = true;
            outstanding.Stub = new WireWriter();
            return new Received.Fault(pdu.CallId, RpcStatus.NcaSOutArgsTooBig);
        }

        outstanding.Stub.WriteBytes(stub);
        return pdu.IsLastFragment
            ? new Received.Response(pdu.CallId, outstanding.ContextId, outstanding.Stub.ToArray())
            : new Received.Fragment(pdu.CallId);
    }

    private uint NextCallId()
    {
        var callId = _nextCallId;
        _nextCallId = callId == uint.MaxValue ? 2 : callId + 1;
        return callId;
    }

    /// <summary>
    /// The verification trailer of a request (MS-RPCE 2.2.2.13), on a protected association: the bitmask on the first request
    /// (when the bind offered header signing), the presentation context on the first request of each context, and the header
    /// fields on every request when the header is not signed. The server checks them against what it received, which detects a
    /// bind or alter_context changed on the way (those are not protected) and, without header signing, a request header changed
    /// on the way.
    /// </summary>
    private VerificationTrailer? CreateTrailer(RequestStream request)
    {
        if (_protection is not { ProtectsPackets: true } protection || !_config.VerificationTrailer)
        {
            return null;
        }

        var trailer = new VerificationTrailer
        {
            Bitmask = !_statedBitmask && _config.HeaderSigning
                ? VerificationTrailer.ClientSupportHeaderSigning
                : null,
            PresentationContext = ContextOf(request.ContextId) is { } context && _statedContexts.Add(request.ContextId)
                ? (context.Interface, SyntaxId.From(context.Syntax))
                : null,
            Header = protection.SignsHeader
                ? null
                : new VerificationHeader(
                    (byte)PacketType.Request,
                    BinaryPrimitives.ReadUInt32LittleEndian(PduHeader.DataRepresentation),
                    request.CallId,
                    request.ContextId,
                    request.Opnum),
        };
        _statedBitmask = true;
        return trailer.IsEmpty ? null : trailer;
    }

    /// <summary>A presentation context by its number, even if another one replaced it.</summary>
    private PresentationContext? ContextOf(ushort contextId)
    {
        foreach (var context in _contexts.Concat(_replaced))
        {
            if (context.ContextId == contextId)
            {
                return context;
            }
        }

        return null;
    }

    /// <summary>The stub data of each fragment of a request but the last one.</summary>
    private int ChunkSize(bool hasObject)
    {
        var size = MaxTransmitFragment - HeaderLength(hasObject);
        if (_protection is { ProtectsPackets: true })
        {
            // Only the last fragment is padded: the others hold a multiple of the padding alignment.
            size -= PduHeader.SecTrailerSize + _protection.TokenSize;
            size -= size % PduHeader.AuthPadAlignment;
        }

        return size >= PduHeader.AuthPadAlignment
            ? size
            : throw new WireFormatException($"max_recv_frag is too small for a request: {MaxTransmitFragment}");
    }

    private static int HeaderLength(bool hasObject) => PduHeader.RequestSize + (hasObject ? ObjectSize : 0);

    private byte[] RequestFragment(RequestStream stream, ReadOnlySpan<byte> chunk, bool isLast, int allocHint)
    {
        var flags = (stream.IsFirst ? PfcFlags.FirstFragment : 0) | (isLast ? PfcFlags.LastFragment : 0);
        stream.IsFirst = false;
        var protection = _protection is { ProtectsPackets: true } ? _protection : null;
        var padLength = protection is null ? (byte)0 : AuthVerifier.PadLengthFor(chunk.Length);
        var stub = new byte[chunk.Length + padLength];
        chunk.CopyTo(stub);
        var request = new Request
        {
            AllocHint = (uint)allocHint,
            ContextId = stream.ContextId,
            Opnum = stream.Opnum,
            Object = stream.Object,
            StubData = stub,
        };
        var bytes = new RpcPdu(stream.CallId, request)
        {
            Flags = flags,
            Auth = protection?.CreateVerifier(padLength),
        }.Encode();
        protection?.Protect(bytes, HeaderLength(stream.Object is not null));
        return bytes;
    }

    private sealed class Outstanding(ushort contextId)
    {
        public ushort ContextId => contextId;

        public WireWriter Stub { get; set; } = new();

        public bool IsStarted { get; set; }

        /// <summary>Response fragments are handed over one by one, not reassembled.</summary>
        public bool IsStreaming { get; set; }

        /// <summary>The response went over <see cref="MaxStubSize"/>: the call failed, and the rest is discarded.</summary>
        public bool IsTooBig { get; set; }
    }
}
