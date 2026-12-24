using System.Diagnostics.CodeAnalysis;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Proxy;

/// <summary>What to send after a PDU, in order.</summary>
public sealed record RelayOutput
{
    public IReadOnlyList<byte[]> ToServer { get; init; } = [];

    public IReadOnlyList<byte[]> ToClient { get; init; } = [];

    /// <summary>
    /// Close both connections after that: a call was denied on an association that protects its packets, whose sequence numbers no
    /// longer match on both sides.
    /// </summary>
    public bool Close { get; init; }
}

/// <summary>
/// Relays the PDUs of one connection between an RPC client and a server, without I/O (C706 12, MS-RPCE 3.3.1). It follows the
/// association from what passes, and forwards each PDU as it is, but where the filter decides otherwise. Not thread-safe.
/// </summary>
/// <remarks>
/// <para>
/// A bind or alter_context that is denied is answered here, and so is a request, none of whose fragments reach the server. When
/// the association signs or seals its packets, the connection then ends: the server would refuse the next one, whose number is not
/// the one it expects.
/// </para>
/// <para>
/// The fragments of a request whose stub the filter wants are held until the last one; the others go on as they come.
/// </para>
/// <para>A side that breaks the protocol fails with <see cref="WireFormatException"/>: close the connections then.</para>
/// </remarks>
public sealed class Relay
{
    /// <summary>The largest stub held for the filter.</summary>
    public const int MaxHeldStub = 16 * 1024 * 1024;

    /// <summary>The most that is held for the filter on a connection, all its calls together.</summary>
    internal const int MaxHeld = 4 * MaxHeldStub;

    /// <summary>
    /// The most calls followed at a time. Each takes memory besides what is held of it, and a client may start calls that the
    /// server never sees, or never answers.
    /// </summary>
    internal const int MaxCalls = 4096;

    /// <summary>The most binds and alter_contexts that wait for their answer. Clients send one at a time.</summary>
    internal const int MaxOffers = 32;

    private const int ObjectSize = 16;

    private readonly RpcFilter _filter;
    private readonly bool _keepsResponses;
    private readonly Dictionary<ushort, (SyntaxId Interface, NdrSyntax? Syntax)> _contexts = [];
    private readonly Dictionary<uint, Offer> _offers = [];
    private readonly Dictionary<uint, Call> _calls = [];

    /// <summary>
    /// The levels of the security contexts, by their number: those of the bind and alter_contexts that the server accepted. One
    /// that it or the filter refused does not count, or a client could pass clear stubs off as sealed ones.
    /// </summary>
    private readonly Dictionary<uint, AuthLevel> _securityContexts = [];

    /// <summary>The server accepted a bind, and the client has the next leg of the authentication.</summary>
    private bool _isLoginAnswered;
    private ushort _maxServerFragment = Bind.DefaultMaxFragment;

    /// <param name="filter">Decides what passes.</param>
    /// <param name="keepsResponses">
    /// Reassembles the responses to give their stubs to <see cref="RpcFilter.OnResponse"/>, unless they are sealed or too long.
    /// They are forwarded as they come all the same.
    /// </param>
    public Relay(RpcFilter filter, bool keepsResponses = false)
    {
        ArgumentNullException.ThrowIfNull(filter);
        _filter = filter;
        _keepsResponses = keepsResponses;
    }

    /// <summary>The package and the level of the association, once the server accepted a bind with them.</summary>
    public (AuthType Type, AuthLevel Level)? Auth { get; private set; }

    /// <summary>
    /// How long the client and the server may take, in all, until the client has bound and authenticated, before
    /// <see cref="RpcProxy.RelayAsync"/> closes both connections; <see cref="Timeout.InfiniteTimeSpan"/> for no limit.
    /// </summary>
    public TimeSpan LoginTimeout { get; init; } = TimeSpan.FromSeconds(45);

    /// <summary>
    /// The server accepted a bind, and the client went on after the answer if it authenticates: its login has a leg after that
    /// one, but for the Netlogon secure channel. Whether the server took the login shows at the calls.
    /// </summary>
    public bool IsLoggedIn { get; private set; }

    /// <summary>Measures <see cref="LoginTimeout"/>.</summary>
    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>The bytes of the requests held.</summary>
    internal int Held { get; private set; }

    /// <summary>The bytes of the responses being reassembled.</summary>
    internal int Kept { get; private set; }

    internal int CallCount => _calls.Count;

    internal int OfferCount => _offers.Count;

    /// <summary>How much of a stub is visible at a level.</summary>
    public static StubVisibility VisibilityOf(AuthLevel level) => level switch
    {
        >= AuthLevel.PacketPrivacy => StubVisibility.Sealed,
        >= AuthLevel.PacketIntegrity => StubVisibility.Signed,
        _ => StubVisibility.Clear,
    };

    /// <summary>Handles a PDU of the client.</summary>
    [SuppressMessage("Design", "CA1062", Justification = "decoding checks it")]
    public RelayOutput FromClient(byte[] bytes)
    {
        var pdu = RpcPdu.Decode(bytes);
        IsLoggedIn |= _isLoginAnswered;
        return pdu.Body switch
        {
            Bind bind => FromClient(bytes, pdu, bind),
            Request request => FromClient(bytes, pdu, request),
            EmptyBody { PacketType: PacketType.Orphaned } => Orphan(bytes, pdu.CallId),
            EmptyBody { PacketType: PacketType.CoCancel } => Cancel(bytes, pdu.CallId),
            _ => new RelayOutput { ToServer = [bytes] },
        };
    }

    /// <summary>Handles a PDU of the server, which always goes to the client.</summary>
    public RelayOutput FromServer(byte[] bytes)
    {
        var pdu = RpcPdu.Decode(bytes);
        switch (pdu.Body)
        {
            case BindAck acknowledgment:
                Accept(pdu, acknowledgment);
                break;
            case BindNak:
                _offers.Remove(pdu.CallId);
                break;
            case Response:
                Keep(pdu);
                if (pdu.IsLastFragment
                    && _calls.GetValueOrDefault(pdu.CallId) is { State: CallState.Forwarded } answered)
                {
                    var stub = answered.Response?.WrittenMemory;
                    End(answered);
                    _filter.OnResponse(answered.Info, null, stub);
                }

                break;
            case Fault fault:
                // It may answer an alter_context, too.
                _offers.Remove(pdu.CallId);
                if (_calls.GetValueOrDefault(pdu.CallId) is { State: CallState.Forwarded } failed)
                {
                    End(failed);
                    _filter.OnResponse(failed.Info, fault.Status, null);
                }

                break;
        }

        return new RelayOutput { ToClient = [bytes] };
    }

    /// <summary>The fault for a call that the relay answers itself. Clients accept one without protection.</summary>
    private static byte[] CreateFault(uint callId, ushort contextId, uint status) =>
        new RpcPdu(callId, new Fault { ContextId = contextId, Status = status })
        {
            Flags = PfcFlags.SingleFragment | PfcFlags.DidNotExecute,
        }.Encode();

    private RelayOutput FromClient(byte[] bytes, RpcPdu pdu, Bind bind)
    {
        var isAlterContext = bind.PacketType == PacketType.AlterContext;
        CheckOffer(pdu.CallId, bind.Contexts);
        var info = new BindInfo
        {
            CallId = pdu.CallId,
            IsAlterContext = isAlterContext,
            Interfaces =
            [
                .. bind.Contexts
                    .Where(c => !c.TransferSyntaxes.Any(s => s.BindTimeFeatures is not null))
                    .Select(c => c.AbstractSyntax)
                    .Distinct(),
            ],
            Auth = pdu.Auth is { } auth ? (auth.AuthType, auth.AuthLevel) : null,
        };
        if (_filter.OnBind(info))
        {
            if (_offers.Count >= MaxOffers)
            {
                throw new WireFormatException("too many binds without an answer");
            }

            _offers.Add(pdu.CallId, new Offer(bind.Contexts, !isAlterContext, pdu.Auth));
            return new RelayOutput { ToServer = [bytes] };
        }

        var answer = isAlterContext
            ? CreateFault(pdu.CallId, 0, RpcStatus.ErrorAccessDenied)
            : new RpcPdu(
                pdu.CallId,
                new BindNak { RejectReason = RejectReason.NotSpecified, Versions = [(PduHeader.RpcVersion, 0)] }).Encode();
        return new RelayOutput { ToClient = [answer] };
    }

    /// <summary>
    /// Refuses the binds and alter_contexts that could make the relay and the server disagree about a context, so that calls of an
    /// interface pass for those of another: a call ID that is in use, whose answer could be taken for another's, and a context
    /// with another interface than the one it has or is being given.
    /// </summary>
    private void CheckOffer(uint callId, IReadOnlyList<ContextElement> offered)
    {
        if (_offers.ContainsKey(callId) || _calls.ContainsKey(callId))
        {
            throw InUse(callId);
        }

        var given = new Dictionary<ushort, SyntaxId>();
        foreach (var element in _offers.Values.SelectMany(o => o.Contexts).Concat(offered))
        {
            var known = _contexts.TryGetValue(element.ContextId, out var context)
                ? context.Interface
                : given.GetValueOrDefault(element.ContextId, element.AbstractSyntax);
            if (known != element.AbstractSyntax)
            {
                throw new WireFormatException($"context {element.ContextId} is given another interface");
            }

            given[element.ContextId] = known;
        }
    }

    private static WireFormatException InUse(uint callId) => new($"call ID {callId} is in use");

    private void Accept(RpcPdu pdu, BindAck acknowledgment)
    {
        if (acknowledgment.PacketType == PacketType.BindAck)
        {
            _maxServerFragment = acknowledgment.MaxReceiveFragment;
        }

        if (!_offers.Remove(pdu.CallId, out var offer))
        {
            return;
        }

        // The protection is what both sides say it is: a client may claim more than the server applies.
        var answered = pdu.Auth?.AuthLevel;
        var level = offer.Auth is { } auth && answered < auth.AuthLevel ? answered.Value : offer.Auth?.AuthLevel;
        if (offer.IsBind)
        {
            Auth = offer.Auth is null ? null : (offer.Auth.AuthType, level!.Value);
            _isLoginAnswered = true;
            IsLoggedIn |= Auth is null or { Type: AuthType.Netlogon };
            _securityContexts.Clear();
        }

        // A further leg of an exchange does not change its level. And a new context has a token from the server: without one, the
        // server took the leg for the end of another exchange.
        if (offer.Auth is not null && (offer.IsBind || answered is not null))
        {
            _securityContexts.TryAdd(offer.Auth.ContextId, level!.Value);
        }

        foreach (var (element, result) in offer.Contexts.Zip(acknowledgment.Results))
        {
            if (result.IsAccepted)
            {
                _contexts[element.ContextId] = (element.AbstractSyntax, result.TransferSyntax.NdrSyntax);
            }
        }
    }

    /// <summary>The protection of a PDU: that of the security context it names, else that of the bind.</summary>
    private AuthLevel LevelOf(RpcPdu pdu) =>
        pdu.Auth is { } auth && _securityContexts.TryGetValue(auth.ContextId, out var level)
            ? level
            : Auth?.Level ?? AuthLevel.None;

    private RelayOutput FromClient(byte[] bytes, RpcPdu pdu, Request request)
    {
        if (pdu.IsFirstFragment && Start(pdu, request) is { } denial)
        {
            return denial;
        }

        if (!_calls.TryGetValue(pdu.CallId, out var call))
        {
            throw new WireFormatException($"request fragment of unknown call {pdu.CallId}");
        }

        switch (call.State)
        {
            case CallState.Forwarded:
                call.IsSent = pdu.IsLastFragment;
                if (pdu.IsLastFragment && call.IsMaybe)
                {
                    Forget(pdu.CallId);
                }

                return new RelayOutput { ToServer = [bytes] };
            case CallState.Answered:
                if (pdu.IsLastFragment)
                {
                    Forget(pdu.CallId);
                }

                return new RelayOutput { ToServer = [bytes] };
            case CallState.Dropped:
                return pdu.IsLastFragment ? EndDropped(pdu.CallId, call) : new RelayOutput();
            default:
                if (call.Stub.Length + pdu.StubData.Length > MaxHeldStub)
                {
                    throw new WireFormatException("the request is too large to hold");
                }

                call.Stub.WriteBytes(pdu.StubData.Span);
                Hold(call, bytes);
                return pdu.IsLastFragment ? Release(call) : new RelayOutput();
        }
    }

    /// <summary>Starts to follow a call. Returns the answer when it is denied at once.</summary>
    private RelayOutput? Start(RpcPdu pdu, Request request)
    {
        if (_offers.ContainsKey(pdu.CallId) || _calls.GetValueOrDefault(pdu.CallId) is { State: CallState.Held })
        {
            throw InUse(pdu.CallId);
        }

        Forget(pdu.CallId);
        if (_calls.Count >= MaxCalls && !ForgetAnswered())
        {
            throw new WireFormatException("too many calls without an answer");
        }

        var level = LevelOf(pdu);
        var isBound = _contexts.TryGetValue(request.ContextId, out var context);
        var call = new Call(new RequestInfo
        {
            CallId = pdu.CallId,
            ContextId = request.ContextId,
            Interface = isBound ? context.Interface : null,
            Syntax = context.Syntax,
            Opnum = request.Opnum,
            Object = request.Object,
            AuthLevel = level,
            Visibility = VisibilityOf(level),
        })
        {
            IsMaybe = pdu.Flags.HasFlag(PfcFlags.Maybe),
        };
        _calls.Add(pdu.CallId, call);
        if (call.Info.Visibility != StubVisibility.Sealed && _filter.WantsStub(call.Info))
        {
            return null;
        }

        // A stub that is not held cannot be rewritten.
        var verdict = _filter.OnRequest(call.Info, null);
        var status = verdict.Status ?? (verdict.Stub is null ? null : RpcStatus.ErrorAccessDenied);
        if (status is null)
        {
            call.State = CallState.Forwarded;
            return null;
        }

        call.State = CallState.Dropped;
        var fault = CreateFault(pdu.CallId, request.ContextId, status.Value);
        return pdu.IsLastFragment
            ? EndDropped(pdu.CallId, call) with { ToClient = [fault] }
            : new RelayOutput { ToClient = [fault] };
    }

    /// <summary>The end of a call that did not reach the server.</summary>
    private RelayOutput EndDropped(uint callId, Call call)
    {
        Forget(callId);
        return new RelayOutput { Close = call.Info.Visibility != StubVisibility.Clear };
    }

    private void Hold(Call call, byte[] bytes)
    {
        // Whole PDUs: fragments without stub data take room, too.
        if (Held + bytes.Length > MaxHeld)
        {
            throw new WireFormatException("too many requests to hold");
        }

        Held += bytes.Length;
        call.Fragments.Add(bytes);
    }

    /// <summary>Asks the filter about a request that is whole.</summary>
    private RelayOutput Release(Call call)
    {
        var info = call.Info;
        Forget(info.CallId);

        // A protected stub may end with a verification trailer.
        var stub = call.Stub.WrittenMemory;
        if (info.Visibility != StubVisibility.Clear && VerificationTrailer.Find(stub.Span, out var offset) is not null)
        {
            stub = stub[..offset];
        }

        var verdict = _filter.OnRequest(info, stub);
        var canRewrite = info.Visibility == StubVisibility.Clear;
        var status = verdict.Status ?? (verdict.Stub is null || canRewrite ? null : RpcStatus.ErrorAccessDenied);
        if (status is not null)
        {
            return new RelayOutput
            {
                ToClient = [CreateFault(info.CallId, info.ContextId, status.Value)],
                Close = !canRewrite,
            };
        }

        if (!call.IsMaybe)
        {
            _calls.Add(info.CallId, new Call(info) { State = CallState.Forwarded, IsSent = true });
        }

        return new RelayOutput
        {
            ToServer = verdict.Stub is null ? call.Fragments : Fragment(info, verdict.Stub, call.IsMaybe),
        };
    }

    /// <summary>The fragments of an unprotected request.</summary>
    private List<byte[]> Fragment(RequestInfo info, byte[] stub, bool isMaybe)
    {
        var header = PduHeader.RequestSize + (info.Object is null ? 0 : ObjectSize);
        var size = Math.Max(_maxServerFragment - header, ObjectSize);
        var fragments = new List<byte[]>();
        for (var offset = 0; offset == 0 || offset < stub.Length; offset += size)
        {
            var remaining = stub.Length - offset;
            var request = new Request
            {
                AllocHint = (uint)remaining,
                ContextId = info.ContextId,
                Opnum = info.Opnum,
                Object = info.Object,
                StubData = stub.AsMemory(offset, Math.Min(size, remaining)).ToArray(),
            };
            fragments.Add(new RpcPdu(info.CallId, request)
            {
                Flags = (offset == 0 ? PfcFlags.FirstFragment : 0)
                    | (remaining <= size ? PfcFlags.LastFragment : 0)
                    | (isMaybe ? PfcFlags.Maybe : 0),
            }.Encode());
        }

        return fragments;
    }

    private RelayOutput Orphan(byte[] bytes, uint callId)
    {
        if (_calls.GetValueOrDefault(callId) is { State: CallState.Held or CallState.Dropped } call)
        {
            // The server never saw it, and misses its PDUs if they are numbered.
            return EndDropped(callId, call);
        }

        // The server may never answer it: nothing is kept for it any more, and what still comes passes.
        Forget(callId);
        return new RelayOutput { ToServer = [bytes] };
    }

    /// <summary>A cancel asks for the call to end early: it goes on, and is answered.</summary>
    private RelayOutput Cancel(byte[] bytes, uint callId)
    {
        switch (_calls.GetValueOrDefault(callId)?.State)
        {
            case CallState.Held:
                Hold(_calls[callId], bytes);
                return new RelayOutput();
            case CallState.Dropped:
                return new RelayOutput();
            default:
                return new RelayOutput { ToServer = [bytes] };
        }
    }

    /// <summary>Keeps a part of a response for the filter.</summary>
    private void Keep(RpcPdu pdu)
    {
        if (!_keepsResponses
            || _calls.GetValueOrDefault(pdu.CallId) is not { State: CallState.Forwarded, IsResponseTooLong: false } call
            || VisibilityOf(LevelOf(pdu)) == StubVisibility.Sealed)
        {
            return;
        }

        call.Response ??= new WireWriter();
        var length = pdu.StubData.Length;
        if (call.Response.Length + length > MaxHeldStub || Kept + length > MaxHeld)
        {
            Kept -= call.Response.Length;
            call.Response = null;
            call.IsResponseTooLong = true;
            return;
        }

        Kept += length;
        call.Response.WriteBytes(pdu.StubData.Span);
    }

    /// <summary>
    /// A call that the server answered: forgotten once its request is whole. A server may answer before that, as when it refuses
    /// the call, while the rest is on its way.
    /// </summary>
    private void End(Call call)
    {
        Forget(call.Info.CallId);
        if (!call.IsSent)
        {
            _calls.Add(call.Info.CallId, new Call(call.Info) { State = CallState.Answered });
        }
    }

    /// <summary>Makes room: a client may leave a request unfinished once it has the answer.</summary>
    private bool ForgetAnswered()
    {
        foreach (var (callId, call) in _calls)
        {
            if (call.State == CallState.Answered)
            {
                return _calls.Remove(callId);
            }
        }

        return false;
    }

    /// <summary>Forgets a call, and what is held of it.</summary>
    private void Forget(uint callId)
    {
        if (_calls.Remove(callId, out var call))
        {
            Held -= call.Fragments.Sum(f => f.Length);
            Kept -= call.Response?.Length ?? 0;
        }
    }

    private enum CallState
    {
        /// <summary>Held until its last fragment, for the filter to see the stub.</summary>
        Held,

        /// <summary>Forwarded: the answer of the server is followed.</summary>
        Forwarded,

        /// <summary>Denied: the rest of its fragments are dropped.</summary>
        Dropped,

        /// <summary>Answered before its last fragment: the rest is forwarded.</summary>
        Answered,
    }

    /// <summary>A bind or alter_context that the server has not answered.</summary>
    private sealed record Offer(IReadOnlyList<ContextElement> Contexts, bool IsBind, AuthVerifier? Auth);

    private sealed class Call(RequestInfo info)
    {
        public RequestInfo Info => info;

        public CallState State { get; set; }

        /// <summary>The client wants no answer, and gets none: nothing is followed after the request.</summary>
        public bool IsMaybe { get; init; }

        /// <summary>Whether its last fragment was forwarded.</summary>
        public bool IsSent { get; set; }

        public List<byte[]> Fragments { get; } = [];

        public WireWriter Stub { get; } = new();

        public WireWriter? Response { get; set; }

        public bool IsResponseTooLong { get; set; }
    }
}
