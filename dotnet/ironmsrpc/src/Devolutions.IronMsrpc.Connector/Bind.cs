using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Connector;

/// <summary>What the driver of a <see cref="Binder"/> does next.</summary>
/// <param name="Pdus">
/// PDUs to send, in order. While <paramref name="Association"/> is null, pass the server's answer to
/// <see cref="Binder.StepAsync"/>; only the last PDU is answered (an auth3 may precede it).
/// </param>
/// <param name="Association">
/// The association, once it is ready. The server does not answer the last auth3, if there is one in <paramref name="Pdus"/>.
/// </param>
public readonly record struct BindStep(IReadOnlyList<byte[]> Pdus, Association? Association);

/// <summary>
/// The client side of the bind exchange: bind and bind_ack, the legs of the authentication (alter_context and
/// alter_context_resp, or auth3), then one alter_context per additional interface (C706 12.4, MS-RPCE 3.3.1.5.2, 3.3.1.5.3 and
/// 3.3.1.5.6).
/// </summary>
/// <remarks>
/// The context elements of a bind or alter_context are the transfer syntaxes proposed for one interface: Windows accepts at
/// most one of them (MS-RPCE 3.3.1.5.6) and rejects the contexts of a second interface. So the bind offers the first interface
/// (in NDR 2.0 and NDR64, with bind time feature negotiation), and each other interface gets an alter_context of its own.
/// </remarks>
public sealed class Binder : IDisposable
{
    /// <summary>Call ID of the bind exchange; calls start after it.</summary>
    private const uint BindCallId = 1;

    private readonly BindConfig _config;
    private readonly AuthType _authType;
    private readonly AuthLevel _level;
    private readonly Queue<SyntaxId> _remaining;
    private readonly List<Offer> _offers;
    private readonly List<PresentationContext> _contexts = [];
    private ISecurityContext? _security;
    private State _state;
    private BindAck? _ack;
    private bool _authenticated;
    private bool _signsHeader;

    /// <summary>The contexts of the alter_context in flight.</summary>
    private IReadOnlyList<ContextElement> _altering = [];
    private ushort _nextContextId;

    /// <summary>A bind without authentication.</summary>
    public Binder(BindConfig config)
        : this(config, null, AuthType.None)
    {
    }

    /// <summary>A bind authenticated by <paramref name="security"/>, which the binder owns.</summary>
    /// <param name="authType">How the PDUs announce it: <see cref="BindConfig.AuthTypeOf"/>.</param>
    public Binder(BindConfig config, ISecurityContext? security, AuthType authType)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (config.Interfaces.Count == 0)
        {
            throw new ArgumentException("no interface to bind", nameof(config));
        }

        _config = config;
        _security = security;
        _authType = authType;
        _level = security is null ? AuthLevel.None : config.EffectiveAuthLevel;
        if (security is not null && _level < AuthLevel.Connect)
        {
            throw new ArgumentException("an authenticated bind needs an authentication level", nameof(config));
        }

        _offers = Offers(config, config.Interfaces[0]);
        _nextContextId = (ushort)_offers.Count;
        _remaining = new Queue<SyntaxId>(config.Interfaces.Skip(1));
    }

    private enum State
    {
        Initial,
        AwaitingBindAck,

        /// <summary>A leg of the authentication was sent in an alter_context.</summary>
        AwaitingAuthentication,

        /// <summary>An alter_context that adds an interface was sent.</summary>
        AwaitingInterface,
        Done,
    }

    /// <summary>The bind PDU. Kerberos may contact the KDC here.</summary>
    public async ValueTask<byte[]> StartAsync(CancellationToken cancellationToken = default)
    {
        if (_state != State.Initial)
        {
            throw new InvalidOperationException("the bind has already started");
        }

        // Several calls may be outstanding on the connection, as Windows clients announce: without the flag, Windows answers
        // a second outstanding request with nca_s_proto_error.
        var flags = PfcFlags.SingleFragment | PfcFlags.ConcurrentMultiplexing;
        AuthVerifier? auth = null;
        if (_security is not null)
        {
            var step = await _security.StepAsync(default, cancellationToken).ConfigureAwait(false);
            auth = Verifier(step.Token);
            if (_config.HeaderSigning)
            {
                flags |= PfcFlags.SupportHeaderSign;
            }
        }

        var bind = new Bind
        {
            MaxTransmitFragment = _config.MaxTransmitFragment,
            MaxReceiveFragment = _config.MaxReceiveFragment,
            AssociationGroupId = _config.AssociationGroupId,
            Contexts = _offers.ConvertAll(offer => offer.Syntax is { } syntax
                ? new ContextElement(offer.ContextId, offer.Interface, SyntaxId.From(syntax))
                : ContextElement.ForBindTimeFeatures(offer.ContextId, offer.Interface, _config.BindTimeFeatures)),
        };
        _state = State.AwaitingBindAck;
        return new RpcPdu(BindCallId, bind) { Flags = flags, Auth = auth }.Encode();
    }

    /// <summary>
    /// Processes the server's answer to the last PDU sent. Kerberos may contact the KDC here.
    /// </summary>
    public async ValueTask<BindStep> StepAsync(
        ReadOnlyMemory<byte> input, CancellationToken cancellationToken = default)
    {
        if (_state is State.Initial or State.Done)
        {
            throw new InvalidOperationException("no PDU of the bind is awaiting an answer");
        }

        var pdu = RpcPdu.Decode(input.Span);
        if (pdu.CallId != BindCallId)
        {
            throw new WireFormatException($"unexpected call ID {pdu.CallId} in the bind");
        }

        switch (pdu.Body)
        {
            case BindAck { PacketType: PacketType.BindAck } ack when _state == State.AwaitingBindAck:
                if (ack.Results.Count != _offers.Count)
                {
                    throw new WireFormatException(
                        $"{ack.Results.Count} results for {_offers.Count} presentation contexts");
                }

                _contexts.AddRange(SelectContexts(_offers, ack.Results));
                if (_contexts.Count == 0)
                {
                    throw NotBound(_config.Interfaces[0]);
                }

                _signsHeader = _security is not null
                    && _config.HeaderSigning
                    && pdu.Flags.HasFlag(PfcFlags.SupportHeaderSign);
                _ack = ack;
                return await ContinueAuthenticationAsync(pdu.Auth, cancellationToken).ConfigureAwait(false);

            case BindNak nak when _state == State.AwaitingBindAck:
                _state = State.Done;
                throw new RpcException(
                    RpcError.BindRejected, $"the server refused the association: {nak.RejectReason}")
                {
                    RejectReason = nak.RejectReason,
                };

            case BindAck { PacketType: PacketType.AlterContextResponse } when _state == State.AwaitingAuthentication:
                return await ContinueAuthenticationAsync(pdu.Auth, cancellationToken).ConfigureAwait(false);

            case BindAck { PacketType: PacketType.AlterContextResponse } ack when _state == State.AwaitingInterface:
                // An interface the server does not have is left out: Association.Context says so.
                _contexts.AddRange(SelectAltered(_altering, ack.Results));
                return NextInterface(null);

            case Fault fault:
                _state = State.Done;
                throw RpcException.Fault("the bind", fault.Status);

            default:
                throw new WireFormatException($"unexpected {pdu.PacketType} PDU in the bind");
        }
    }

    /// <summary>Releases the security context, unless an <see cref="Association"/> has taken it over.</summary>
    public void Dispose()
    {
        _security?.Dispose();
        _security = null;
    }

    internal static RpcException NotBound(SyntaxId syntax) => new(
        RpcError.InterfaceNotBound, $"the interface {syntax} is not bound: the server does not support it");

    /// <summary>The contexts of an alter_context that adds <paramref name="syntax"/>, and moves the next ID.</summary>
    internal static ContextElement[] AlterOffers(SyntaxId syntax, bool ndr64, ref ushort nextId)
    {
        SyntaxId[] syntaxes = ndr64 ? [SyntaxId.Ndr20, SyntaxId.Ndr64] : [SyntaxId.Ndr20];
        if (nextId > ushort.MaxValue - syntaxes.Length)
        {
            throw new InvalidOperationException("too many presentation contexts");
        }

        var first = nextId;
        nextId += (ushort)syntaxes.Length;
        return [.. syntaxes.Select((s, i) => new ContextElement((ushort)(first + i), syntax, s))];
    }

    /// <summary>The accepted context of an alter_context_resp, NDR64 first; none when the server rejected them.</summary>
    internal static List<PresentationContext> SelectAltered(
        IReadOnlyList<ContextElement> offered, IReadOnlyList<ContextResult> results)
    {
        if (offered.Count != results.Count)
        {
            throw new WireFormatException($"{results.Count} results for {offered.Count} presentation contexts");
        }

        return SelectContexts(
            [.. offered.Select(c => new Offer(c.ContextId, c.AbstractSyntax, c.TransferSyntaxes[0].NdrSyntax))],
            results);
    }

    /// <summary>
    /// The contexts of the bind: the first interface in each transfer syntax, as Windows offers them, then the feature
    /// negotiation context.
    /// </summary>
    private static List<Offer> Offers(BindConfig config, SyntaxId syntax)
    {
        var offers = new List<Offer> { new(0, syntax, NdrSyntax.Ndr20) };
        if (config.Ndr64)
        {
            offers.Add(new Offer((ushort)offers.Count, syntax, NdrSyntax.Ndr64));
        }

        if (config.BindTimeFeatures != BindTimeFeatures.None)
        {
            offers.Add(new Offer((ushort)offers.Count, syntax, null));
        }

        return offers;
    }

    /// <summary>The accepted context of each interface, NDR64 first.</summary>
    private static List<PresentationContext> SelectContexts(
        IReadOnlyList<Offer> offers, IReadOnlyList<ContextResult> results)
    {
        var contexts = new List<PresentationContext>();
        foreach (var (offer, result) in offers.Zip(results))
        {
            if (offer.Syntax is not { } syntax || !result.IsAccepted)
            {
                continue;
            }

            if (result.TransferSyntax != SyntaxId.From(syntax))
            {
                throw new WireFormatException("the server accepted a transfer syntax that was not offered");
            }

            var context = new PresentationContext(offer.ContextId, offer.Interface, syntax);
            var existing = contexts.FindIndex(c => c.Interface == offer.Interface);
            if (existing < 0)
            {
                contexts.Add(context);
            }
            else if (syntax == NdrSyntax.Ndr64)
            {
                contexts[existing] = context;
            }
        }

        return contexts;
    }

    /// <summary>Runs the next leg of the authentication with the server's token, if the context is not established.</summary>
    private async ValueTask<BindStep> ContinueAuthenticationAsync(
        AuthVerifier? auth, CancellationToken cancellationToken)
    {
        if (_security is null)
        {
            return NextInterface(null);
        }

        if (auth is not null && auth.AuthType != _authType)
        {
            throw new WireFormatException("the server answered with another security provider");
        }

        if (auth is null || auth.Token.Length == 0)
        {
            // The context is established when the server has nothing more to say, and the provider nothing to check: SPNEGO
            // waits for the server's mechListMIC, without which someone may have changed the mechanisms.
            return _state != State.AwaitingAuthentication
                ? throw new WireFormatException("the bind_ack has no authentication token")
                : _authenticated
                    ? NextInterface(null)
                    : throw new WireFormatException("the server ended the authentication before its end");
        }

        if (_authenticated)
        {
            throw new WireFormatException("the server goes on with the authentication after its end");
        }

        var step = await _security.StepAsync(auth.Token, cancellationToken).ConfigureAwait(false);
        _authenticated = step.IsComplete;
        if (step.Token.IsEmpty)
        {
            return step.IsComplete
                ? NextInterface(null)
                : throw new WireFormatException("the authentication cannot go on: there is nothing to send");
        }

        var flags = PfcFlags.SingleFragment | (_signsHeader ? PfcFlags.SupportHeaderSign : PfcFlags.None);
        var verifier = Verifier(step.Token);
        if (step.IsComplete && _authType == AuthType.WinNt)
        {
            // Three-leg NTLM ends with auth3, which the server does not answer.
            return NextInterface(
                new RpcPdu(BindCallId, new EmptyBody(PacketType.Auth3)) { Flags = flags, Auth = verifier }.Encode());
        }

        var contexts = _contexts.ConvertAll(c =>
            new ContextElement(c.ContextId, c.Interface, SyntaxId.From(c.Syntax)));
        _state = State.AwaitingAuthentication;
        var alter = new RpcPdu(BindCallId, AlterContext(contexts)) { Flags = flags, Auth = verifier };
        return new BindStep([alter.Encode()], null);
    }

    /// <summary>Sends the alter_context of the next interface (after the auth3, if there is one), or finishes.</summary>
    private BindStep NextInterface(byte[]? auth3)
    {
        byte[][] first = auth3 is null ? [] : [auth3];
        if (!_remaining.TryDequeue(out var syntax))
        {
            return new BindStep(first, Finish());
        }

        var offered = AlterOffers(syntax, _config.Ndr64, ref _nextContextId);
        _altering = offered;
        _state = State.AwaitingInterface;
        return new BindStep([.. first, new RpcPdu(BindCallId, AlterContext(offered)).Encode()], null);
    }

    private Association Finish()
    {
        _state = State.Done;
        var protection = _security is null
            ? null
            : new PacketProtection(_security, _authType, _level, _signsHeader);
        _security = null;
        return new Association(_config, _contexts, _ack!, protection, _nextContextId);
    }

    private Bind AlterContext(IReadOnlyList<ContextElement> contexts) => new(PacketType.AlterContext)
    {
        MaxTransmitFragment = _config.MaxTransmitFragment,
        MaxReceiveFragment = _config.MaxReceiveFragment,
        AssociationGroupId = _ack!.AssociationGroupId,
        Contexts = contexts,
    };

    private AuthVerifier Verifier(ReadOnlyMemory<byte> token) => new()
    {
        AuthType = _authType,
        AuthLevel = _level,
        Token = token.ToArray(),
    };

    /// <summary>A presentation context offered; no syntax for the bind time feature negotiation.</summary>
    private readonly record struct Offer(ushort ContextId, SyntaxId Interface, NdrSyntax? Syntax);
}
