using System.Buffers.Binary;
using System.Security.Authentication;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Connector;

/// <summary>The client an <see cref="Acceptor"/> authenticated.</summary>
/// <param name="Account">The account name.</param>
/// <param name="Domain">The NTLM domain it sent, or its Kerberos realm; empty when it sent none.</param>
/// <param name="PackageName"><c>NTLM</c> or <c>Kerberos</c>.</param>
public sealed record AcceptedClient(string Account, string Domain, string PackageName);

/// <summary>The outcome of one <see cref="Acceptor.StepAsync"/>.</summary>
/// <param name="Token">
/// Send it with <c>saslBindInProgress</c> or, once <paramref name="Client"/> is set, with success; it may be empty.
/// </param>
/// <param name="Client">The client, once it is authenticated.</param>
public readonly record struct AcceptStep(byte[] Token, AcceptedClient? Client);

/// <summary>
/// The server side of a SASL or Sicily bind, and the security layer it sets up. Test servers and proxies that inject
/// credentials accept binds with it.
/// </summary>
public sealed class Acceptor : IDisposable
{
    /// <summary>
    /// The layers offered with <c>GSSAPI</c>: none (on TLS) or confidentiality. Not integrity alone: Active Directory
    /// clients seal.
    /// </summary>
    private const byte GssapiLayers = LayerNone | LayerConfidentiality;

    private const byte LayerNone = 0x01;
    private const byte LayerConfidentiality = 0x04;

    private readonly Func<ServerSecurityOptions, ISecurityContext> _factory;
    private readonly ServerSecurityOptions _options;
    private readonly Mechanism _mechanism;
    private ISecurityContext? _context;
    private AcceptedClient? _client;
    private bool _offered;
    private bool? _protected;
    private int _maxBuffer = SaslBuffer.DefaultMaxLength;
    private int _maxSend = int.MaxValue;
    private bool _isDone;

    private Acceptor(
        Mechanism mechanism,
        ServerSecurityOptions options,
        Func<ServerSecurityOptions, ISecurityContext>? factory)
    {
        ArgumentNullException.ThrowIfNull(options);
        _mechanism = mechanism;
        _options = options;
        _factory = factory ?? SecurityContext.CreateServer;
    }

    private enum Mechanism
    {
        Spnego,
        Gssapi,
        Ntlm,
    }

    /// <summary>
    /// The largest SASL buffer accepted, header excluded: a <c>GSSAPI</c> acceptor tells it to the client, up to 16 MB.
    /// </summary>
    public int MaxBuffer
    {
        get => _maxBuffer;
        set
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(value);
            _maxBuffer = value;
        }
    }

    /// <summary>
    /// Whether the client asked for a security layer, once the bind is done; true as well when its messages did not
    /// say. On a connection without TLS, everything it sends after the bind must then come in the layer: a message in
    /// clear is not from the client, but from someone in between, or who relayed the bind.
    /// </summary>
    public bool IsProtected => _protected ?? true;

    /// <summary>
    /// For <c>GSS-SPNEGO</c> binds. A client may also send raw NTLM messages, as Windows does when restricted to NTLM.
    /// </summary>
    /// <param name="options">Whom to accept. Its package is that of SPNEGO.</param>
    /// <param name="contextFactory"><see cref="SecurityContext.CreateServer"/> when null.</param>
    public static Acceptor Spnego(
        ServerSecurityOptions options,
        Func<ServerSecurityOptions, ISecurityContext>? contextFactory = null) =>
        new(Mechanism.Spnego, options, contextFactory);

    /// <summary>
    /// For <c>GSSAPI</c> binds (RFC 4752): Kerberos, then the negotiation of the security layer.
    /// </summary>
    /// <param name="options">Whom to accept.</param>
    /// <param name="contextFactory"><see cref="SecurityContext.CreateServer"/> when null.</param>
    public static Acceptor Gssapi(
        ServerSecurityOptions options,
        Func<ServerSecurityOptions, ISecurityContext>? contextFactory = null) =>
        new(Mechanism.Gssapi, options, contextFactory);

    /// <summary>For Sicily binds: raw NTLM messages.</summary>
    /// <param name="options">Whom to accept.</param>
    /// <param name="contextFactory"><see cref="SecurityContext.CreateServer"/> when null.</param>
    public static Acceptor Ntlm(
        ServerSecurityOptions options,
        Func<ServerSecurityOptions, ISecurityContext>? contextFactory = null) =>
        new(Mechanism.Ntlm, options, contextFactory);

    /// <summary>
    /// The result that refuses a bind after <see cref="StepAsync"/> failed with <paramref name="error"/>; null when it
    /// is not a failure of the client.
    /// </summary>
    public static LdapResult? Refusal(Exception error) => error switch
    {
        // As Active Directory words it.
        SecurityContextException { Error: SecurityError.BadChannelBinding } => new LdapResult(
            ResultCode.InvalidCredentials,
            "80090346: LdapErr: DSID-0C09071F, comment: AcceptSecurityContext error, data 80090346, v65f4"),
        AuthenticationException or WireFormatException or NotSupportedException =>
            new LdapResult(ResultCode.InvalidCredentials, error.Message),
        _ => null,
    };

    /// <summary>
    /// Handles the client's next token. After a failure, the bind is refused and the acceptor of no more use.
    /// </summary>
    public async ValueTask<AcceptStep> StepAsync(byte[] token, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        if (_isDone)
        {
            throw new InvalidOperationException("the exchange is over");
        }

        // Until this step succeeds.
        _isDone = true;
        var step = _client is null
            ? await ContextStepAsync(token, cancellationToken).ConfigureAwait(false)
            : LayerStep(token);
        _isDone = step.Client is not null;
        return step;
    }

    /// <summary>
    /// The security layer of an exchange that is over, which takes the ownership of the security context.
    /// </summary>
    public SaslLayer TakeLayer()
    {
        if (_client is null || !_isDone || _context is null)
        {
            throw new InvalidOperationException("the exchange is not over");
        }

        var layer = new SaslLayer(_context, _maxSend) { MaxBuffer = MaxBuffer };
        _context = null;
        return layer;
    }

    public void Dispose()
    {
        _isDone = true;
        _context?.Dispose();
        _context = null;
    }

    private async ValueTask<AcceptStep> ContextStepAsync(byte[] token, CancellationToken cancellationToken)
    {
        _context ??= _factory(WithPackage(_mechanism switch
        {
            Mechanism.Gssapi => SecurityPackage.Kerberos,
            Mechanism.Ntlm => SecurityPackage.Ntlm,
            _ => token.AsSpan().StartsWith(NtlmMessages.Signature) ? SecurityPackage.Ntlm : _options.Package,
        }));
        if (NtlmMessages.AsksProtection(token) is { } asks)
        {
            _protected = asks || _protected == true;
        }

        var step = await _context.StepAsync(token, cancellationToken).ConfigureAwait(false);
        if (!step.IsComplete)
        {
            return new AcceptStep(step.Token.ToArray(), null);
        }

        // A Kerberos client's request for a layer is encrypted in its ticket: IsProtected stays true for it.
        _client = ParseClient(_context.ClientName, _context.PackageName);
        if (_mechanism != Mechanism.Gssapi)
        {
            return new AcceptStep(step.Token.ToArray(), _client);
        }

        // The client answers the last token of the context with an empty one, unless there is no last token (RFC 4752
        // section 3.1).
        return step.Token.IsEmpty ? LayerStep([]) : new AcceptStep(step.Token.ToArray(), null);
    }

    /// <summary>The negotiation of the security layer, after the context of a <c>GSSAPI</c> bind.</summary>
    private AcceptStep LayerStep(byte[] token)
    {
        if (!_offered)
        {
            var offer = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(offer, Math.Min(MaxBuffer, 0x00FF_FFFF));
            offer[0] = GssapiLayers;
            _offered = true;
            return new AcceptStep(_context!.Wrap(offer), null);
        }

        // One layer, the client's largest buffer, and an authorization identity (ignored: the client acts as itself).
        var choice = _context!.Unwrap(token, out _);
        if (choice.Length < 4 || choice[0] is not (LayerNone or LayerConfidentiality))
        {
            throw new LdapProtocolException($"invalid GSSAPI security layer choice of {choice.Length} bytes");
        }

        _protected = choice[0] == LayerConfidentiality;
        _maxSend = SaslBuffer.PeerMaximum(choice);
        return new AcceptStep([], _client);
    }

    private ServerSecurityOptions WithPackage(SecurityPackage package) => new()
    {
        Package = package,
        Accounts = _options.Accounts,
        ChannelBinding = _options.ChannelBinding,
        RequireChannelBinding = _options.RequireChannelBinding,
        DceStyle = _options.DceStyle,
    };

    private static AcceptedClient ParseClient(string? name, string packageName)
    {
        name ??= "";
        if (name.IndexOf('\\') is >= 0 and var backslash)
        {
            return new AcceptedClient(name[(backslash + 1)..], name[..backslash], packageName);
        }

        return name.LastIndexOf('@') is >= 0 and var at
            ? new AcceptedClient(name[..at], name[(at + 1)..], packageName)
            : new AcceptedClient(name, "", packageName);
    }
}

/// <summary>What an acceptor reads itself in NTLM messages (MS-NLMP 2.2.1).</summary>
internal static class NtlmMessages
{
    /// <summary><c>NTLMSSP_NEGOTIATE_SIGN</c> and <c>NTLMSSP_NEGOTIATE_SEAL</c>.</summary>
    private const uint ProtectionFlags = 0x10 | 0x20;

    public static ReadOnlySpan<byte> Signature => "NTLMSSP\0"u8;

    private static ReadOnlySpan<byte> Authenticate => "NTLMSSP\0\u0003\0\0\0"u8;

    /// <summary>
    /// Whether an AUTHENTICATE message in <paramref name="token"/>, raw or in SPNEGO, asks for signing or sealing; null
    /// when there is none. Of several, one that asks is enough, and so is one that cannot be read.
    /// </summary>
    public static bool? AsksProtection(ReadOnlySpan<byte> token)
    {
        bool? asks = null;
        while (token.IndexOf(Authenticate) is >= 0 and var at)
        {
            token = token[at..];
            asks = asks == true
                || token.Length < 64
                || (BinaryPrimitives.ReadUInt32LittleEndian(token[60..]) & ProtectionFlags) != 0;
            token = token[Authenticate.Length..];
        }

        return asks;
    }
}
