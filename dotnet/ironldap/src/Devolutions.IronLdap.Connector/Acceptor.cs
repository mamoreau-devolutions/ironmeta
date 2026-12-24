using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;
using System.Security.Authentication;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Connector;

/// <summary>The client an <see cref="Acceptor"/> authenticated.</summary>
/// <remarks>
/// The names alone do not say which account it is: see <see cref="Acceptor.ClientAccount"/>. A Kerberos client of a
/// trusted realm is someone else than the one of that name in the server's own.
/// </remarks>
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

    private readonly ISecurityContextFactory _factory;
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
        ISecurityContextFactory factory)
    {
        ArgumentNullException.ThrowIfNull(factory);
        ArgumentNullException.ThrowIfNull(options);
        _mechanism = mechanism;
        _options = options;
        _factory = factory;
    }

    private const string KerberosOid = "1.2.840.113554.1.2.2";
    private const string KerberosPackage = "Kerberos";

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
    /// Whether the client asked for a security layer, once the bind is done; true as well when that is not known. On a
    /// connection without TLS, everything it sends after the bind must then come in the layer: a message in clear is
    /// not from the client, but from someone in between, or who relayed the bind.
    /// </summary>
    public bool IsProtected => _protected ?? true;

    /// <summary>
    /// For <c>GSS-SPNEGO</c> binds. A client may also send the messages of NTLM or Kerberos without SPNEGO, as Windows does
    /// when restricted to one of them.
    /// </summary>
    /// <param name="options">Whom to accept. Its package is that of SPNEGO.</param>
    /// <param name="contextFactory">Creates the security context.</param>
    public static Acceptor Spnego(
        ServerSecurityOptions options,
        ISecurityContextFactory contextFactory) =>
        new(Mechanism.Spnego, options, contextFactory);

    /// <summary>
    /// For <c>GSSAPI</c> binds (RFC 4752): Kerberos, then the negotiation of the security layer.
    /// </summary>
    /// <param name="options">Whom to accept.</param>
    /// <param name="contextFactory">Creates the security context.</param>
    public static Acceptor Gssapi(
        ServerSecurityOptions options,
        ISecurityContextFactory contextFactory) =>
        new(Mechanism.Gssapi, options, contextFactory);

    /// <summary>For Sicily binds: raw NTLM messages.</summary>
    /// <param name="options">Whom to accept.</param>
    /// <param name="contextFactory">Creates the security context.</param>
    public static Acceptor Ntlm(
        ServerSecurityOptions options,
        ISecurityContextFactory contextFactory) =>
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

    /// <summary>
    /// The security context of an exchange that is over, for a protocol with other messages than LDAP. The caller then owns
    /// it.
    /// </summary>
    public ISecurityContext TakeContext()
    {
        if (_client is null || !_isDone || _context is null)
        {
            throw new InvalidOperationException("the exchange is not over");
        }

        var context = _context;
        _context = null;
        return context;
    }

    /// <summary>
    /// Which of <see cref="ServerSecurityOptions.Accounts"/> the client is, once it is authenticated; null for a
    /// Kerberos client that is none of them, though its ticket is valid: see <see cref="ClientAccounts"/>.
    /// </summary>
    public NetworkCredential? ClientAccount { get; private set; }

    public void Dispose()
    {
        _isDone = true;
        _context?.Dispose();
        _context = null;
    }

    private async ValueTask<AcceptStep> ContextStepAsync(byte[] token, CancellationToken cancellationToken)
    {
        _context ??= _factory.CreateServer(WithPackage(_mechanism switch
        {
            Mechanism.Gssapi => SecurityPackage.Kerberos,
            Mechanism.Ntlm => SecurityPackage.Ntlm,
            _ when token.AsSpan().StartsWith(NtlmMessages.Signature) => SecurityPackage.Ntlm,
            _ when _options.KerberosKey is not null && IsKerberos(token) => SecurityPackage.Kerberos,
            _ => _options.Package,
        }));
        var step = await _context.StepAsync(token, cancellationToken).ConfigureAwait(false);
        if (!step.IsComplete)
        {
            return new AcceptStep(step.Token.ToArray(), null);
        }

        // Either is enough for a layer. Unknown stays unknown.
        _protected = _context.IsSigningRequested | _context.IsEncryptionRequested;
        _client = ParseClient(_context.ClientName, _context.PackageName);
        ClientAccount = ClientAccounts.Find(_context, _options);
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
        KerberosKey = package == SecurityPackage.Ntlm ? null : _options.KerberosKey,
        NetBiosDomainName = _options.NetBiosDomainName,
        NetBiosComputerName = _options.NetBiosComputerName,
        DnsDomainName = _options.DnsDomainName,
        DnsComputerName = _options.DnsComputerName,
        ChannelBinding = _options.ChannelBinding,
        RequireChannelBinding = _options.RequireChannelBinding,
        DceStyle = _options.DceStyle,
    };

    /// <summary>Whether this is a Kerberos token of GSS-API (RFC 4121 4.1), not one of SPNEGO.</summary>
    private static bool IsKerberos(byte[] token)
    {
        try
        {
            AsnDecoder.ReadSequence(
                token,
                AsnEncodingRules.BER,
                out var start,
                out _,
                out _,
                new Asn1Tag(TagClass.Application, 0, isConstructed: true));
            var mechanism = AsnDecoder.ReadObjectIdentifier(token.AsSpan(start), AsnEncodingRules.BER, out _);
            return mechanism == KerberosOid;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    private static AcceptedClient ParseClient(string? name, string packageName)
    {
        name ??= "";

        // A user name of Kerberos may have a backslash; what follows its last '@' is the realm of the ticket.
        if (packageName != KerberosPackage && name.IndexOf('\\') is >= 0 and var backslash)
        {
            return new AcceptedClient(name[(backslash + 1)..], name[..backslash], packageName);
        }

        return name.LastIndexOf('@') is >= 0 and var at
            ? new AcceptedClient(name[..at], name[(at + 1)..], packageName)
            : new AcceptedClient(name, "", packageName);
    }
}

/// <summary>What tells NTLM messages from SPNEGO's (MS-NLMP 2.2.1).</summary>
internal static class NtlmMessages
{
    public static ReadOnlySpan<byte> Signature => "NTLMSSP\0"u8;
}
