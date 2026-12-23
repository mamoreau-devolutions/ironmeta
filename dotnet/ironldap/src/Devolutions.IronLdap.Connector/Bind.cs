using System.Buffers.Binary;
using System.Text;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Connector;

/// <summary>What the driver of a <see cref="Bind"/> does next.</summary>
public abstract record BindStep
{
    private BindStep()
    {
    }

    /// <summary>
    /// Send this request in a new message, and pass its response to <see cref="Bind.HandleResponseAsync"/>.
    /// </summary>
    public sealed record Send(BindRequest Request) : BindStep;

    /// <summary>The bind succeeded.</summary>
    /// <param name="Result">The server's final result.</param>
    /// <param name="SecurityLayer">
    /// What protects every message from now on, in both directions; null without one. The caller owns it. Bytes already
    /// received behind the final response belong to it, and are not messages in clear.
    /// </param>
    public sealed record Done(LdapResult Result, SaslLayer? SecurityLayer) : BindStep;
}

/// <summary>
/// The client side of the bind exchange (RFC 4511 section 4.2): anonymous, simple, SASL and Sicily NTLM binds.
/// </summary>
/// <remarks>
/// The driver assigns the message IDs, and sends the requests like any other message: through the security layer of an
/// earlier bind, if there is one.
/// </remarks>
public sealed class Bind : IDisposable
{
    private const byte LayerNone = 1;
    private const byte LayerConfidentiality = 4;

    private readonly Method _method;
    private readonly BindRequest? _request;
    private readonly SecurityLayer _securityLayer;
    private ISecurityContext? _context;
    private State _state;
    private GssapiPhase _phase;
    private int _maxSend = int.MaxValue;
    private bool _sicilyResponded;

    private Bind(BindRequest request)
    {
        _method = Method.Request;
        _request = request;
    }

    private Bind(Method method, ISecurityContext context, SecurityLayer securityLayer)
    {
        _method = method;
        _context = context;
        _securityLayer = securityLayer;
    }

    private enum Method
    {
        Request,
        Spnego,
        Gssapi,
        Sicily,
    }

    private enum State
    {
        Initial,
        AwaitingResponse,
        Done,
    }

    private enum GssapiPhase
    {
        Context,

        /// <summary>The context is established: the server's next token offers the security layers.</summary>
        AwaitingOffer,

        /// <summary>The client chose a layer; the server's next answer ends the bind.</summary>
        LayerChosen,
    }

    /// <summary>An anonymous bind: empty name and password.</summary>
    public static Bind Anonymous() => new(BindRequest.Anonymous());

    /// <summary>
    /// A simple bind with a DN (or, with Active Directory, a UPN or <c>DOMAIN\user</c>). Send it only on TLS: the
    /// password goes in clear.
    /// </summary>
    public static Bind Simple(string name, string password)
    {
        // Without a password, servers take the bind as anonymous (RFC 4513 section 5.1.2), which hides the mistake.
        ArgumentException.ThrowIfNullOrEmpty(password);
        return new Bind(BindRequest.Simple(name, password));
    }

    /// <summary>
    /// A SASL <c>EXTERNAL</c> bind (RFC 4513 section 5.2.3): the server takes the identity of the TLS client
    /// certificate.
    /// </summary>
    /// <param name="authorizationId">Another identity to act as (<c>dn:...</c> or <c>u:...</c>), or null.</param>
    public static Bind External(string? authorizationId = null) => new(BindRequest.Sasl(
        MechanismNames.External,
        authorizationId is null ? null : Encoding.UTF8.GetBytes(authorizationId)));

    /// <summary>A SASL bind through a security package, to the server named <paramref name="serverName"/>.</summary>
    public static Bind Sasl(LdapCredentials credentials, string serverName, SaslOptions options)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(options);
        if (options.Mechanism == SaslMechanism.GssSpnego)
        {
            var spnego = CreateContext(credentials, serverName, options, credentials.Package, protect: false);
            return new Bind(Method.Spnego, spnego, options.SecurityLayer);
        }

        if (credentials.Package == SecurityPackage.Ntlm)
        {
            throw new ArgumentException("the GSSAPI mechanism is Kerberos only", nameof(credentials));
        }

        // GSSAPI wraps its negotiation of the layer whatever layer it chooses (RFC 4752 section 3.3).
        var kerberos = CreateContext(credentials, serverName, options, SecurityPackage.Kerberos, protect: true);
        return new Bind(Method.Gssapi, kerberos, options.SecurityLayer);
    }

    /// <summary>
    /// A Sicily NTLM bind (MS-ADTS 5.1.1.1.3), Active Directory's legacy NTLM bind without SASL or SPNEGO.
    /// </summary>
    public static Bind Sicily(LdapCredentials credentials, string serverName, SaslOptions options)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        ArgumentNullException.ThrowIfNull(options);
        if (credentials.Package == SecurityPackage.Kerberos)
        {
            throw new ArgumentException("Sicily binds are NTLM only", nameof(credentials));
        }

        var ntlm = CreateContext(credentials, serverName, options, SecurityPackage.Ntlm, protect: false);
        return new Bind(Method.Sicily, ntlm, options.SecurityLayer);
    }

    /// <summary>The first bind request. Kerberos may contact the KDC.</summary>
    public async ValueTask<BindRequest> StartAsync(CancellationToken cancellationToken = default)
    {
        if (_state != State.Initial)
        {
            throw new InvalidOperationException("the bind already started");
        }

        _state = State.Done;
        BindRequest request;
        if (_method == Method.Request)
        {
            request = _request!;
        }
        else
        {
            var token = await StepAsync(default, cancellationToken).ConfigureAwait(false);
            request = _method == Method.Sicily
                ? new BindRequest(MechanismNames.SicilyNtlm, new BindAuthentication.SicilyNegotiate(token))
                : BindRequest.Sasl(MechanismName, token);
        }

        _state = State.AwaitingResponse;
        return request;
    }

    /// <summary>
    /// Whether <paramref name="response"/>, not yet given to <see cref="HandleResponseAsync"/>, ends the bind at the
    /// server, and with it the security layer in effect: not <c>saslBindInProgress</c>, nor the success that carries a
    /// Sicily challenge.
    /// </summary>
    public bool IsFinalResponse(BindResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        var code = response.Result.ResultCode;
        var isChallenge = _method == Method.Sicily && !_sicilyResponded && code.IsSuccess;
        return code != ResultCode.SaslBindInProgress && !isChallenge;
    }

    /// <summary>
    /// Handles the response to the last request. A refused bind is a <see cref="LdapResultException"/>. Kerberos may
    /// contact the KDC.
    /// </summary>
    public async ValueTask<BindStep> HandleResponseAsync(
        BindResponse response,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (_state != State.AwaitingResponse)
        {
            throw new InvalidOperationException("no bind request is waiting for a response");
        }

        // Until this response is handled without an error.
        _state = State.Done;
        var result = response.Result;
        if (_method is Method.Spnego or Method.Gssapi && result.ResultCode == ResultCode.SaslBindInProgress)
        {
            var serverToken = response.ServerSaslCreds ?? [];
            var token = _method == Method.Spnego
                ? await ContinueSpnegoAsync(serverToken, cancellationToken).ConfigureAwait(false)
                : await ContinueGssapiAsync(serverToken, cancellationToken).ConfigureAwait(false);
            _state = State.AwaitingResponse;
            return new BindStep.Send(BindRequest.Sasl(MechanismName, token));
        }

        if (!result.IsSuccess)
        {
            throw new LdapResultException("bind", result);
        }

        switch (_method)
        {
            case Method.Request:
                return new BindStep.Done(result, null);

            case Method.Sicily when !_sicilyResponded:
                // The CHALLENGE sits where matchedDN is.
                var authenticate = await StepAsync(response.SicilyServerCreds, cancellationToken).ConfigureAwait(false);
                _sicilyResponded = true;
                _state = State.AwaitingResponse;
                return new BindStep.Send(new BindRequest("", new BindAuthentication.SicilyResponse(authenticate)));

            case Method.Gssapi when _phase != GssapiPhase.LayerChosen:
                throw new LdapProtocolException(
                    "the server accepted the GSSAPI bind before the security layer negotiation");

            // The final token (SPNEGO accept-completed with its mechListMIC, or the Kerberos AP-REP) completes the
            // context.
            case Method.Spnego when !_context!.IsComplete && response.ServerSaslCreds is { Length: > 0 } last:
                await StepAsync(last, cancellationToken).ConfigureAwait(false);
                break;
        }

        if (!_context!.IsComplete)
        {
            throw new LdapProtocolException("the server accepted the bind before the security context completed");
        }

        if (_securityLayer == SecurityLayer.None)
        {
            return new BindStep.Done(result, null);
        }

        var layer = new SaslLayer(_context, _maxSend);
        _context = null;
        return new BindStep.Done(result, layer);
    }

    public void Dispose()
    {
        _state = State.Done;
        _context?.Dispose();
        _context = null;
    }

    private string MechanismName =>
        (_method == Method.Gssapi ? SaslMechanism.Gssapi : SaslMechanism.GssSpnego).Name();

    private static ISecurityContext CreateContext(
        LdapCredentials credentials,
        string serverName,
        SaslOptions options,
        SecurityPackage package,
        bool protect)
    {
        // Active Directory expects a security layer whenever the context has signing or sealing.
        protect |= options.SecurityLayer == SecurityLayer.Seal;
        var factory = credentials.SecurityContextFactory
            ?? throw new ArgumentException("no SecurityContextFactory", nameof(credentials));
        return factory.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Backend = credentials.Backend,
            Credential = credentials.Credential,
            UseCurrentUser = credentials.UseCurrentUser,
            TargetName = credentials.ServicePrincipalName ?? $"ldap/{serverName}",
            KdcUrl = credentials.KdcUrl,
            KdcCertificateAuthorities = credentials.KdcCertificateAuthorities,
            ChannelBinding = options.ChannelBinding,
            Sign = protect,
            Encrypt = protect,
        });
    }

    private async ValueTask<byte[]> StepAsync(ReadOnlyMemory<byte> serverToken, CancellationToken cancellationToken)
    {
        var step = await _context!.StepAsync(serverToken, cancellationToken).ConfigureAwait(false);
        return step.Token.ToArray();
    }

    private ValueTask<byte[]> ContinueSpnegoAsync(byte[] serverToken, CancellationToken cancellationToken) =>
        _context!.IsComplete
            ? throw new LdapProtocolException("the server continues a SASL bind whose security context is complete")
            : StepAsync(serverToken, cancellationToken);

    /// <summary>
    /// The next <c>GSSAPI</c> response (RFC 4752 section 3.1): the context tokens, an empty response once the context
    /// is established, then the wrapped choice of security layer.
    /// </summary>
    private async ValueTask<byte[]> ContinueGssapiAsync(byte[] serverToken, CancellationToken cancellationToken)
    {
        switch (_phase)
        {
            case GssapiPhase.Context:
                var token = _context!.IsComplete
                    ? []
                    : await StepAsync(serverToken, cancellationToken).ConfigureAwait(false);
                if (_context.IsComplete)
                {
                    _phase = GssapiPhase.AwaitingOffer;
                }

                return token;

            case GssapiPhase.AwaitingOffer:
                // Servers may only sign the offer: the RFC does not ask for its confidentiality.
                var offer = _context!.Unwrap(serverToken, out _);
                if (offer.Length != 4)
                {
                    throw new LdapProtocolException($"GSSAPI layer offer of {offer.Length} bytes");
                }

                var seal = _securityLayer == SecurityLayer.Seal;
                var layer = seal ? LayerConfidentiality : LayerNone;
                if ((offer[0] & layer) == 0)
                {
                    throw new LdapProtocolException(
                        $"the server does not offer the {_securityLayer} security layer (it offers 0x{offer[0]:x2})");
                }

                var answer = new byte[4];
                BinaryPrimitives.WriteInt32BigEndian(answer, seal ? SaslBuffer.DefaultMaxLength : 0);
                answer[0] = layer;
                _maxSend = SaslBuffer.PeerMaximum(offer);
                _phase = GssapiPhase.LayerChosen;
                return _context.Wrap(answer);

            default:
                throw new LdapProtocolException(
                    "the server continues the GSSAPI bind after the security layer negotiation");
        }
    }
}
