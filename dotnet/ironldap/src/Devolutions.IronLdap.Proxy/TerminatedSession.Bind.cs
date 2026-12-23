using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Proxy;

/// <content>The binds: of the client to the proxy, and of the proxy to the server.</content>
internal sealed partial class TerminatedSession
{
    /// <summary>Whether the proxy opens the connections to the server, and so can open another.</summary>
    private readonly bool _dials;

    /// <summary>The connection to the server that the caller gave, until it is used.</summary>
    private ConnectedStream? _given;

    private LdapClient? _upstream;

    /// <summary>
    /// Whether the connection to the server is bound, or has no credentials to bind with; otherwise it only reads the
    /// rootDSE.
    /// </summary>
    private bool _isUpstreamBound;

    /// <summary>The credentials for the server, when the authenticator chose some.</summary>
    private LdapAuthentication? _upstreamAuthentication;

    /// <summary>Whether to bind to the server again, with other credentials, before its next use.</summary>
    private bool _mustRebind;

    /// <summary>The certificate the client authenticated with in the TLS handshake.</summary>
    private X509Certificate? _clientCertificate;

    /// <summary>A bind in progress: a step of another mechanism starts over.</summary>
    private (string Mechanism, Acceptor Acceptor)? _negotiation;

    private SaslLayer? _layer;

    /// <summary>
    /// Whether the client wraps its messages in the layer. Null until its first byte after the bind tells, when the
    /// bind did not.
    /// </summary>
    private bool? _isSealed;

    /// <summary>
    /// The connection to the server, opened now when it is not, and bound when <paramref name="bind"/>.
    /// </summary>
    private async ValueTask<LdapClient> UpstreamAsync(bool bind)
    {
        var authentication = (_upstreamAuthentication ?? Options.Upstream.Authentication)?.As(_user);

        // Servers close idle connections.
        if (_upstream is { IsClosed: true })
        {
            await DisposeUpstreamAsync().ConfigureAwait(false);
        }

        if (_upstream is not null && bind && (_isUpstreamBound ? _mustRebind : authentication is not null))
        {
            // After a failure, it is bound as nobody.
            _isUpstreamBound = false;
            try
            {
                await _upstream.BindAsync(authentication ?? LdapAuthentication.Anonymous, _stop.Token)
                    .ConfigureAwait(false);
                _isUpstreamBound = true;
                _mustRebind = false;
            }
            catch (LdapConnectionClosedException) when (_dials)
            {
                // The server had closed it, which only shows now: a new connection does.
                await DisposeUpstreamAsync().ConfigureAwait(false);
            }
        }

        if (_upstream is null)
        {
            var options = Options.Upstream with
            {
                Authentication = bind ? authentication : null,

                // A client that does not read its responses makes the server wait, not the proxy hold them.
                MaxUnreadBytes = Options.Upstream.MaxUnreadBytes ?? MaxUnreadBytes,
            };
            if (_dials)
            {
                _upstream = await LdapClient.ConnectAsync(options, _stop.Token).ConfigureAwait(false);
            }
            else
            {
                var given = _given
                    ?? throw new LdapConnectionClosedException("the connection to the server is closed");
                _given = null;
                _upstream = await LdapClient.ConnectAsync(given, options, _stop.Token).ConfigureAwait(false);
            }

            _isUpstreamBound = bind || authentication is null;
            _mustRebind = false;
        }

        return _upstream;
    }

    private async ValueTask DisposeUpstreamAsync()
    {
        var upstream = _upstream;
        _upstream = null;
        if (upstream is not null)
        {
            await upstream.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Answers a bind. Any makes the client anonymous. When it ends, the security layer goes, unless it brings its own.
    /// </summary>
    private async ValueTask BindAsync(int id, BindRequest request)
    {
        // RFC 4511 section 4.2.1. Their responses would go out under the old identity, and in clear if the bind sets up
        // a security layer.
        AbandonAll();
        _isBound = false;
        var ongoing = _negotiation;
        _negotiation = null;
        BindOutcome outcome;
        try
        {
            outcome = await AuthenticateAsync(request, ongoing).ConfigureAwait(false);
        }
        catch (LdapResultException e)
        {
            outcome = new BindOutcome(e.Result);
        }
        catch (Exception e) when (Acceptor.Refusal(e) is not null)
        {
            outcome = new BindOutcome(Acceptor.Refusal(e)!);
        }
        finally
        {
            if (ongoing?.Acceptor is { } acceptor && _negotiation?.Acceptor != acceptor)
            {
                acceptor.Dispose();
            }
        }

        if (outcome.Identity is { } identity
            && await BindUpstreamAsync(identity).ConfigureAwait(false) is { IsSuccess: false } refused)
        {
            outcome.Layer?.Dispose();
            outcome = new BindOutcome(refused) { Token = outcome.Token };
        }

        _isBound = outcome.Identity is not null;
        await SendAsync(outcome.SicilyToken is { } sicily
            ? LdapMessage.EncodeSicilyResponse(id, outcome.Result.ResultCode, "", sicily)
            : new LdapMessage(id, new BindResponse(outcome.Result, outcome.Token)).Encode()).ConfigureAwait(false);
        if (outcome.IsInProgress)
        {
            // The layer in effect stays until the bind ends.
            return;
        }

        _layer?.Dispose();
        _layer = outcome.Layer;

        // A client that asked for a layer sends nothing in clear from here on: what came in clear after its bind is
        // from someone else, and must not run as the client. On TLS there is no layer.
        var isProtected = !_isTls && outcome is { Layer: not null, IsProtected: true };
        if (isProtected && (!_plain.IsEmpty || _queue.Count > 0))
        {
            throw new LdapProtocolException("a message in clear after a bind with a security layer");
        }

        _isSealed = isProtected ? true : null;
    }

    /// <summary>
    /// Binds the connection to the server for a client, if it is not yet: without it, the client is not bound either.
    /// </summary>
    private async ValueTask<LdapResult> BindUpstreamAsync(ClientIdentity identity)
    {
        try
        {
            var authentication = await _authenticator.GetUpstreamAuthenticationAsync(identity, _stop.Token)
                .ConfigureAwait(false);
            _mustRebind |= _isUpstreamBound && (authentication is not null || _upstreamAuthentication is not null);
            _upstreamAuthentication = authentication;
        }
        catch (LdapResultException e)
        {
            return e.Result;
        }

        try
        {
            await UpstreamAsync(bind: true).ConfigureAwait(false);
            return LdapResult.Success;
        }
        catch (Exception e) when (!_stop.IsCancellationRequested)
        {
            Options.OnFailure?.Invoke(e);
            return new LdapResult(ResultCode.Unavailable, "the proxy could not reach the server");
        }
    }

    private async ValueTask<BindOutcome> AuthenticateAsync(
        BindRequest request,
        (string Mechanism, Acceptor Acceptor)? ongoing)
    {
        if (request.Version != 3)
        {
            throw Refuse(ResultCode.ProtocolError, "only LDAP version 3 is supported");
        }

        var acceptsAccounts = Options.SecurityContextFactory is not null;
        switch (request.Authentication)
        {
            // Without a password, it authenticates nobody (RFC 4513 sections 5.1.1 and 5.1.2), whatever an
            // authenticator would say.
            case BindAuthentication.Simple { Password.Length: 0 }:
                return request.BindName.Length == 0
                    ? new BindOutcome(LdapResult.Success)
                    : throw Refuse(ResultCode.UnwillingToPerform, "unauthenticated binds are not allowed");

            case BindAuthentication.Simple { Password: var password }:
                await _authenticator.AuthenticateAsync(request.BindName, password, _stop.Token).ConfigureAwait(false);
                return new BindOutcome(LdapResult.Success)
                {
                    Identity = new ClientIdentity(ClientAuthenticationMethod.Simple, request.BindName),
                };

            case BindAuthentication.Sasl sasl
                when sasl.Mechanism.Equals(MechanismNames.External, StringComparison.OrdinalIgnoreCase):
                return await AuthenticateCertificateAsync(sasl.Credentials ?? []).ConfigureAwait(false);

            case BindAuthentication.Sasl { Mechanism: var name, Credentials: var token }
                when acceptsAccounts && IsNegotiated(name, out var mechanism):
                return await NegotiateAsync(mechanism, token ?? [], ongoing).ConfigureAwait(false);

            case BindAuthentication.SicilyPackageDiscovery when acceptsAccounts:
                return new BindOutcome(LdapResult.Success) { IsInProgress = true, SicilyToken = "NTLM"u8.ToArray() };

            case BindAuthentication.SicilyNegotiate { Token: var negotiate } when acceptsAccounts:
                var step = await NegotiateAsync(MechanismNames.SicilyNtlm, negotiate, null).ConfigureAwait(false);
                if (step.IsInProgress)
                {
                    // The challenge takes the place of matchedDN (MS-ADTS 5.1.1.1.3).
                    return new BindOutcome(LdapResult.Success) { IsInProgress = true, SicilyToken = step.Token ?? [] };
                }

                step.Layer?.Dispose();
                throw Refuse(ResultCode.InvalidCredentials, "unexpected end of the NTLM exchange");

            case BindAuthentication.SicilyResponse { Token: var authenticate }
                when ongoing?.Mechanism == MechanismNames.SicilyNtlm:
                return await NegotiateAsync(MechanismNames.SicilyNtlm, authenticate, ongoing).ConfigureAwait(false);

            case BindAuthentication.SicilyResponse when acceptsAccounts:
                throw Refuse(ResultCode.InvalidCredentials, "no Sicily negotiation in progress");

            default:
                throw Refuse(
                    ResultCode.AuthMethodNotSupported,
                    acceptsAccounts
                        ? "the proxy accepts simple, GSS-SPNEGO, GSSAPI (with Kerberos) and Sicily binds"
                        : "the proxy accepts simple binds only");
        }
    }

    private bool IsNegotiated(string name, out string mechanism)
    {
        mechanism = name.ToUpperInvariant();
        return mechanism == MechanismNames.GssSpnego
            || (mechanism == MechanismNames.Gssapi && Options.KerberosKey is not null);
    }

    private async ValueTask<BindOutcome> AuthenticateCertificateAsync(byte[] authorizationId)
    {
        if (_clientCertificate is null)
        {
            throw Refuse(ResultCode.InappropriateAuthentication, "no TLS client certificate");
        }

        using var certificate = new X509Certificate2(_clientCertificate);
        var name = await _authenticator.AuthenticateCertificateAsync(
            certificate,
            Encoding.UTF8.GetString(authorizationId),
            _stop.Token).ConfigureAwait(false);
        return new BindOutcome(LdapResult.Success)
        {
            Identity = new ClientIdentity(ClientAuthenticationMethod.Certificate, name),
        };
    }

    /// <summary>A step of a <c>GSS-SPNEGO</c>, <c>GSSAPI</c> or Sicily bind.</summary>
    private async ValueTask<BindOutcome> NegotiateAsync(
        string mechanism,
        byte[] token,
        (string Mechanism, Acceptor Acceptor)? ongoing)
    {
        var acceptor = ongoing?.Mechanism == mechanism ? ongoing.Value.Acceptor : CreateAcceptor(mechanism);
        try
        {
            var step = await acceptor.StepAsync(token, _stop.Token).ConfigureAwait(false);
            if (step.Client is not { } client)
            {
                _negotiation = (mechanism, acceptor);
                return new BindOutcome(new LdapResult(ResultCode.SaslBindInProgress))
                {
                    IsInProgress = true,
                    Token = step.Token,
                };
            }

            // A ticket proves who the client is, not that it may come in.
            if (acceptor.ClientAccount is null)
            {
                throw Refuse(ResultCode.InvalidCredentials, "the client has no account at the proxy");
            }

            var identity = new ClientIdentity(
                client.PackageName.Equals("Kerberos", StringComparison.OrdinalIgnoreCase)
                    ? ClientAuthenticationMethod.Kerberos
                    : ClientAuthenticationMethod.Ntlm,
                client.Account,
                client.Domain);
            await _authenticator.AuthenticateAccountAsync(identity, _stop.Token).ConfigureAwait(false);
            var layer = acceptor.TakeLayer();

            // The session checks what the client sends: the layer's limit would apply to responses too.
            layer.MaxBuffer = int.MaxValue;
            return new BindOutcome(LdapResult.Success)
            {
                Token = step.Token.Length > 0 ? step.Token : null,
                Identity = identity,
                Layer = layer,
                IsProtected = acceptor.IsProtected,
            };
        }
        finally
        {
            if (_negotiation is null)
            {
                acceptor.Dispose();
            }
        }
    }

    private Acceptor CreateAcceptor(string mechanism)
    {
        var check = _isTls ? Options.ClientChannelBinding : ChannelBindingCheck.Never;
        var isRequired = check == ChannelBindingCheck.Always;
        var options = new ServerSecurityOptions
        {
            Accounts = Options.ClientAccounts ?? [],
            KerberosKey = Options.KerberosKey,
            NetBiosDomainName = Options.NetBiosDomainName,
            NetBiosComputerName = Options.NetBiosComputerName,
            DnsDomainName = Options.DnsDomainName,
            DnsComputerName = Options.DnsComputerName,

            // Required but not known: a binding without its hash, which no client's matches.
            ChannelBinding = check == ChannelBindingCheck.Never
                ? null
                : _proxy.ClientChannelBinding ?? (isRequired ? TlsChannelBinding.ServerEndPoint([]) : null),
            RequireChannelBinding = isRequired,
        };
        var acceptor = mechanism switch
        {
            MechanismNames.Gssapi => Acceptor.Gssapi(options, Options.SecurityContextFactory!),
            MechanismNames.SicilyNtlm => Acceptor.Ntlm(options, Options.SecurityContextFactory!),
            _ => Acceptor.Spnego(options, Options.SecurityContextFactory!),
        };
        acceptor.MaxBuffer = Options.MaxMessageLength;
        return acceptor;
    }

    private static LdapResultException Refuse(ResultCode code, string message) =>
        new("bind", new LdapResult(code, message));

    /// <summary>What a bind request leads to.</summary>
    private sealed record BindOutcome(LdapResult Result)
    {
        /// <summary>Whether the client has another step to send.</summary>
        public bool IsInProgress { get; init; }

        /// <summary>The token for the client, or null.</summary>
        public byte[]? Token { get; init; }

        /// <summary>As <see cref="Token"/>, for a response that only Sicily has.</summary>
        public byte[]? SicilyToken { get; init; }

        /// <summary>Who the client is, once accepted; null when it stays anonymous.</summary>
        public ClientIdentity? Identity { get; init; }

        public SaslLayer? Layer { get; init; }

        /// <summary>Whether the client asked for the layer.</summary>
        public bool IsProtected { get; init; }
    }
}
