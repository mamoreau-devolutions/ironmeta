using System.Net;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Server;

/// <content>Binds.</content>
internal sealed partial class ServerConnection
{
    /// <summary>
    /// The security context of a bind in progress, with its mechanism: a step of another mechanism starts over.
    /// </summary>
    private (string Mechanism, Acceptor Acceptor)? _negotiation;

    /// <summary>
    /// Fast concurrent bind mode (MS-ADTS 3.1.1.3.4.2.1): binds only check simple credentials, and the connection stays
    /// anonymous.
    /// </summary>
    private bool _isFastBind;

    private async ValueTask<List<LdapMessage>> BindAsync(LdapMessage message, CancellationToken cancellationToken)
    {
        // A bind, refused or not, makes the connection anonymous. When it ends the security layer goes, unless it
        // brings its own. RFC 4511 section 4.2.1: the operations in progress are abandoned.
        _user = null;
        _layerChange = new LayerChange(null, false);
        _watches.Clear();
        var ongoing = _negotiation;
        _negotiation = null;
        var usn = _server.Access(directory => directory.HighestUsn);
        List<LdapMessage> responses;
        try
        {
            var refused = Guarded(message, () => []);
            responses = refused.Count > 0
                ? refused
                : await BindAsync(message.MessageId, (BindRequest)message.ProtocolOp, ongoing, cancellationToken)
                    .ConfigureAwait(false) is { } response
                        ? [new LdapMessage(message.MessageId, response)]
                        : [];
        }
        catch (LdapResultException e)
        {
            responses = Refuse(message, e.Result, e.Controls);
        }
        catch (Exception e) when (Acceptor.Refusal(e) is not null)
        {
            responses = Refuse(message, Acceptor.Refusal(e)!, []);
        }
        finally
        {
            if (ongoing?.Acceptor is { } acceptor && _negotiation?.Acceptor != acceptor)
            {
                acceptor.Dispose();
            }
        }

        AddUpdateStatistics(responses, message, usn);
        return responses;
    }

    /// <summary>The response of a bind; null when it is in <see cref="_rawReply"/>.</summary>
    private async ValueTask<BindResponse?> BindAsync(
        int messageId,
        BindRequest request,
        (string Mechanism, Acceptor Acceptor)? ongoing,
        CancellationToken cancellationToken)
    {
        if (request.Version != 3)
        {
            throw Failure(ResultCode.ProtocolError, "only LDAP version 3 is supported");
        }

        if (_isFastBind)
        {
            if (request.Authentication is not BindAuthentication.Simple)
            {
                throw Failure(
                    ResultCode.UnwillingToPerform,
                    "00000005: SvcErr: DSID-031A1254, problem 5003 (WILL_NOT_PERFORM): "
                        + "only simple binds in fast bind mode");
            }

            CheckSimple(request);
            return new BindResponse(LdapResult.Success);
        }

        switch (request.Authentication)
        {
            case BindAuthentication.Simple:
                _user = CheckSimple(request);
                return new BindResponse(LdapResult.Success);

            case BindAuthentication.Sasl { Mechanism: var name, Credentials: var token }
                when IsNegotiated(name, out var mechanism):
                return await NegotiateAsync(mechanism, token ?? [], ongoing, cancellationToken).ConfigureAwait(false);

            case BindAuthentication.Sasl sasl
                when sasl.Mechanism.Equals(MechanismNames.External, StringComparison.OrdinalIgnoreCase):
                _user = CheckCertificate(sasl.Credentials ?? []);
                return new BindResponse(LdapResult.Success);

            case BindAuthentication.SicilyPackageDiscovery when Options.SecurityContextFactory is not null:
                _layerChange = null;
                _rawReply = LdapMessage.EncodeSicilyResponse(messageId, ResultCode.Success, "", "NTLM"u8);
                return null;

            case BindAuthentication.SicilyNegotiate { Token: var negotiate }
                when Options.SecurityContextFactory is not null:
                var response = await NegotiateAsync(MechanismNames.SicilyNtlm, negotiate, null, cancellationToken)
                    .ConfigureAwait(false);
                if (response.Result.IsSuccess)
                {
                    throw Failure(ResultCode.InvalidCredentials, "unexpected end of the NTLM exchange");
                }

                // The challenge takes the place of matchedDN (MS-ADTS 5.1.1.1.3).
                _rawReply = LdapMessage.EncodeSicilyResponse(
                    messageId,
                    ResultCode.Success,
                    "",
                    response.ServerSaslCreds);
                return null;

            case BindAuthentication.SicilyResponse { Token: var authenticate }
                when ongoing?.Mechanism == MechanismNames.SicilyNtlm:
                return await NegotiateAsync(MechanismNames.SicilyNtlm, authenticate, ongoing, cancellationToken)
                    .ConfigureAwait(false);

            case BindAuthentication.SicilyResponse:
                throw Failure(ResultCode.InvalidCredentials, "no Sicily negotiation in progress");

            default:
                throw Failure(ResultCode.AuthMethodNotSupported, "the bind method is not supported");
        }
    }

    private bool IsNegotiated(string name, out string mechanism)
    {
        mechanism = name.ToUpperInvariant();
        return Options.SecurityContextFactory is not null
            && (mechanism == MechanismNames.GssSpnego
                || (mechanism == MechanismNames.Gssapi && Options.KerberosKey is not null));
    }

    /// <summary>A step of a <c>GSS-SPNEGO</c>, <c>GSSAPI</c> or Sicily bind.</summary>
    private async ValueTask<BindResponse> NegotiateAsync(
        string mechanism,
        byte[] token,
        (string Mechanism, Acceptor Acceptor)? ongoing,
        CancellationToken cancellationToken)
    {
        var acceptor = ongoing?.Mechanism == mechanism ? ongoing.Value.Acceptor : CreateAcceptor(mechanism);
        try
        {
            var step = await acceptor.StepAsync(token, cancellationToken).ConfigureAwait(false);
            if (step.Client is null)
            {
                // The layer in effect stays until the bind ends.
                _layerChange = null;
                _negotiation = (mechanism, acceptor);
                return new BindResponse(new LdapResult(ResultCode.SaslBindInProgress), step.Token);
            }

            _user = UserOf(step.Client);
            var layer = acceptor.TakeLayer();

            // The connection checks what the client sends: the layer's limit would apply to responses too.
            layer.MaxBuffer = int.MaxValue;
            _layerChange = new LayerChange(layer, acceptor.IsProtected);
            return new BindResponse(LdapResult.Success, step.Token.Length > 0 ? step.Token : null);
        }
        finally
        {
            if (_negotiation is null)
            {
                acceptor.Dispose();
            }
        }
    }

    /// <summary>Who the client is from now on, without a bind.</summary>
    internal void Authenticate(AcceptedClient client) => _user = UserOf(client);

    private string UserOf(AcceptedClient client)
    {
        // Its user of that name is someone else.
        if (client.PackageName == "Kerberos"
            && !client.Domain.Equals(Options.KerberosKey?.Realm, StringComparison.OrdinalIgnoreCase))
        {
            throw Failure(ResultCode.InvalidCredentials, "the client is of another realm");
        }

        var account = Utf8(client.Account);
        return _server.Access(directory => directory.Subtree("")
            .Select(e => e.Value)
            .FirstOrDefault(e => e.Values(LdapServer.AccountAttribute)
                .Contains(account, ValueComparer.Instance)))?.Dn
            ?? throw Failure(ResultCode.InvalidCredentials, "the account has no entry");
    }

    internal Acceptor CreateAcceptor(string mechanism)
    {
        var binding = _isTls ? _server.ChannelBinding : null;
        var options = new ServerSecurityOptions
        {
            Accounts = _server.Access(Accounts),
            KerberosKey = Options.KerberosKey,
            NetBiosDomainName = Options.NetBiosDomainName,
            NetBiosComputerName = Options.NetBiosComputerName,
            DnsDomainName = Options.DnsDomainName,
            DnsComputerName = Options.DnsComputerName,
            ChannelBinding = binding,
            RequireChannelBinding = binding is not null && Options.ChannelBinding == ChannelBindingCheck.Always,
        };
        var acceptor = mechanism switch
        {
            MechanismNames.Gssapi => Acceptor.Gssapi(options, Options.SecurityContextFactory!),
            MechanismNames.SicilyNtlm => Acceptor.Ntlm(options, Options.SecurityContextFactory!),
            _ => Acceptor.Spnego(options, Options.SecurityContextFactory!),
        };
        acceptor.MaxBuffer = Options.MaxReceiveBuffer;
        return acceptor;
    }

    /// <summary>The entries with an account name and a password.</summary>
    private static List<NetworkCredential> Accounts(LdapDirectory directory)
    {
        var accounts = new List<NetworkCredential>();
        foreach (var (_, entry) in directory.Subtree(""))
        {
            if (entry.Attribute(LdapServer.AccountAttribute)?.FirstValue is { } account
                && entry.Attribute(LdapServer.PasswordAttribute)?.FirstValue is { } password)
            {
                accounts.Add(new NetworkCredential(
                    Encoding.UTF8.GetString(account),
                    Encoding.UTF8.GetString(password)));
            }
        }

        return accounts;
    }

    /// <summary>The user of a simple bind, null when anonymous.</summary>
    private string? CheckSimple(BindRequest request)
    {
        var password = ((BindAuthentication.Simple)request.Authentication).Password;
        if (password.Length == 0)
        {
            return request.BindName.Length == 0
                ? null
                : throw Failure(ResultCode.UnwillingToPerform, "unauthenticated binds are not allowed");
        }

        var entry = request.BindName.Length == 0 ? null : _server.Access(directory => directory[request.BindName]);
        return entry?.Values(LdapServer.PasswordAttribute).Any(v => v.AsSpan().SequenceEqual(password)) == true
            ? entry.Dn
            : throw Failure(ResultCode.InvalidCredentials, "invalid credentials");
    }

    /// <summary>
    /// The user of an <c>EXTERNAL</c> bind (RFC 4422 appendix A): the entry that has the client's certificate. An
    /// authorization identity must name that entry (<c>dn:...</c>).
    /// </summary>
    private string CheckCertificate(byte[] authorizationId)
    {
        if (_clientCertificate is not { } certificate)
        {
            throw Failure(ResultCode.InappropriateAuthentication, "no TLS client certificate");
        }

        var user = _server.Access(directory => directory.Subtree("")
            .Select(e => e.Value)
            .FirstOrDefault(e => e.Values(LdapServer.CertificateAttribute)
                .Any(v => v.AsSpan().SequenceEqual(certificate))))?.Dn
            ?? throw Failure(ResultCode.InvalidCredentials, "the client certificate maps to no entry");
        if (authorizationId.Length > 0)
        {
            var requested = Encoding.UTF8.GetString(authorizationId);
            if (!requested.StartsWith("dn:", StringComparison.Ordinal)
                || DistinguishedName.Normalize(requested[3..]) != DistinguishedName.Normalize(user))
            {
                throw Failure(ResultCode.InsufficientAccessRights, "cannot assume this identity");
            }
        }

        return user;
    }
}
