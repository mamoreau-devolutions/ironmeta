using System.Net;
using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>The server side: NTLM or Kerberos, alone or chosen by SPNEGO.</summary>
/// <remarks>
/// <para>
/// With the keys of its service, the native library is a Kerberos server of its own, SPNEGO included. The rest is about NTLM.
/// </para>
/// <para>
/// <c>AcceptSecurityContext</c> takes one account, and only its password matters: the names of the client's message replace
/// its own. So this class reads those names first, finds the account they mean, and hands over that one.
/// </para>
/// <para>
/// The native library makes no server out of <c>AcceptSecurityContext</c> for SPNEGO: it answers the client, but refuses to
/// check its <c>mechListMIC</c>, for lack of a list of accounts. Its client half shares the same state and does check it,
/// so that is what verifies the client's. Two rules keep this as strict as RFC 4178 5 asks: the client's
/// <c>mechListMIC</c> is required, and the exchange is complete only once it was verified.
/// </para>
/// </remarks>
internal sealed class ServerSspiContext : SspiContext
{
    private const uint AllocateMemory = 0x100;
    private const uint UseDceStyle = 0x200;
    private const uint AllocateMemoryClient = 0x100;

    private readonly bool _acceptsNtlm;
    private bool _isNegotiate;
    private readonly IReadOnlyList<NetworkCredential> _accounts;
    private readonly byte[]? _channelBindings;
    private readonly bool _requireChannelBinding;
    private readonly bool _dceStyle;
    private readonly NtlmNames _names;
    private readonly KerberosServiceKey? _kerberosKey;
    private readonly uint _requirements;
    private SafeCredentialsHandle _credentials;
    private State _state;
    private NtlmAuthenticateMessage _authenticate;
    private bool _isKerberos;
    private KerberosRequest? _request;
    private string? _principal;

    /// <param name="acceptsNtlm">False to choose Kerberos also when the client prefers NTLM.</param>
    internal ServerSspiContext(ServerSecurityOptions options, bool acceptsNtlm = true)
        : base(SspiLibrary.SspiRs)
    {
        if (options.Package == SecurityPackage.Kerberos && options.KerberosKey is null)
        {
            throw new NotSupportedException("a server without the key of its service cannot accept Kerberos");
        }

        if (options.RequireChannelBinding && options.ChannelBinding is null)
        {
            throw new ArgumentException("requiring a channel binding takes the channel's own", nameof(options));
        }

        _acceptsNtlm = acceptsNtlm;
        _isNegotiate = options.Package == SecurityPackage.Negotiate;
        _accounts = [.. options.Accounts];
        _channelBindings = NativeChannelBindings.Encode(options.ChannelBinding);
        _requireChannelBinding = options.RequireChannelBinding;
        _names = new NtlmNames(
            null,
            options.NetBiosDomainName,
            options.NetBiosComputerName,
            options.DnsDomainName,
            options.DnsComputerName);
        _dceStyle = options.DceStyle;
        _requirements = AllocateMemory | (options.DceStyle ? UseDceStyle : 0);

        if (options.Package != SecurityPackage.Ntlm)
        {
            _kerberosKey = options.KerberosKey;
            if (_kerberosKey is not null)
            {
                // Now rather than in the middle of an exchange.
                _ = KerberosServiceKeys.Of(_kerberosKey);
            }
        }

        // The library asks for the name of the computer.
        using var process = ProcessUser.Enter();
        _credentials = options.Package == SecurityPackage.Kerberos ? AcquireKerberos() : AcquirePlaceholder();
    }

    private enum State
    {
        /// <summary>Nothing received yet.</summary>
        Initial,

        /// <summary>Waiting for the client's AUTHENTICATE message, or in SPNEGO for its NEGOTIATE.</summary>
        Authenticate,

        /// <summary>Waiting for the next token of a client that uses Kerberos.</summary>
        Kerberos,

        /// <summary>The client is authenticated, but its <c>mechListMIC</c> is still to come.</summary>
        MechListMic,
    }

    protected override string? AuthenticatedClient =>
        _isKerberos ? _principal : new AccountName(_authenticate.User, _authenticate.Domain).ToString();

    protected override bool? ChannelBound => !HasChannelBinding ? false : _channelBindings is null ? null : true;

    protected override bool? SigningRequested => _isKerberos ? _request?.Integrity : _authenticate.CanSign;

    protected override bool? EncryptionRequested => _isKerberos ? _request?.Confidentiality : _authenticate.CanSeal;

    protected override KerberosIdentity? ReadClientIdentity() =>
        !_isKerberos ? base.ReadClientIdentity()
        : SspiCalls.QueryClientPac(Context) is { } pac ? PacReader.Read(pac)
        : null;

    protected override bool IsConfidential => EncryptionRequested == true;

    protected override bool IsServer => true;

    private bool HasChannelBinding =>
        _isKerberos ? _request is { HasChannelBinding: true } : _authenticate.HasChannelBinding;

    protected override bool MayBlock => false;

    protected override SecurityStep Step(ReadOnlyMemory<byte> token) => _state switch
    {
        State.Initial when ChoosesKerberos(token) => StartKerberos(token),
        State.Initial => Start(token),
        State.Kerberos => ContinueKerberos(token),
        _ when _isNegotiate => Negotiate(NegotiationResponse.Parse(token)),
        _ => Authenticate(token),
    };

    protected override string GetMechanism() => _isKerberos ? KerberosPackage : NtlmPackage;

    protected override void DisposeCredentials() => _credentials.Dispose();

    /// <summary>Whether Kerberos is the first mechanism of the client's that this server accepts.</summary>
    private bool ChoosesKerberos(ReadOnlyMemory<byte> token)
    {
        if (_kerberosKey is null || !_isNegotiate)
        {
            return _kerberosKey is not null;
        }

        if (NtlmAuthenticateMessage.TypeOf(token.Span) == 1)
        {
            return false;
        }

        var chosen = NegotiationToken.ParseInit(token).Mechanisms.Find(
            mechanism => (_acceptsNtlm && mechanism == NegotiationToken.NtlmOid) || KerberosToken.IsMechanism(mechanism));
        return KerberosToken.IsMechanism(chosen);
    }

    private SecurityStep StartKerberos(ReadOnlyMemory<byte> token)
    {
        _isKerberos = true;
        _state = State.Kerberos;
        if (!_isNegotiate)
        {
            KerberosToken.CheckRequest(token, _dceStyle);
            return AcceptKerberos(token.Span);
        }

        var placeholder = _credentials;
        _credentials = AcquireKerberos();
        placeholder.Dispose();

        // The library uses the token of the first mechanism only, and drops that of another one.
        var (mechanisms, mechToken) = NegotiationToken.ParseInit(token);
        if (mechToken is not null && KerberosToken.IsMechanism(mechanisms[0]))
        {
            KerberosToken.CheckRequest(mechToken, _dceStyle);
        }

        return AcceptKerberos(NegotiationToken.ReencodeInit(token));
    }

    private SecurityStep ContinueKerberos(ReadOnlyMemory<byte> token)
    {
        if (!_isNegotiate)
        {
            KerberosToken.CheckReply(token);
            return AcceptKerberos(token.Span);
        }

        var response = NegotiationResponse.Parse(token);
        if (response.ResponseToken is { Length: > 0 } inner)
        {
            // Either the second try of a client whose first choice was another mechanism, or the end of three legs.
            if (_dceStyle && KerberosToken.IsReply(inner))
            {
                KerberosToken.CheckReply(inner);
            }
            else
            {
                KerberosToken.CheckRequest(inner, _dceStyle);
            }
        }

        return AcceptKerberos(response.Encode());
    }

    private SecurityStep AcceptKerberos(ReadOnlySpan<byte> token)
    {
        var status = SspiCalls.Accept(_credentials, Context, _requirements, token, _channelBindings, out var output);
        if (status == SspiStatus.ContinueNeeded)
        {
            return new SecurityStep(output, false);
        }

        if (status != SspiStatus.Ok)
        {
            throw SspiStatus.StepFailed(status);
        }

        _principal = SspiCalls.QueryClientPrincipal(Context);
        _request = SspiCalls.QueryKerberosRequest(Context);
        if (_requireChannelBinding && !HasChannelBinding)
        {
            throw NoChannelBinding();
        }

        return new SecurityStep(output, true);
    }

    private static SecurityContextException NoChannelBinding() =>
        new(SecurityError.BadChannelBinding, "the client did not bind its authentication to the channel");

    private SecurityStep Start(ReadOnlyMemory<byte> token)
    {
        _state = State.Authenticate;
        if (_isNegotiate && NtlmAuthenticateMessage.TypeOf(token.Span) == 1)
        {
            // When Kerberos is not possible, Windows leaves SPNEGO out, and its servers accept that. There is no list of
            // mechanisms to protect then, and all that follows is NTLM's own.
            _isNegotiate = false;
            _credentials.Dispose();
            _credentials = AcquirePlaceholder();
        }

        var input = _isNegotiate ? NegotiationToken.ReencodeInit(token) : token;
        return new SecurityStep(Accept(input.Span, SspiStatus.ContinueNeeded), false);
    }

    private SecurityStep Authenticate(ReadOnlyMemory<byte> token)
    {
        SelectAccount(token.Span);
        var output = Accept(token.Span, SspiStatus.CompleteNeeded);
        Complete();
        return new SecurityStep(output, true);
    }

    private SecurityStep Negotiate(NegotiationResponse response)
    {
        if (_state == State.MechListMic)
        {
            VerifyMechListMic(response.MechListMic);
            return new SecurityStep(new NegotiationResponse(NegotiationState.AcceptCompleted, null, null, null).Encode(), true);
        }

        // Without the client's mechListMIC, which the library cannot check here.
        var input = new NegotiationResponse(NegotiationState.AcceptIncomplete, null, response.ResponseToken, null).Encode();
        if (NtlmAuthenticateMessage.TypeOf(response.ResponseToken) != 3)
        {
            // SPNEGO chose NTLM over the client's first choice, so the exchange starts only now.
            return new SecurityStep(Accept(input, SspiStatus.ContinueNeeded), false);
        }

        SelectAccount(response.ResponseToken);
        var output = Accept(input, SspiStatus.ContinueNeeded);
        Complete();
        var answer = NegotiationResponse.Parse(output);
        if (answer.MechListMic is null)
        {
            throw new InvalidOperationException("the security package made no mechListMIC");
        }

        _state = State.MechListMic;
        if (response.MechListMic is null)
        {
            return new SecurityStep(output, false);
        }

        VerifyMechListMic(response.MechListMic);
        return new SecurityStep((answer with { State = NegotiationState.AcceptCompleted }).Encode(), true);
    }

    private void VerifyMechListMic(byte[]? mic)
    {
        if (mic is null)
        {
            throw new SecurityContextException(
                SecurityError.InvalidToken, "the client did not protect its list of mechanisms (mechListMIC)");
        }

        var input = new NegotiationResponse(NegotiationState.AcceptCompleted, null, null, mic).Encode();
        var status = SspiCalls.Initialize(_credentials, Context, null, AllocateMemoryClient, input, null, out _, out _);
        if (status != SspiStatus.Ok)
        {
            throw SspiStatus.StepFailed(status == SspiStatus.ContinueNeeded ? SspiStatus.InvalidToken : status);
        }
    }

    private void SelectAccount(ReadOnlySpan<byte> token)
    {
        _authenticate = NtlmAuthenticateMessage.Parse(token);
        if (_requireChannelBinding && !_authenticate.HasChannelBinding)
        {
            throw NoChannelBinding();
        }

        // An empty name is an anonymous logon, which no account stands for.
        var client = new AccountName(_authenticate.User, _authenticate.Domain);
        if (client.User.Length == 0 || ClientAccounts.FindNtlm(client.ToString(), _accounts) is not { } account)
        {
            throw new SecurityContextException(SecurityError.LogonDenied, "the client's account is not accepted here");
        }

        var placeholder = _credentials;
        _credentials = Acquire(client.User, client.Domain, account.Password);
        placeholder.Dispose();
    }

    /// <summary>The first steps take credentials, but do not use them: the client has not named its account yet.</summary>
    private SafeCredentialsHandle AcquirePlaceholder() => Acquire("none", string.Empty, string.Empty);

    private SafeCredentialsHandle Acquire(string user, string domain, string password)
    {
        var credentials = SspiCalls.AcquireCredentials(
            SspiLibrary.SspiRs, _isNegotiate ? NegotiatePackage : NtlmPackage,
            user,
            domain,
            password,
            _isNegotiate ? "ntlm" : null,
            null);
        return Configure(credentials, () => SspiCalls.SetNtlmNames(credentials, _names));
    }

    private SafeCredentialsHandle AcquireKerberos()
    {
        var service = _kerberosKey!;
        var keys = KerberosServiceKeys.Of(service);
        var credentials = SspiCalls.AcquireCredentials(
            SspiLibrary.SspiRs, _isNegotiate ? NegotiatePackage : KerberosPackage,
            string.Empty,
            string.Empty,
            string.Empty,
            _isNegotiate ? "kerberos" : null,
            null);
        return Configure(credentials, () =>
        {
            SspiCalls.AddKerberosServiceKey(credentials, service.ServicePrincipalName, keys.Aes256);
            SspiCalls.AddKerberosServiceKey(credentials, service.ServicePrincipalName, keys.Aes128);
        });
    }

    private static SafeCredentialsHandle Configure(SafeCredentialsHandle credentials, Action configure)
    {
        try
        {
            configure();
            return credentials;
        }
        catch
        {
            credentials.Dispose();
            throw;
        }
    }

    private byte[] Accept(ReadOnlySpan<byte> token, uint expected)
    {
        var status = SspiCalls.Accept(_credentials, Context, _requirements, token, _channelBindings, out var output);
        if (status == expected)
        {
            return output;
        }

        throw SspiStatus.StepFailed(
            status is SspiStatus.Ok or SspiStatus.ContinueNeeded or SspiStatus.CompleteNeeded
                ? SspiStatus.InvalidToken
                : status);
    }

    /// <summary>Verifies the client's proof of the password, and the integrity of the exchange.</summary>
    private void Complete()
    {
        var status = SspiCalls.CompleteAuthToken(Context);
        if (status != SspiStatus.Ok)
        {
            throw SspiStatus.StepFailed(status);
        }
    }
}
