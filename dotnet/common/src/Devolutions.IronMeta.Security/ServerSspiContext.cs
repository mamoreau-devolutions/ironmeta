using System.Net;
using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>The server side: NTLM, alone or chosen by SPNEGO.</summary>
/// <remarks>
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

    private bool _isNegotiate;
    private readonly IReadOnlyList<NetworkCredential> _accounts;
    private readonly byte[]? _channelBindings;
    private readonly bool _requireChannelBinding;
    private readonly uint _requirements;
    private SafeCredentialsHandle _credentials;
    private State _state;
    private NtlmAuthenticateMessage _authenticate;

    internal ServerSspiContext(ServerSecurityOptions options)
        : base(SspiLibrary.SspiRs)
    {
        if (options.Package == SecurityPackage.Kerberos)
        {
            throw new NotSupportedException(
                "the Devolutions.Sspi package cannot accept Kerberos: it has no call to give it the service's key");
        }

        if (options.RequireChannelBinding && options.ChannelBinding is null)
        {
            throw new ArgumentException("requiring a channel binding takes the channel's own", nameof(options));
        }

        _isNegotiate = options.Package == SecurityPackage.Negotiate;
        _accounts = options.Accounts;
        _channelBindings = NativeChannelBindings.Encode(options.ChannelBinding);
        _requireChannelBinding = options.RequireChannelBinding;
        _requirements = AllocateMemory | (options.DceStyle ? UseDceStyle : 0);

        _credentials = AcquirePlaceholder();
    }

    private enum State
    {
        /// <summary>Nothing received yet.</summary>
        Initial,

        /// <summary>Waiting for the client's AUTHENTICATE message, or in SPNEGO for its NEGOTIATE.</summary>
        Authenticate,

        /// <summary>The client is authenticated, but its <c>mechListMIC</c> is still to come.</summary>
        MechListMic,
    }

    protected override string? AuthenticatedClient => new AccountName(_authenticate.User, _authenticate.Domain).ToString();

    protected override bool? ChannelBound =>
        !_authenticate.HasChannelBinding ? false : _channelBindings is null ? null : true;

    protected override bool? SigningRequested => _authenticate.CanSign;

    protected override bool? EncryptionRequested => _authenticate.CanSeal;

    protected override bool IsConfidential => _authenticate.CanSeal;

    protected override bool MayBlock => false;

    protected override SecurityStep Step(ReadOnlyMemory<byte> token) => _state switch
    {
        State.Initial => Start(token),
        _ when _isNegotiate => Negotiate(NegotiationResponse.Parse(token)),
        _ => Authenticate(token),
    };

    protected override string GetMechanism() => NtlmPackage;

    protected override void DisposeCredentials() => _credentials.Dispose();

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
            throw new SecurityContextException(
                SecurityError.BadChannelBinding, "the client did not bind its authentication to the channel");
        }

        var client = new AccountName(_authenticate.User, _authenticate.Domain);
        foreach (var account in _accounts)
        {
            // An empty name is an anonymous logon, which no account stands for.
            if (client.User.Length != 0 && client.Matches(AccountName.Of(account)))
            {
                var placeholder = _credentials;
                _credentials = Acquire(client.User, client.Domain, account.Password);
                placeholder.Dispose();
                return;
            }
        }

        throw new SecurityContextException(SecurityError.LogonDenied, "the client's account is not accepted here");
    }

    /// <summary>The first steps take credentials, but do not use them: the client has not named its account yet.</summary>
    private SafeCredentialsHandle AcquirePlaceholder() => Acquire("none", string.Empty, string.Empty);

    private SafeCredentialsHandle Acquire(string user, string domain, string password) =>
        SspiCalls.AcquireCredentials(
            _isNegotiate ? NegotiatePackage : NtlmPackage,
            user,
            domain,
            password,
            _isNegotiate ? "ntlm" : null,
            null);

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
