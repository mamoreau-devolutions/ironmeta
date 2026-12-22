using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>The client side, for every mechanism.</summary>
internal sealed class ClientSspiContext : SspiContext
{
    private const uint MutualAuth = 0x2;
    private const uint ReplayDetect = 0x4;
    private const uint SequenceDetect = 0x8;
    private const uint Confidentiality = 0x10;
    private const uint AllocateMemory = 0x100;
    private const uint UseDceStyle = 0x200;
    private const uint Integrity = 0x10000;

    private readonly SafeCredentialsHandle _credentials;
    private readonly SecurityPackage _package;
    private readonly string _targetName;
    private readonly byte[]? _channelBindings;
    private readonly uint _requirements;
    private bool _started;
    private bool _isNtlmPreferred;
    private bool _hasAnswered;

    internal ClientSspiContext(ClientSecurityOptions options)
    {
        var name = AccountName.Of(options.Credential);
        if (name.User.Length == 0)
        {
            throw new ArgumentException("the credential has no user name", nameof(options));
        }

        // The library also takes udp://, but sends from the loopback interface, which only reaches a KDC on this machine.
        if (options.KdcUrl is { } kdc && !(kdc.IsAbsoluteUri && kdc.Scheme is ("tcp" or "https" or "http")))
        {
            throw new NotSupportedException("the URL of the KDC must be tcp://, or https:// for a KDC proxy");
        }

        _package = options.Package;
        _targetName = options.TargetName;
        _channelBindings = ChannelBindings.Encode(options.ChannelBinding);
        IsConfidential = options.Encrypt;
        _requirements = AllocateMemory | MutualAuth;
        if (options.Sign || options.Encrypt)
        {
            _requirements |= Integrity | ReplayDetect | SequenceDetect;
        }

        if (options.Encrypt)
        {
            _requirements |= Confidentiality;
        }

        if (options.DceStyle)
        {
            _requirements |= UseDceStyle;
        }

        // Without the list, SPNEGO would also try PKU2U for the domains of Entra ID.
        _credentials = options.Package switch
        {
            SecurityPackage.Ntlm => Acquire(NtlmPackage, null, null),
            SecurityPackage.Kerberos => Acquire(KerberosPackage, null, options.KdcUrl),
            SecurityPackage.Negotiate => Acquire(NegotiatePackage, "kerberos,ntlm", options.KdcUrl),
            _ => throw new ArgumentOutOfRangeException(nameof(options), options.Package, "unknown security package"),
        };

        SafeCredentialsHandle Acquire(string package, string? packageList, Uri? kdcUrl) =>
            SspiCalls.AcquireCredentials(
                package, name.User, name.Domain, options.Credential.Password, packageList, kdcUrl);
    }

    protected override bool IsConfidential { get; }

    protected override bool MayBlock => _package != SecurityPackage.Ntlm;

    protected override SecurityStep Step(ReadOnlyMemory<byte> token)
    {
        if (_started == token.IsEmpty)
        {
            throw _started
                ? new SecurityContextException(SecurityError.InvalidToken, "the server sent no token")
                : new ArgumentException("the client goes first: its first step takes an empty token", nameof(token));
        }

        _started = true;
        NegotiationResponse? response =
            _package == SecurityPackage.Negotiate && !token.IsEmpty ? NegotiationResponse.Parse(token) : null;
        if (response?.State == NegotiationState.Reject)
        {
            throw new SecurityContextException(SecurityError.LogonDenied, "the server refused the authentication");
        }

        var input = response is null ? token : response.Value.Encode();
        var status = SspiCalls.Initialize(
            _credentials, Context, _targetName, _requirements, input.Span, _channelBindings, out var output);
        if (status is SspiStatus.CompleteNeeded or SspiStatus.CompleteAndContinue)
        {
            var completion = SspiCalls.CompleteAuthToken(Context);
            status = completion != SspiStatus.Ok ? completion
                : status == SspiStatus.CompleteNeeded ? SspiStatus.Ok : SspiStatus.ContinueNeeded;
        }

        if (status is not (SspiStatus.Ok or SspiStatus.ContinueNeeded))
        {
            throw SspiStatus.StepFailed(status);
        }

        var isComplete = status == SspiStatus.Ok;
        if (_package == SecurityPackage.Negotiate && !isComplete)
        {
            if (response is null)
            {
                _isNtlmPreferred = NegotiationToken.ParseInit(output).Mechanisms[0] == NegotiationToken.NtlmOid;
            }
            else if (output.Length == 0 && response is { State: NegotiationState.AcceptCompleted, MechListMic: null })
            {
                CheckUnprotectedNegotiation();
                isComplete = true;
            }

            _hasAnswered = response?.ResponseToken is not null && output.Length != 0;
        }

        return new SecurityStep(output, isComplete);
    }

    /// <summary>
    /// The server may end the exchange without the signature of the list of mechanisms, for which the library would wait
    /// forever, if it chose the first one (RFC 4178 5): then nobody can have taken a better one off the list. Windows does,
    /// when the context is to protect no messages.
    /// </summary>
    private void CheckUnprotectedNegotiation()
    {
        if (!_hasAnswered)
        {
            throw new SecurityContextException(
                SecurityError.InvalidToken, "the server ended the authentication before it was complete");
        }

        if (_isNtlmPreferred != (GetMechanism() == NtlmPackage))
        {
            throw new SecurityContextException(
                SecurityError.InvalidToken, "the server changed the mechanism without protecting the negotiation");
        }
    }

    protected override string GetMechanism() => _package switch
    {
        SecurityPackage.Ntlm => NtlmPackage,
        SecurityPackage.Kerberos => KerberosPackage,
        _ => SspiCalls.QueryNegotiatedPackage(Context),
    };

    protected override void DisposeCredentials() => _credentials.Dispose();
}
