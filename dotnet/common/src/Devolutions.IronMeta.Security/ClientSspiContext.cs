using System.Security.Cryptography;
using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>The client side with sspi-rs, for every mechanism.</summary>
internal sealed class ClientSspiContext : SspiContext
{
    private readonly SafeCredentialsHandle _credentials;
    private readonly SecurityPackage _package;
    private readonly string _targetName;
    private readonly byte[]? _channelBindings;
    private readonly uint _requirements;
    private readonly KdcProxyClient? _kdcProxy;
    private bool _started;
    private bool _isNtlmPreferred;
    private bool _hasAnswered;
    private byte[]? _ntlmNegotiate;

    internal ClientSspiContext(ClientSecurityOptions options)
        : base(SspiLibrary.SspiRs)
    {
        var credential = options.Credential ?? throw new ArgumentException("there is no credential", nameof(options));
        var name = AccountName.Of(credential);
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
        _channelBindings = NativeChannelBindings.Encode(options.ChannelBinding);
        IsConfidential = options.Encrypt;
        _requirements = ContextFlags.Of(options);

        // The library asks for the name of the computer.
        using var process = ProcessUser.Enter();

        // Without the list, SPNEGO would also try PKU2U for the domains of Entra ID.
        _credentials = options.Package switch
        {
            SecurityPackage.Ntlm => Acquire(NtlmPackage, null, null),
            SecurityPackage.Kerberos => Acquire(KerberosPackage, null, options.KdcUrl),
            SecurityPackage.Negotiate => Acquire(NegotiatePackage, "kerberos,ntlm", options.KdcUrl),
            _ => throw new ArgumentOutOfRangeException(nameof(options), options.Package, "unknown security package"),
        };
        if (options.Workstation is not null && options.Package != SecurityPackage.Kerberos)
        {
            SspiCalls.SetNtlmNames(_credentials, new NtlmNames(options.Workstation, null, null, null, null));
        }

        if (options is { KdcUrl.Scheme: "https", KdcCertificateAuthorities: { Count: > 0 } authorities }
            && options.Package != SecurityPackage.Ntlm)
        {
            _kdcProxy = new KdcProxyClient(authorities);
        }

        SafeCredentialsHandle Acquire(string package, string? packageList, Uri? kdcUrl) =>
            SspiCalls.AcquireCredentials(
                SspiLibrary.SspiRs, package, name.User, name.Domain, credential.Password, packageList, kdcUrl);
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

        // The mechanism's own token, which SPNEGO wraps. Only NTLM's challenge changes on the way to the library.
        var received = response is null ? token.ToArray() : response.Value.ResponseToken;
        byte[]? given = null;
        if (NtlmAuthenticateMessage.TypeOf(received) == 2)
        {
            if (_ntlmNegotiate is null)
            {
                throw new SecurityContextException(
                    SecurityError.InvalidToken, "the server sent an NTLM challenge that the client did not ask for");
            }

            given = NtlmChallenge.KeepServerPairs(received);
        }

        var input = response is null
            ? given ?? received!
            : (response.Value with { ResponseToken = given ?? received }).Encode();
        var status = Initialize(input, out var output);

        if (_package == SecurityPackage.Kerberos)
        {
            return new SecurityStep(output, status == SspiStatus.Ok);
        }

        var isComplete = status == SspiStatus.Ok;
        var sent = output;
        if (_package == SecurityPackage.Negotiate)
        {
            if (response is null)
            {
                (var mechanisms, sent) = NegotiationToken.ParseInit(output);
                _isNtlmPreferred = mechanisms[0] == NegotiationToken.NtlmOid;
            }
            else if (output.Length != 0)
            {
                sent = NegotiationResponse.Parse(output).ResponseToken;
            }
            else if (!isComplete && response is { State: NegotiationState.AcceptCompleted, MechListMic: null })
            {
                CheckUnprotectedNegotiation();
                isComplete = true;
            }

            _hasAnswered = received is not null && output.Length != 0;
        }

        switch (NtlmAuthenticateMessage.TypeOf(sent))
        {
            case 1:
                _ntlmNegotiate = sent;
                break;
            case 3 when given is not null:
                CorrectMic(output.AsSpan(output.AsSpan().IndexOf(sent), sent!.Length), received, given);
                break;
            default:
                break;
        }

        return new SecurityStep(output, isComplete);
    }

    /// <summary>One step of the library's, successful.</summary>
    private uint Initialize(byte[] input, out byte[] output)
    {
        byte[] result = [];
        var status = _kdcProxy is null ? Call() : _kdcProxy.Run(Call);
        output = result;
        if (status is SspiStatus.CompleteNeeded or SspiStatus.CompleteAndContinue)
        {
            var completion = SspiCalls.CompleteAuthToken(Context);
            status = completion != SspiStatus.Ok ? completion
                : status == SspiStatus.CompleteNeeded ? SspiStatus.Ok : SspiStatus.ContinueNeeded;
        }

        if (status is SspiStatus.Ok or SspiStatus.ContinueNeeded)
        {
            return status;
        }

        var failure = SspiStatus.StepFailed(status);
        throw _kdcProxy?.Failure is { } cause
            ? new SecurityContextException(failure.Error, failure.Message, failure.Status, cause)
            : failure;

        uint Call() => SspiCalls.Initialize(
            _credentials, Context, _targetName, _requirements, input, _channelBindings, out result, out _);
    }

    private void CorrectMic(Span<byte> authenticate, ReadOnlySpan<byte> challenge, ReadOnlySpan<byte> givenChallenge)
    {
        var key = SspiCalls.QuerySessionKey(Context);
        try
        {
            NtlmChallenge.ReplaceMic(authenticate, key, _ntlmNegotiate, givenChallenge, challenge);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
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

    protected override void DisposeCredentials()
    {
        _credentials.Dispose();
        _kdcProxy?.Dispose();
    }
}
