using System.Runtime.Versioning;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// The client side with Windows' own packages, as the current user, whose credentials only they have, or with an account.
/// What <see cref="SspiContext"/> makes up for in sspi-rs, they do themselves.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsClientContext : SspiContext
{
    /// <summary>Those of the current user; null for an account.</summary>
    private readonly SafeCredentialsHandle? _currentUser;

    /// <summary>Null for the current user.</summary>
    private readonly WindowsAccount? _account;

    /// <summary>The turn of the first step with an account, until that step takes it over.</summary>
    private IDisposable? _turn;
    private readonly SecurityPackage _package;
    private readonly string _targetName;
    private readonly byte[]? _channelBindings;
    private readonly uint _requirements;
    private readonly bool _isCurrentUser;
    private bool _started;

    /// <summary>What Windows granted, which is final with the last step.</summary>
    private uint _granted;

    internal WindowsClientContext(ClientSecurityOptions options)
        : base(SspiLibrary.Windows)
    {
        _isCurrentUser = options.UseCurrentUser;
        _package = options.Package;
        _targetName = options.TargetName;
        _channelBindings = NativeChannelBindings.Encode(options.ChannelBinding);
        IsConfidential = options.Encrypt;
        _requirements = ContextFlags.Of(options);
        if (!options.Sign && !options.Encrypt)
        {
            _requirements |= ContextFlags.NoIntegrity;
        }

        // Without the list, SPNEGO would also try PKU2U and others, for the users of Entra ID.
        var (package, packageList) = options.Package switch
        {
            SecurityPackage.Ntlm => (NtlmPackage, null),
            SecurityPackage.Kerberos => (KerberosPackage, null),
            SecurityPackage.Negotiate => (NegotiatePackage, "kerberos,ntlm"),
            _ => throw new ArgumentOutOfRangeException(nameof(options), options.Package, "unknown security package"),
        };

        // NTLM asks no KDC.
        var kdcProxy = options.KdcUrl is { } url && options.Package != SecurityPackage.Ntlm ? WindowsKdcProxy.NameOf(url) : null;
        if (_isCurrentUser)
        {
            _currentUser = SspiCalls.AcquireCurrentUser(package, packageList, kdcProxy);
        }
        else
        {
            // Its credentials wait for the first step: they may have to wait for other contexts, which can be cancelled there.
            _account = new WindowsAccount(package, packageList, options.Credential!, kdcProxy);
        }
    }

    protected override bool IsConfidential { get; }

    /// <summary>Windows decides what the current user may do. An account does not need the user of the thread.</summary>
    protected override bool RunsAsProcess => !_isCurrentUser;

    protected override bool HasDelegated => (_granted & ContextFlags.Delegate) != 0;

    protected override bool MayBlock => _package != SecurityPackage.Ntlm;

    protected override async ValueTask PrepareStepAsync(CancellationToken cancellationToken)
    {
        if (_account is not null && !_started)
        {
            _turn = await _account.EnterFirstStepAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    protected override void AbandonStep() => Interlocked.Exchange(ref _turn, null)?.Dispose();

    protected override SecurityStep Step(ReadOnlyMemory<byte> token)
    {
        using var turn = Interlocked.Exchange(ref _turn, null);
        if (_started == token.IsEmpty)
        {
            throw _started
                ? new SecurityContextException(SecurityError.InvalidToken, "the server sent no token")
                : new ArgumentException("the client goes first: its first step takes an empty token", nameof(token));
        }

        if (_account is not null && !_started && turn is null)
        {
            // Abandoned before it began: nobody waits for it anymore.
            throw new OperationCanceledException();
        }

        _started = true;
        var status = SspiCalls.Initialize(
            _currentUser ?? _account!.Handle,
            Context,
            _targetName,
            _requirements,
            token.Span,
            _channelBindings,
            out var output,
            out _granted);
        if (status is SspiStatus.CompleteNeeded or SspiStatus.CompleteAndContinue)
        {
            var completion = SspiCalls.CompleteAuthToken(Context);
            status = completion != SspiStatus.Ok ? completion
                : status == SspiStatus.CompleteNeeded ? SspiStatus.Ok : SspiStatus.ContinueNeeded;
        }

        if (status is not (SspiStatus.Ok or SspiStatus.ContinueNeeded))
        {
            // The handle may be what failed, and then every login with it would: no status tells for certain.
            _account?.StopSharing();
        }

        switch (status)
        {
            case SspiStatus.ContinueNeeded:
                return new SecurityStep(output, false);
            case SspiStatus.Ok:
                ContextFlags.CheckGranted(_requirements, _granted, GetMechanism() == NtlmPackage);
                return new SecurityStep(output, true);
            case SspiStatus.NoCredentials:
                throw new SecurityContextException(
                    SecurityError.LogonDenied,
                    $"{(_isCurrentUser ? "the current user" : "the account")} has no credentials for this server (0x{status:X8})",
                    status);
            default:
                throw SspiStatus.StepFailed(status);
        }
    }

    protected override string GetMechanism() => _package switch
    {
        SecurityPackage.Ntlm => NtlmPackage,
        SecurityPackage.Kerberos => KerberosPackage,
        _ => SspiCalls.QueryNegotiationInfo(Context),
    };

    protected override SecuritySizes QuerySizes() => SspiCalls.QuerySizes(Context);

    /// <summary>The token may be of an older cipher, with another layout: Windows tells afterwards.</summary>
    protected override bool IsSealed(ReadOnlySpan<byte> token) => true;

    protected override bool WasEncrypted(uint quality) => quality != SspiCalls.NotEncrypted;

    protected override void CheckSequence(ReadOnlySpan<byte> token)
    {
        // Windows refuses what is out of order, as ISC_REQ_SEQUENCE_DETECT asks.
    }

    public override byte[] Sign(ReadOnlySpan<byte> data)
    {
        ThrowIfUnusable();
        var storage = new byte[checked(data.Length + Sizes.MaxSignature)];
        data.CopyTo(storage);
        var status = SspiCalls.MakeSignature(Context, storage, data.Length, out var tokenLength);
        return status == SspiStatus.Ok
            ? storage.AsSpan(data.Length, tokenLength).ToArray()
            : throw Break("MakeSignature", status);
    }

    public override void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
    {
        ThrowIfUnusable();
        CheckTokenLength(token);
        var status = SspiCalls.VerifySignature(Context, Join(data, token), data.Length);
        if (status != SspiStatus.Ok)
        {
            throw Refuse(status);
        }
    }

    public override byte[] Wrap(ReadOnlySpan<byte> data)
    {
        ThrowIfNotConfidential();

        // GSS_Wrap pads with some of the Kerberos ciphers, at the end of the message.
        var trailer = Sizes.SecurityTrailer;
        var storage = new byte[checked(trailer + data.Length + Sizes.BlockSize)];
        data.CopyTo(storage.AsSpan(trailer));
        var status = SspiCalls.Encrypt(
            Context,
            storage,
            [
                new(SspiCalls.TokenBuffer, trailer),
                new(SspiCalls.DataBuffer, data.Length),
                new(SspiCalls.PaddingBuffer, Sizes.BlockSize),
            ],
            out var tokenLength,
            out var paddingLength);
        if (status != SspiStatus.Ok)
        {
            CryptographicOperations.ZeroMemory(storage);
            throw Break("EncryptMessage", status);
        }

        return Join(storage.AsSpan(0, tokenLength), storage.AsSpan(trailer, data.Length + paddingLength));
    }

    protected override void DisposeCredentials()
    {
        _currentUser?.Dispose();
        _account?.Dispose();
    }
}
