using System.Runtime.Versioning;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// The client side as the current Windows user, with Windows' own packages: only they have the user's credentials. What
/// <see cref="SspiContext"/> makes up for in sspi-rs, they do themselves.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class CurrentUserContext : SspiContext
{
    private readonly SafeCredentialsHandle _credentials;
    private readonly SecurityPackage _package;
    private readonly string _targetName;
    private readonly byte[]? _channelBindings;
    private readonly uint _requirements;
    private bool _started;

    internal CurrentUserContext(ClientSecurityOptions options)
        : base(SspiLibrary.Windows)
    {
        if (options.KdcUrl is not null)
        {
            throw new NotSupportedException("Windows finds the KDC of the current user itself: do not give its URL");
        }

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
        _credentials = options.Package switch
        {
            SecurityPackage.Ntlm => SspiCalls.AcquireCurrentUser(NtlmPackage, null),
            SecurityPackage.Kerberos => SspiCalls.AcquireCurrentUser(KerberosPackage, null),
            SecurityPackage.Negotiate => SspiCalls.AcquireCurrentUser(NegotiatePackage, "kerberos,ntlm"),
            _ => throw new ArgumentOutOfRangeException(nameof(options), options.Package, "unknown security package"),
        };
    }

    protected override bool IsConfidential { get; }

    /// <summary>Windows decides what the user may do.</summary>
    protected override bool RunsAsProcess => false;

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
        var status = SspiCalls.Initialize(
            _credentials,
            Context,
            _targetName,
            _requirements,
            token.Span,
            _channelBindings,
            out var output,
            out var granted);
        if (status is SspiStatus.CompleteNeeded or SspiStatus.CompleteAndContinue)
        {
            var completion = SspiCalls.CompleteAuthToken(Context);
            status = completion != SspiStatus.Ok ? completion
                : status == SspiStatus.CompleteNeeded ? SspiStatus.Ok : SspiStatus.ContinueNeeded;
        }

        switch (status)
        {
            case SspiStatus.ContinueNeeded:
                return new SecurityStep(output, false);
            case SspiStatus.Ok:
                const uint protection = ContextFlags.Integrity | ContextFlags.Confidentiality;
                if ((_requirements & protection & ~granted) != 0)
                {
                    throw new SecurityContextException(
                        SecurityError.Other, "the server does not protect messages as asked");
                }

                return new SecurityStep(output, true);
            case SspiStatus.NoCredentials:
                throw new SecurityContextException(
                    SecurityError.LogonDenied,
                    $"the current user has no credentials for this server (0x{status:X8})",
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

    protected override void DisposeCredentials() => _credentials.Dispose();
}
