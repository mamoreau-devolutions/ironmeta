using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Windows;

/// <summary>
/// The client side with Windows' own packages, as the current user, whose credentials only they have, or with an
/// account. They do SPNEGO, find the KDC and check the order of the messages themselves.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsClient : Mechanism
{
    private const string NtlmPackage = "NTLM";
    private const string KerberosPackage = "Kerberos";
    private const int NtlmTokenLength = 16;

    // What InitializeSecurityContext is asked for (ISC_REQ_), and tells it gave.
    private const uint Delegate = 0x1;
    private const uint MutualAuthentication = 0x2;
    private const uint ReplayDetection = 0x4;
    private const uint SequenceDetection = 0x8;
    private const uint Confidentiality = 0x10;
    private const uint AllocateMemory = 0x100;
    private const uint DceStyle = 0x200;
    private const uint Integrity = 0x10000;

    /// <summary>Not to negotiate signatures that nobody asked for: a server may refuse them under TLS.</summary>
    private const uint NoIntegrity = 0x800000;

    /// <summary>The credentials of the current user; null for an account.</summary>
    private readonly SafeCredentialsHandle? _currentUser;

    /// <summary>Null for the current user.</summary>
    private readonly WindowsAccount? _account;

    private readonly SafeContextHandle _context;
    private readonly SecurityPackage _package;
    private readonly string _targetName;
    private readonly byte[]? _channelBindings;
    private readonly uint _requirements;
    private string _packageName = string.Empty;
    private SecuritySizes _sizes;

    /// <summary>The current user is the one of the calling thread, whoever calls the steps.</summary>
    internal WindowsClient(ClientSecurityOptions options)
    {
        _package = options.Package;
        _targetName = options.TargetName;
        _channelBindings = EncodeBindings(options.ChannelBinding);
        IsConfidential = options.Encrypt;
        _requirements = AllocateMemory | MutualAuthentication
            | (options.Delegate ? Delegate : 0)
            | (options.DceStyle ? DceStyle : 0)
            | (options.Encrypt ? Confidentiality : 0)
            | (options.Sign || options.Encrypt ? Integrity | ReplayDetection | SequenceDetection : NoIntegrity);

        // Without the list, SPNEGO would also try PKU2U and others, for the users of Entra ID.
        var (package, packageList) = options.Package switch
        {
            SecurityPackage.Ntlm => (NtlmPackage, null),
            SecurityPackage.Kerberos => (KerberosPackage, null),
            SecurityPackage.Negotiate => ("Negotiate", "kerberos,ntlm"),
            _ => throw new ArgumentOutOfRangeException(nameof(options), options.Package, "unknown security package"),
        };
        _context = new SafeContextHandle();
        if (options.UseCurrentUser)
        {
            _currentUser = SecurityPackages.AcquireCurrentUser(package, packageList);
        }
        else
        {
            _account = new WindowsAccount(package, packageList, options.Credential!);
        }
    }

    /// <summary>Windows asks the KDC in its call, and an account may wait for other contexts that ask one.</summary>
    internal override bool MayWait => _account is not null || _package != SecurityPackage.Ntlm;

    /// <summary>
    /// Windows decides what the current user may do. An account does not depend on whom the thread impersonates.
    /// </summary>
    internal override bool RunsAsProcess => _account is not null;

    internal override string PackageName => _packageName;

    internal override SecuritySizes Sizes => _sizes;

    internal override bool IsConfidential { get; }

    private bool IsNtlm => _packageName == NtlmPackage;

    internal override async ValueTask<SecurityStep> StepAsync(
        ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        if (!MayWait)
        {
            return Step(token);
        }

        // On a thread of its own, as it blocks for as long as the KDC takes. When it is cancelled the call goes on,
        // without the caller's buffer.
        var input = token.ToArray();
        var step = Task.Factory.StartNew(
            () => Step(input),
            CancellationToken.None,
            TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach,
            TaskScheduler.Default);
        try
        {
            return await step.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Observed, so that nothing reports the failure of what nobody waits for anymore.
            _ = step.ContinueWith(
                static abandoned => abandoned.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            throw;
        }
    }

    internal override byte[] GetSessionKey() => SecurityPackages.QuerySessionKey(_context);

    internal override byte[] Seal(ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix)
    {
        var clearLength = checked(prefix.Length + data.Length + suffix.Length);
        var storage = new byte[checked(clearLength + _sizes.SecurityTrailer)];
        prefix.CopyTo(storage);
        data.CopyTo(storage.AsSpan(prefix.Length));
        suffix.CopyTo(storage.AsSpan(prefix.Length + data.Length));
        var status = SecurityPackages.Encrypt(
            _context,
            storage,
            [
                new(SecurityPackages.SignedDataBuffer, prefix.Length),
                new(SecurityPackages.DataBuffer, data.Length),
                new(SecurityPackages.SignedDataBuffer, suffix.Length),
                new(SecurityPackages.TokenBuffer, _sizes.SecurityTrailer),
            ],
            out var tokenLength,
            out _);
        if (status != WindowsStatus.Ok)
        {
            CryptographicOperations.ZeroMemory(storage);
            throw WindowsStatus.CallFailed("EncryptMessage", status);
        }

        storage.AsSpan(prefix.Length, data.Length).CopyTo(data);
        return storage.AsSpan(clearLength, tokenLength).ToArray();
    }

    internal override void Unseal(
        ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> token)
    {
        CheckTokenLength(token);
        byte[] storage = [.. token, .. prefix, .. data, .. suffix];
        try
        {
            var clear = Decrypt(
                storage,
                [
                    new(SecurityPackages.TokenBuffer, token.Length),
                    new(SecurityPackages.SignedDataBuffer, prefix.Length),
                    new(SecurityPackages.DataBuffer, data.Length),
                    new(SecurityPackages.SignedDataBuffer, suffix.Length),
                ],
                out var isEncrypted);
            if (!isEncrypted)
            {
                throw SspiError.MessageAltered("the message is not encrypted");
            }

            if (clear.Length != data.Length)
            {
                throw SspiError.MessageAltered("the message does not have the expected length");
            }

            clear.CopyTo(data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(storage);
        }
    }

    internal override byte[] Sign(ReadOnlySpan<byte> data)
    {
        var storage = new byte[checked(data.Length + _sizes.MaxSignature)];
        data.CopyTo(storage);
        var status = SecurityPackages.MakeSignature(_context, storage, data.Length, out var tokenLength);
        return status == WindowsStatus.Ok
            ? storage.AsSpan(data.Length, tokenLength).ToArray()
            : throw WindowsStatus.CallFailed("MakeSignature", status);
    }

    internal override void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
    {
        CheckTokenLength(token);
        byte[] storage = [.. data, .. token];
        var status = SecurityPackages.VerifySignature(_context, storage, data.Length);
        if (status != WindowsStatus.Ok)
        {
            throw WindowsStatus.Refused(status);
        }
    }

    internal override byte[] Wrap(ReadOnlySpan<byte> data)
    {
        // GSS_Wrap pads with some of the Kerberos ciphers, at the end of the message.
        var trailer = _sizes.SecurityTrailer;
        var storage = new byte[checked(trailer + data.Length + _sizes.BlockSize)];
        data.CopyTo(storage.AsSpan(trailer));
        var status = SecurityPackages.Encrypt(
            _context,
            storage,
            [
                new(SecurityPackages.TokenBuffer, trailer),
                new(SecurityPackages.DataBuffer, data.Length),
                new(SecurityPackages.PaddingBuffer, _sizes.BlockSize),
            ],
            out var tokenLength,
            out var paddingLength);
        if (status != WindowsStatus.Ok)
        {
            CryptographicOperations.ZeroMemory(storage);
            throw WindowsStatus.CallFailed("EncryptMessage", status);
        }

        return [.. storage.AsSpan(0, tokenLength), .. storage.AsSpan(trailer, data.Length + paddingLength)];
    }

    internal override byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted)
    {
        var storage = token.ToArray();
        try
        {
            if (!IsNtlm)
            {
                return Decrypt(
                    storage,
                    [new(SecurityPackages.StreamBuffer, storage.Length), new(SecurityPackages.DataBuffer, 0)],
                    out encrypted).ToArray();
            }

            // An NTLM signature does not tell whether the data after it is encrypted: that was negotiated.
            encrypted = IsConfidential;
            CheckTokenLength(token[..Math.Min(token.Length, NtlmTokenLength)]);
            var length = storage.Length - NtlmTokenLength;
            var type = encrypted ? SecurityPackages.DataBuffer : SecurityPackages.SignedDataBuffer;
            var clear = Decrypt(storage, [new(SecurityPackages.TokenBuffer, NtlmTokenLength), new(type, length)], out _);
            return (encrypted ? clear : storage.AsSpan(NtlmTokenLength)).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(storage);
        }
    }

    internal override byte[] SignMechanismList(ReadOnlySpan<byte> list) => throw new NotSupportedException();

    internal override void VerifyMechanismList(ReadOnlySpan<byte> list, ReadOnlySpan<byte> signature) =>
        throw new NotSupportedException();

    public override void Dispose()
    {
        _context.Dispose();
        _currentUser?.Dispose();
        _account?.Dispose();
    }

    private SecurityStep Step(ReadOnlyMemory<byte> token)
    {
        if (_account is null || !token.IsEmpty)
        {
            return CallWindows(token.Span);
        }

        // Kerberos alone has no need to be kept away from acquisitions.
        _account.Acquire();
        return _package == SecurityPackage.Kerberos
            ? CallWindows(default)
            : _account.TakeFirstStep(() => CallWindows(default));
    }

    private SecurityStep CallWindows(ReadOnlySpan<byte> token)
    {
        var status = SecurityPackages.Initialize(
            _currentUser ?? _account!.Credentials,
            _context,
            _targetName,
            _requirements,
            token,
            _channelBindings,
            out var output,
            out var granted);
        if (status is WindowsStatus.CompleteNeeded or WindowsStatus.CompleteAndContinue)
        {
            var completion = SecurityPackages.CompleteAuthToken(_context);
            status = completion != WindowsStatus.Ok ? completion
                : status == WindowsStatus.CompleteNeeded ? WindowsStatus.Ok : WindowsStatus.ContinueNeeded;
        }

        if (status == WindowsStatus.ContinueNeeded)
        {
            return new SecurityStep(output, false);
        }

        if (status != WindowsStatus.Ok)
        {
            throw WindowsStatus.StepFailed(status);
        }

        if ((_requirements & (Integrity | Confidentiality) & ~granted) != 0)
        {
            throw new SecurityContextException(SecurityError.Other, "the server does not protect messages as asked");
        }

        _packageName = _package switch
        {
            SecurityPackage.Ntlm => NtlmPackage,
            SecurityPackage.Kerberos => KerberosPackage,
            _ => SecurityPackages.QueryNegotiatedPackage(_context),
        };
        _sizes = SecurityPackages.QuerySizes(_context);
        return new SecurityStep(output, true);
    }

    private Span<byte> Decrypt(Span<byte> storage, ReadOnlySpan<BufferPart> parts, out bool isEncrypted)
    {
        var status = SecurityPackages.Decrypt(_context, storage, parts, out var data, out var quality);
        isEncrypted = IsNtlm || quality != SecurityPackages.NotEncrypted;
        return status == WindowsStatus.Ok ? storage[data] : throw WindowsStatus.Refused(status);
    }

    /// <summary>NTLM takes what follows the signature for data, so it must be given nothing more.</summary>
    private void CheckTokenLength(ReadOnlySpan<byte> token)
    {
        if (IsNtlm && token.Length != NtlmTokenLength)
        {
            throw SspiError.MessageAltered("the message's signature does not have the expected length");
        }
    }

    /// <summary>
    /// The <c>SEC_CHANNEL_BINDINGS</c> of the application data: no addresses, then its length and offset.
    /// </summary>
    private static byte[]? EncodeBindings(byte[]? applicationData)
    {
        const int headerLength = 32;
        if (applicationData is null)
        {
            return null;
        }

        if (applicationData.Length == 0)
        {
            throw new ArgumentException("the channel binding is empty", nameof(applicationData));
        }

        var encoded = new byte[headerLength + applicationData.Length];
        BinaryPrimitives.WriteInt32LittleEndian(encoded.AsSpan(24), applicationData.Length);
        BinaryPrimitives.WriteInt32LittleEndian(encoded.AsSpan(28), headerLength);
        applicationData.CopyTo(encoded, headerLength);
        return encoded;
    }
}
