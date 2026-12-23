using System.Buffers.Binary;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// What the client and the server contexts share: the life of the native context, and message protection once the
/// exchange is complete.
/// </summary>
internal abstract class SspiContext : ISecurityContext
{
    protected const string NtlmPackage = "NTLM";
    protected const string KerberosPackage = "Kerberos";
    protected const string NegotiatePackage = "Negotiate";

    /// <summary>An NTLM signature has only one size.</summary>
    private const int NtlmTokenLength = 16;

    /// <summary>The length of the header of a Kerberos token (RFC 4121 4.2.6).</summary>
    private const int KerberosHeaderLength = 16;

    private bool _failed;
    private int _busy;
    private volatile bool _disposed;
    private SecuritySizes _sizes;
    private ulong? _receivedSequence;
    private string? _packageName;

    protected SspiContext(SspiLibrary library) => Context = new SafeContextHandle(library);

    protected SafeContextHandle Context { get; }

    public bool IsComplete { get; private set; }

    public string PackageName
    {
        get
        {
            ThrowIfUnusable();
            return _packageName!;
        }
    }

    public string? ClientName
    {
        get
        {
            ThrowIfUnusable();
            return AuthenticatedClient;
        }
    }

    public bool? IsChannelBound
    {
        get
        {
            ThrowIfUnusable();
            return ChannelBound;
        }
    }

    public bool? IsSigningRequested
    {
        get
        {
            ThrowIfUnusable();
            return SigningRequested;
        }
    }

    public bool? IsEncryptionRequested
    {
        get
        {
            ThrowIfUnusable();
            return EncryptionRequested;
        }
    }

    public bool IsDelegated
    {
        get
        {
            ThrowIfUnusable();
            return HasDelegated;
        }
    }

    public SecuritySizes Sizes
    {
        get
        {
            ThrowIfUnusable();
            return _sizes;
        }
    }

    protected virtual string? AuthenticatedClient => null;

    protected virtual bool? ChannelBound => null;

    protected virtual bool? SigningRequested => null;

    protected virtual bool? EncryptionRequested => null;

    protected virtual bool HasDelegated => false;

    /// <summary>Whether <see cref="Seal"/> and <see cref="Wrap"/> are allowed, and what the peer's NTLM messages are.</summary>
    protected abstract bool IsConfidential { get; }

    /// <summary>Whether this is the side of the server.</summary>
    protected virtual bool IsServer => false;

    /// <summary>Whether a step may contact a KDC, which the native library does synchronously.</summary>
    protected abstract bool MayBlock { get; }

    /// <summary>
    /// Whether the steps run as the process when the caller impersonates another Windows user: everything that they need is in the
    /// options, and Windows may refuse that user what the native library asks for.
    /// </summary>
    protected virtual bool RunsAsProcess => true;

    protected bool IsNtlm => _packageName == NtlmPackage;

    public async ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (IsComplete)
        {
            throw new InvalidOperationException("the authentication is already complete");
        }

        // Any failure is final, and so is a cancellation: the native call may still be running then.
        if (Interlocked.Exchange(ref _busy, 1) != 0)
        {
            throw new InvalidOperationException("the security context has failed or is in use");
        }

        if (IsComplete)
        {
            // Another step has just ended.
            Volatile.Write(ref _busy, 0);
            throw new InvalidOperationException("the authentication is already complete");
        }

        _failed = true;
        SecurityStep step;
        try
        {
            await PrepareStepAsync(cancellationToken).ConfigureAwait(false);
            if (MayBlock)
            {
                step = await (RunsAsProcess
                    ? ProcessUser.RunAsync(() => StepApartAsync(token, cancellationToken))
                    : StepApartAsync(token, cancellationToken)).ConfigureAwait(false);
            }
            else
            {
                step = StepHere(token);
            }
        }
        catch
        {
            AbandonStep();
            throw;
        }

        ObjectDisposedException.ThrowIf(_disposed, this);
        if (step.IsComplete)
        {
            _packageName = GetMechanism();
            _sizes = QuerySizes();
            IsComplete = true;
        }

        _failed = false;
        Volatile.Write(ref _busy, 0);
        return step;
    }

    private SecurityStep StepHere(ReadOnlyMemory<byte> token)
    {
        using var process = RunsAsProcess ? ProcessUser.Enter() : default;
        return Step(token);
    }

    /// <summary>
    /// A step on a thread of its own: it blocks for as long as the KDC takes, and those of the pool may be few.
    /// </summary>
    private async Task<SecurityStep> StepApartAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        // The native call may outlive the caller's buffer when it is cancelled.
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
            // Nobody waits for it anymore: observed, so that nothing reports its failure.
            _ = step.ContinueWith(
                static abandoned => abandoned.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            throw;
        }
        catch (Exception exception) when (_disposed && exception is not ObjectDisposedException)
        {
            // Such as that of an exchange with the KDC, which disposing ends.
            throw new ObjectDisposedException("the security context was disposed during the authentication", exception);
        }
    }

    public byte[] GetSessionKey()
    {
        ThrowIfUnusable();
        return SspiCalls.QuerySessionKey(Context);
    }

    public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix)
    {
        ThrowIfNotConfidential();
        var clearLength = signedPrefix.Length + data.Length + signedSuffix.Length;
        var storage = new byte[checked(clearLength + _sizes.SecurityTrailer)];
        signedPrefix.CopyTo(storage);
        data.CopyTo(storage.AsSpan(signedPrefix.Length));
        signedSuffix.CopyTo(storage.AsSpan(signedPrefix.Length + data.Length));
        try
        {
            var tokenLength = Protect(
                storage,
                [
                    new(SspiCalls.SignedDataBuffer, signedPrefix.Length),
                    new(SspiCalls.DataBuffer, data.Length),
                    new(SspiCalls.SignedDataBuffer, signedSuffix.Length),
                    new(SspiCalls.TokenBuffer, _sizes.SecurityTrailer),
                ]);
            storage.AsSpan(signedPrefix.Length, data.Length).CopyTo(data);
            return storage.AsSpan(clearLength, tokenLength).ToArray();
        }
        catch
        {
            CryptographicOperations.ZeroMemory(storage);
            throw;
        }
    }

    public void Unseal(
        ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix, ReadOnlySpan<byte> token)
    {
        ThrowIfNotConfidential();
        var storage = Array.Empty<byte>();
        var succeeded = false;
        try
        {
            CheckTokenLength(token);
            if (!IsNtlm && !IsSealed(token))
            {
                throw Altered("the message is not encrypted");
            }

            storage = Join(token, signedPrefix, data, signedSuffix);
            var clear = Unprotect(
                storage,
                [
                    new(SspiCalls.TokenBuffer, token.Length),
                    new(SspiCalls.SignedDataBuffer, signedPrefix.Length),
                    new(SspiCalls.DataBuffer, data.Length),
                    new(SspiCalls.SignedDataBuffer, signedSuffix.Length),
                ],
                out var quality);
            if (!IsNtlm && !WasEncrypted(quality))
            {
                throw Altered("the message is not encrypted");
            }

            if (clear.Length != data.Length)
            {
                throw Altered("the message does not have the expected length");
            }

            CheckSequence(token);
            clear.CopyTo(data);
            succeeded = true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(storage);
            if (!succeeded)
            {
                _failed = true;
                data.Clear();
            }
        }
    }

    public virtual byte[] Sign(ReadOnlySpan<byte> data)
    {
        ThrowIfUnusable();
        if (!IsNtlm)
        {
            var sequenceNumber = TakeKerberosSequenceNumber(out var hasAcceptorSubkey);
            var key = SspiCalls.QuerySessionKey(Context);
            try
            {
                return KerberosSignature.Sign(key, sequenceNumber, data, IsServer, hasAcceptorSubkey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        var storage = new byte[checked(data.Length + NtlmTokenLength)];
        data.CopyTo(storage);

        // With nothing but signed-only data, NTLM's EncryptMessage is its MakeSignature.
        var tokenLength = Protect(
            storage,
            [new(SspiCalls.SignedDataBuffer, data.Length), new(SspiCalls.TokenBuffer, NtlmTokenLength)]);
        return storage.AsSpan(data.Length, tokenLength).ToArray();
    }

    public virtual void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
    {
        ThrowIfUnusable();
        if (!IsNtlm)
        {
            var key = SspiCalls.QuerySessionKey(Context);
            try
            {
                if (!KerberosSignature.Verify(key, data, token, IsServer))
                {
                    _failed = true;
                    throw Altered("the peer's message was altered");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }

            CheckSequence(token);
            return;
        }

        CheckTokenLength(token);
        _ = Unprotect(
            Join(token, data),
            [new(SspiCalls.TokenBuffer, token.Length), new(SspiCalls.SignedDataBuffer, data.Length)],
            out _);
    }

    public virtual byte[] Wrap(ReadOnlySpan<byte> data)
    {
        ThrowIfNotConfidential();
        var encrypted = data.ToArray();
        var token = Seal(default, encrypted, default);
        return Join(token, encrypted);
    }

    public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted)
    {
        ThrowIfUnusable();
        var storage = token.ToArray();
        try
        {
            if (!IsNtlm)
            {
                var sealedToken = IsSealed(token);
                var data = Unprotect(
                    storage,
                    [new(SspiCalls.StreamBuffer, storage.Length), new(SspiCalls.DataBuffer, 0)],
                    out var quality);
                encrypted = sealedToken && WasEncrypted(quality);
                CheckSequence(token);
                return data.ToArray();
            }

            // An NTLM signature does not tell whether the data after it is encrypted: that was negotiated.
            encrypted = IsConfidential;
            CheckTokenLength(token[..Math.Min(token.Length, NtlmTokenLength)]);
            var length = storage.Length - NtlmTokenLength;
            var clear = Unprotect(
                storage,
                [
                    new(SspiCalls.TokenBuffer, NtlmTokenLength),
                    new(encrypted ? SspiCalls.DataBuffer : SspiCalls.SignedDataBuffer, length),
                ],
                out _);
            return (encrypted ? clear : storage.AsSpan(NtlmTokenLength)).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(storage);
        }
    }

    public void Dispose()
    {
        _disposed = true;
        Context.Dispose();
        DisposeCredentials();
    }

    protected abstract void DisposeCredentials();

    /// <summary>What a step has to wait for before the native call.</summary>
    protected virtual ValueTask PrepareStepAsync(CancellationToken cancellationToken) => ValueTask.CompletedTask;

    /// <summary>
    /// Undoes <see cref="PrepareStepAsync"/> after a failure or a cancellation, unless <see cref="Step"/>, which may still be
    /// running, has taken it over.
    /// </summary>
    protected virtual void AbandonStep()
    {
    }

    /// <summary>One step of the exchange. It fails with an exception, never with a status.</summary>
    protected abstract SecurityStep Step(ReadOnlyMemory<byte> token);

    /// <summary>The mechanism of the completed exchange, <see cref="NtlmPackage"/> or <see cref="KerberosPackage"/>.</summary>
    protected abstract string GetMechanism();

    /// <summary>The sizes of the tokens. sspi-rs gives that of another Kerberos token than the one <see cref="Sign"/> makes.</summary>
    protected virtual SecuritySizes QuerySizes()
    {
        var sizes = SspiCalls.QuerySizes(Context);
        return IsNtlm ? sizes : sizes with { MaxSignature = KerberosSignature.TokenLength };
    }

    /// <summary>
    /// Whether this Kerberos token is for an encrypted message, before it is used. It tells its own layout, in the clear and
    /// authenticated.
    /// </summary>
    protected virtual bool IsSealed(ReadOnlySpan<byte> token) => IsSealedKerberosToken(token);

    /// <summary>Whether the library reports that the message it accepted was encrypted. sspi-rs does not tell.</summary>
    protected virtual bool WasEncrypted(uint quality) => true;

    /// <summary>Makes the context unusable, for a failure that a peer can cause.</summary>
    protected SecurityContextException Refuse(uint status)
    {
        _failed = true;
        return new SecurityContextException(
            SecurityError.MessageAltered, $"the peer's message was altered or is out of order (0x{status:X8})", status);
    }

    /// <summary>The same, for a call that should not fail.</summary>
    protected Exception Break(string call, uint status)
    {
        _failed = true;
        return SspiStatus.CallFailed(call, status);
    }

    private int Protect(Span<byte> storage, ReadOnlySpan<BufferPart> parts)
    {
        var status = SspiCalls.Encrypt(Context, storage, parts, out var tokenLength);
        if (status != SspiStatus.Ok)
        {
            throw Break("EncryptMessage", status);
        }

        return tokenLength;
    }

    private Span<byte> Unprotect(Span<byte> storage, ReadOnlySpan<BufferPart> parts, out uint quality)
    {
        var status = SspiCalls.Decrypt(Context, storage, parts, out var data, out quality);
        if (status != SspiStatus.Ok)
        {
            throw Refuse(status);
        }

        return storage[data];
    }

    protected void CheckTokenLength(ReadOnlySpan<byte> token)
    {
        // The package takes what follows the signature for data, so it must be given nothing more.
        if (IsNtlm && token.Length != NtlmTokenLength)
        {
            _failed = true;
            throw Altered("the message's signature does not have the expected length");
        }
    }

    /// <summary>
    /// Refuses a Kerberos message that was authentic but was replayed, dropped or moved, which the package lets through.
    /// It does not tell the peer's first number either, so that is taken from the first message.
    /// </summary>
    protected virtual void CheckSequence(ReadOnlySpan<byte> token)
    {
        if (IsNtlm)
        {
            return;
        }

        // At the same place in both kinds of tokens, and authenticated by both.
        var sequenceNumber = BinaryPrimitives.ReadUInt64BigEndian(token[8..]);
        if (_receivedSequence is { } previous && sequenceNumber != unchecked(previous + 1))
        {
            _failed = true;
            throw Altered("the peer's message is out of order");
        }

        _receivedSequence = sequenceNumber;
    }

    /// <summary>
    /// The number of the next message, from the package's own counter, which <see cref="Seal"/> shares. The only way to
    /// read it is to encrypt something, which also tells whose key it is.
    /// </summary>
    private ulong TakeKerberosSequenceNumber(out bool hasAcceptorSubkey)
    {
        var storage = new byte[_sizes.SecurityTrailer];
        var length = Protect(storage, [new(SspiCalls.DataBuffer, 0), new(SspiCalls.TokenBuffer, storage.Length)]);
        hasAcceptorSubkey = (storage[2] & 4) != 0;
        return BinaryPrimitives.ReadUInt64BigEndian(storage.AsSpan(0, length)[8..]);
    }

    /// <summary>Whether a Kerberos token is an RFC 4121 Wrap token (4.2.6.2) with its <c>Sealed</c> flag.</summary>
    private static bool IsSealedKerberosToken(ReadOnlySpan<byte> token) =>
        token.Length >= KerberosHeaderLength && token[0] == 5 && token[1] == 4 && (token[2] & 2) != 0;

    protected void ThrowIfUnusable()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_failed || !IsComplete)
        {
            throw new InvalidOperationException(
                IsComplete ? "the security context has failed" : "the authentication is not complete");
        }
    }

    protected void ThrowIfNotConfidential()
    {
        ThrowIfUnusable();
        if (!IsConfidential)
        {
            throw new InvalidOperationException("encryption was not asked for when the security context was created");
        }
    }

    private static SecurityContextException Altered(string message) => new(SecurityError.MessageAltered, message);

    protected static byte[] Join(
        ReadOnlySpan<byte> first,
        ReadOnlySpan<byte> second,
        ReadOnlySpan<byte> third = default,
        ReadOnlySpan<byte> fourth = default)
    {
        var joined = new byte[checked(first.Length + second.Length + third.Length + fourth.Length)];
        first.CopyTo(joined);
        second.CopyTo(joined.AsSpan(first.Length));
        third.CopyTo(joined.AsSpan(first.Length + second.Length));
        fourth.CopyTo(joined.AsSpan(first.Length + second.Length + third.Length));
        return joined;
    }
}
