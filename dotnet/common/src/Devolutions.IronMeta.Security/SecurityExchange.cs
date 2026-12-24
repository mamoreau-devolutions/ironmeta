using System.Buffers.Binary;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// The state of an exchange and of the messages after it, whichever library runs it: one step at a time, on a thread of its own
/// if it may block, and nothing more after a failure.
/// </summary>
internal abstract class SecurityExchange : ISecurityContext
{
    protected const string NtlmPackage = "NTLM";
    protected const string KerberosPackage = "Kerberos";
    protected const string NegotiatePackage = "Negotiate";

    /// <summary>The length of the header of a Kerberos token (RFC 4121 4.2.6).</summary>
    private const int KerberosHeaderLength = 16;

    private bool _failed;
    private int _busy;
    private volatile bool _disposed;
    private SecuritySizes _sizes;
    private ulong? _receivedSequence;
    private string? _packageName;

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

    protected virtual KerberosIdentity? ReadClientIdentity() =>
        throw new NotSupportedException("only the server of a Kerberos client knows the client's groups");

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

    public KerberosIdentity? GetClientIdentity()
    {
        ThrowIfUnusable();
        return ReadClientIdentity();
    }

    public abstract byte[] GetSessionKey();

    public abstract byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix);

    public abstract void Unseal(
        ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix, ReadOnlySpan<byte> token);

    public abstract byte[] Sign(ReadOnlySpan<byte> data);

    public abstract void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token);

    public abstract byte[] Wrap(ReadOnlySpan<byte> data);

    public abstract byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted);

    public void Dispose()
    {
        _disposed = true;
        DisposeLibrary();
    }

    /// <summary>Frees what the library holds, also while a step runs.</summary>
    protected abstract void DisposeLibrary();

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

    /// <summary>The sizes of the tokens, once the exchange is complete.</summary>
    protected abstract SecuritySizes QuerySizes();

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

    /// <summary>Whether a Kerberos token is an RFC 4121 Wrap token (4.2.6.2) with its <c>Sealed</c> flag.</summary>
    protected static bool IsSealedKerberosToken(ReadOnlySpan<byte> token) =>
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

    protected static SecurityContextException Altered(string message) => new(SecurityError.MessageAltered, message);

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

    /// <summary>The context is of no more use.</summary>
    protected void Fail() => _failed = true;
}
