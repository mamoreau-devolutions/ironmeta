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

    private bool _failed;
    private bool _busy;
    private bool _disposed;
    private SecuritySizes _sizes;
    private string? _packageName;

    protected SafeContextHandle Context { get; } = new();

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

    /// <summary>Whether <see cref="Seal"/> and <see cref="Wrap"/> are allowed, and what the peer's NTLM messages are.</summary>
    protected abstract bool IsConfidential { get; }

    /// <summary>Whether a step may contact a KDC, which the native library does synchronously.</summary>
    protected abstract bool MayBlock { get; }

    private bool IsNtlm => _packageName == NtlmPackage;

    public async ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (_failed || _busy || IsComplete)
        {
            throw new InvalidOperationException(
                IsComplete ? "the authentication is already complete" : "the security context has failed or is in use");
        }

        // Any failure is final, and so is a cancellation: the native call may still be running then.
        _busy = true;
        _failed = true;
        SecurityStep step;
        if (MayBlock)
        {
            // The native call may outlive the caller's buffer when it is cancelled.
            var input = token.ToArray();
            step = await Task.Run(() => Step(input), CancellationToken.None)
                .WaitAsync(cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            step = Step(token);
        }

        ObjectDisposedException.ThrowIf(_disposed, this);
        if (step.IsComplete)
        {
            _packageName = GetMechanism();
            _sizes = SspiCalls.QuerySizes(Context);
            IsComplete = true;
        }

        _failed = false;
        _busy = false;
        return step;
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
            if (!IsNtlm && !IsSealedKerberosToken(token))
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
                ]);
            if (clear.Length != data.Length)
            {
                throw Altered("the message does not have the expected length");
            }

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

    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        ThrowIfUnusable();
        ThrowIfKerberosSignature();
        var storage = new byte[checked(data.Length + NtlmTokenLength)];
        data.CopyTo(storage);

        // With nothing but signed-only data, NTLM's EncryptMessage is its MakeSignature.
        var tokenLength = Protect(
            storage,
            [new(SspiCalls.SignedDataBuffer, data.Length), new(SspiCalls.TokenBuffer, NtlmTokenLength)]);
        return storage.AsSpan(data.Length, tokenLength).ToArray();
    }

    public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
    {
        ThrowIfUnusable();
        ThrowIfKerberosSignature();
        CheckTokenLength(token);
        _ = Unprotect(
            Join(token, data),
            [new(SspiCalls.TokenBuffer, token.Length), new(SspiCalls.SignedDataBuffer, data.Length)]);
    }

    public byte[] Wrap(ReadOnlySpan<byte> data)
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
                // The token tells its own layout, in the clear and authenticated.
                encrypted = IsSealedKerberosToken(token);
                return Unprotect(
                    storage, [new(SspiCalls.StreamBuffer, storage.Length), new(SspiCalls.DataBuffer, 0)]).ToArray();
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
                ]);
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

    /// <summary>One step of the exchange. It fails with an exception, never with a status.</summary>
    protected abstract SecurityStep Step(ReadOnlyMemory<byte> token);

    /// <summary>The mechanism of the completed exchange, <see cref="NtlmPackage"/> or <see cref="KerberosPackage"/>.</summary>
    protected abstract string GetMechanism();

    private int Protect(Span<byte> storage, ReadOnlySpan<BufferPart> parts)
    {
        var status = SspiCalls.Encrypt(Context, storage, parts, out var tokenLength);
        if (status != SspiStatus.Ok)
        {
            _failed = true;
            throw SspiStatus.CallFailed("EncryptMessage", status);
        }

        return tokenLength;
    }

    private Span<byte> Unprotect(Span<byte> storage, ReadOnlySpan<BufferPart> parts)
    {
        var status = SspiCalls.Decrypt(Context, storage, parts, out var data);
        if (status != SspiStatus.Ok)
        {
            _failed = true;
            throw new SecurityContextException(
                SecurityError.MessageAltered, $"the peer's message was altered or is out of order (0x{status:X8})", status);
        }

        return storage[data];
    }

    private void CheckTokenLength(ReadOnlySpan<byte> token)
    {
        // The package takes what follows the signature for data, so it must be given nothing more.
        if (IsNtlm && token.Length != NtlmTokenLength)
        {
            _failed = true;
            throw Altered("the message's signature does not have the expected length");
        }
    }

    /// <summary>Whether a Kerberos token is an RFC 4121 Wrap token (4.2.6.2) with its <c>Sealed</c> flag.</summary>
    private static bool IsSealedKerberosToken(ReadOnlySpan<byte> token) =>
        token.Length > 2 && token[0] == 5 && token[1] == 4 && (token[2] & 2) != 0;

    private void ThrowIfUnusable()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_failed || !IsComplete)
        {
            throw new InvalidOperationException(
                IsComplete ? "the security context has failed" : "the authentication is not complete");
        }
    }

    private void ThrowIfNotConfidential()
    {
        ThrowIfUnusable();
        if (!IsConfidential)
        {
            throw new InvalidOperationException("encryption was not asked for when the security context was created");
        }
    }

    private void ThrowIfKerberosSignature()
    {
        if (!IsNtlm)
        {
            throw new NotSupportedException("Kerberos signatures without encryption are not supported yet");
        }
    }

    private static SecurityContextException Altered(string message) => new(SecurityError.MessageAltered, message);

    private static byte[] Join(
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
