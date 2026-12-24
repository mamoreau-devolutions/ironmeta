using System.Buffers.Binary;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security.Native;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// What the client and the server contexts share: the life of the native context, and message protection once the
/// exchange is complete.
/// </summary>
internal abstract class SspiContext : SecurityExchange
{
    /// <summary>An NTLM signature has only one size.</summary>
    private const int NtlmTokenLength = 16;

    protected SspiContext(SspiLibrary library) => Context = new SafeContextHandle(library);

    protected SafeContextHandle Context { get; }

    public override byte[] GetSessionKey()
    {
        ThrowIfUnusable();
        return SspiCalls.QuerySessionKey(Context);
    }

    public override byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix)
    {
        ThrowIfNotConfidential();
        var clearLength = signedPrefix.Length + data.Length + signedSuffix.Length;
        var storage = new byte[checked(clearLength + Sizes.SecurityTrailer)];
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
                    new(SspiCalls.TokenBuffer, Sizes.SecurityTrailer),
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

    public override void Unseal(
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
                Fail();
                data.Clear();
            }
        }
    }

    public override byte[] Sign(ReadOnlySpan<byte> data)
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

    public override void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
    {
        ThrowIfUnusable();
        if (!IsNtlm)
        {
            var key = SspiCalls.QuerySessionKey(Context);
            try
            {
                if (!KerberosSignature.Verify(key, data, token, IsServer))
                {
                    Fail();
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

    public override byte[] Wrap(ReadOnlySpan<byte> data)
    {
        ThrowIfNotConfidential();
        var encrypted = data.ToArray();
        var token = Seal(default, encrypted, default);
        return Join(token, encrypted);
    }

    public override byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted)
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

    protected override void DisposeLibrary()
    {
        Context.Dispose();
        DisposeCredentials();
    }

    protected abstract void DisposeCredentials();

    /// <summary>The sizes of the tokens. sspi-rs gives that of another Kerberos token than the one <see cref="Sign"/> makes.</summary>
    protected override SecuritySizes QuerySizes()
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
        Fail();
        return new SecurityContextException(
            SecurityError.MessageAltered, $"the peer's message was altered or is out of order (0x{status:X8})", status);
    }

    /// <summary>The same, for a call that should not fail.</summary>
    protected Exception Break(string call, uint status)
    {
        Fail();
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
            Fail();
            throw Altered("the message's signature does not have the expected length");
        }
    }

    /// <summary>
    /// The number of the next message, from the package's own counter, which <see cref="Seal"/> shares. The only way to
    /// read it is to encrypt something, which also tells whose key it is.
    /// </summary>
    private ulong TakeKerberosSequenceNumber(out bool hasAcceptorSubkey)
    {
        var storage = new byte[Sizes.SecurityTrailer];
        var length = Protect(storage, [new(SspiCalls.DataBuffer, 0), new(SspiCalls.TokenBuffer, storage.Length)]);
        hasAcceptorSubkey = (storage[2] & 4) != 0;
        return BinaryPrimitives.ReadUInt64BigEndian(storage.AsSpan(0, length)[8..]);
    }
}
