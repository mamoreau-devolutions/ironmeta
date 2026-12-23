using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Ntlm;

/// <summary>What the two sides of NTLM share: message protection, once the exchange has given a session key.</summary>
internal abstract class NtlmMechanism : Mechanism
{
    internal override string PackageName => "NTLM";

    internal override SecuritySizes Sizes => new(NtlmProtection.SignatureLength, NtlmProtection.SignatureLength, 0);

    /// <summary>Set by the last step.</summary>
    private protected NtlmProtection? Protection { get; set; }

    private NtlmProtection Established =>
        Protection ?? throw new InvalidOperationException("the authentication is not complete");

    internal sealed override ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken) =>
        new(Step(token));

    /// <summary>NTLM needs no one but the peer.</summary>
    internal abstract SecurityStep Step(ReadOnlyMemory<byte> token);

    internal override byte[] GetSessionKey() => Established.GetSessionKey();

    internal override byte[] Seal(ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix) =>
        Established.Seal(prefix, data, suffix);

    internal override void Unseal(
        ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> token) =>
        Established.Unseal(prefix, data, suffix, token);

    internal override byte[] Sign(ReadOnlySpan<byte> data) => Established.Sign(data);

    internal override void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) =>
        Established.VerifySignature(data, token);

    internal override byte[] Wrap(ReadOnlySpan<byte> data)
    {
        var wrapped = new byte[checked(NtlmProtection.SignatureLength + data.Length)];
        var encrypted = wrapped.AsSpan(NtlmProtection.SignatureLength);
        data.CopyTo(encrypted);
        Seal(default, encrypted, default).CopyTo(wrapped, 0);
        return wrapped;
    }

    internal override byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted)
    {
        // A signature does not tell whether the data after it is encrypted: that was negotiated.
        encrypted = IsConfidential;
        var signature = token[..Math.Min(token.Length, NtlmProtection.SignatureLength)];
        var data = token[signature.Length..].ToArray();
        if (!encrypted)
        {
            VerifySignature(data, signature);
            return data;
        }

        try
        {
            Unseal(default, data, default, signature);
            return data;
        }
        catch
        {
            // Not authentic, but perhaps in part what the peer wrote.
            data.AsSpan().Clear();
            throw;
        }
    }

    internal override byte[] SignMechanismList(ReadOnlySpan<byte> list) => Established.SignMechanismList(list);

    internal override void VerifyMechanismList(ReadOnlySpan<byte> list, ReadOnlySpan<byte> signature) =>
        Established.VerifyMechanismList(list, signature);

    public override void Dispose() => Protection?.Dispose();
}
