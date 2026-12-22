namespace Devolutions.IronMeta.Security;

/// <summary>What one authentication step produced.</summary>
/// <param name="Token">The token to send to the peer; empty when there is none.</param>
/// <param name="IsComplete">Whether this side is done. A token may still have to be sent.</param>
public readonly record struct SecurityStep(ReadOnlyMemory<byte> Token, bool IsComplete);

/// <summary>
/// One authentication exchange, as a client or as a server, and the message protection it establishes. Protocol
/// libraries depend on this interface only, so tests can use a scripted implementation. Not thread-safe.
/// </summary>
public interface ISecurityContext : IDisposable
{
    /// <summary>Whether the exchange is complete, which every member below <see cref="StepAsync"/> requires.</summary>
    bool IsComplete { get; }

    /// <summary>
    /// Processes the peer's token (empty for a client's first step) and produces the next one. Kerberos may contact the
    /// KDC here, or the configured KDC proxy.
    /// </summary>
    ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default);

    /// <summary>The mechanism in use, "NTLM" or "Kerberos", also when it was negotiated.</summary>
    string PackageName { get; }

    /// <summary>The authenticated client (<c>DOMAIN\user</c> or a UPN), on the server side.</summary>
    string? ClientName { get; }

    /// <summary>The session key, from which SMB derives its own keys.</summary>
    byte[] GetSessionKey();

    /// <summary>The size of the signature or encryption token, to lay out messages before protecting them.</summary>
    SecuritySizes Sizes { get; }

    /// <summary>
    /// Encrypts <paramref name="data"/> in place and returns the token. <paramref name="signedPrefix"/> and
    /// <paramref name="signedSuffix"/> are authenticated but left in clear (the headers of an RPC PDU).
    /// </summary>
    byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix, uint sequence);

    /// <summary>Checks <paramref name="token"/> and decrypts <paramref name="data"/> in place; throws when it was altered.</summary>
    void Unseal(
        ReadOnlySpan<byte> signedPrefix,
        Span<byte> data,
        ReadOnlySpan<byte> signedSuffix,
        ReadOnlySpan<byte> token,
        uint sequence);

    /// <summary>Signs <paramref name="data"/> without encrypting it.</summary>
    byte[] Sign(ReadOnlySpan<byte> data, uint sequence);

    /// <summary>Checks the signature of <paramref name="data"/>; throws when it was altered.</summary>
    void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token, uint sequence);
}

/// <summary>Sizes of the protection tokens of a <see cref="ISecurityContext"/>.</summary>
/// <param name="MaxSignature">The largest token of <see cref="ISecurityContext.Sign"/>.</param>
/// <param name="SecurityTrailer">The largest token of <see cref="ISecurityContext.Seal"/>.</param>
/// <param name="BlockSize">The block size the encrypted data must be padded to; 0 or 1 for none.</param>
public readonly record struct SecuritySizes(int MaxSignature, int SecurityTrailer, int BlockSize);
