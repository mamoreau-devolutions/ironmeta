using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi;

/// <summary>
/// One side of an authentication exchange. <see cref="ManagedSecurityContext"/> keeps the rules of its use: no step
/// follows a failed or a last one, and messages are protected only after the last.
/// </summary>
internal abstract class SecurityExchange : IDisposable
{
    /// <summary>The mechanism in use, which protects the messages.</summary>
    internal abstract Mechanism Active { get; }

    /// <summary>Whether a step may have to wait for others than the peer, such as a KDC.</summary>
    internal virtual bool MayWait => false;

    /// <summary>
    /// Whether the steps run as the process when the caller impersonates another Windows user, whom Windows may refuse
    /// the files of its cryptography.
    /// </summary>
    internal virtual bool RunsAsProcess => true;

    /// <summary>
    /// Processes the peer's token. That of a client's first step is empty, and no other:
    /// <see cref="ManagedSecurityContext"/> checks it.
    /// </summary>
    internal abstract ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken);

    public abstract void Dispose();
}

/// <summary>An authentication mechanism, alone or chosen by SPNEGO.</summary>
internal abstract class Mechanism : SecurityExchange
{
    internal override Mechanism Active => this;

    internal abstract string PackageName { get; }

    internal abstract SecuritySizes Sizes { get; }

    /// <summary>Whether messages can be encrypted, and whether NTLM's are.</summary>
    internal abstract bool IsConfidential { get; }

    /// <inheritdoc cref="ISecurityContext.ClientName"/>
    internal virtual string? ClientName => null;

    /// <inheritdoc cref="ISecurityContext.IsChannelBound"/>
    internal virtual bool? IsChannelBound => null;

    /// <inheritdoc cref="ISecurityContext.IsSigningRequested"/>
    internal virtual bool? IsSigningRequested => null;

    /// <inheritdoc cref="ISecurityContext.IsEncryptionRequested"/>
    internal virtual bool? IsEncryptionRequested => null;

    /// <inheritdoc cref="ISecurityContext.IsDelegated"/>
    internal virtual bool IsDelegated => false;

    internal abstract byte[] GetSessionKey();

    /// <inheritdoc cref="ISecurityContext.Seal"/>
    internal abstract byte[] Seal(ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix);

    /// <summary>The same as <see cref="ISecurityContext.Unseal"/>, which clears the data after a failure.</summary>
    internal abstract void Unseal(
        ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> token);

    /// <inheritdoc cref="ISecurityContext.Sign"/>
    internal abstract byte[] Sign(ReadOnlySpan<byte> data);

    /// <inheritdoc cref="ISecurityContext.VerifySignature"/>
    internal abstract void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token);

    /// <inheritdoc cref="ISecurityContext.Wrap"/>
    internal abstract byte[] Wrap(ReadOnlySpan<byte> data);

    /// <inheritdoc cref="ISecurityContext.Unwrap"/>
    internal abstract byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted);

    /// <summary>Signs SPNEGO's list of mechanisms.</summary>
    internal abstract byte[] SignMechanismList(ReadOnlySpan<byte> list);

    /// <summary>Checks the peer's signature of SPNEGO's list of mechanisms.</summary>
    internal abstract void VerifyMechanismList(ReadOnlySpan<byte> list, ReadOnlySpan<byte> signature);
}
