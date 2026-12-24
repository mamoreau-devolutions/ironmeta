namespace Devolutions.IronMeta.Security;

/// <summary>What one authentication step produced.</summary>
/// <param name="Token">The token to send to the peer; empty when there is none.</param>
/// <param name="IsComplete">Whether this side is done. A token may still have to be sent.</param>
public readonly record struct SecurityStep(ReadOnlyMemory<byte> Token, bool IsComplete);

/// <summary>
/// One authentication exchange, as a client or as a server, and the message protection it establishes. Protocol
/// libraries depend on this interface only, so tests can use a scripted implementation. Not thread-safe.
/// </summary>
/// <remarks>
/// <para>
/// The context numbers the messages itself, in each direction: protect them in the order they are sent, and check them in
/// the order they are received.
/// </para>
/// <para>
/// Everything the peer can cause fails with <see cref="SecurityContextException"/>. Once a step or a check has failed,
/// the context is of no more use: close the connection.
/// </para>
/// </remarks>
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

    /// <summary>
    /// On the server side, the authenticated client as it named itself to NTLM (<c>DOMAIN\user</c>, a UPN or <c>user</c>), or as
    /// its Kerberos ticket names it (<c>user@REALM</c>). <see cref="ClientAccounts"/> compares it with the accounts of a server.
    /// </summary>
    /// <remarks>
    /// Do not authorize a client of Active Directory on this name, which is for display: authorize on the SID of
    /// <see cref="GetClientIdentity"/>. A domain controller also finds an account by its <c>userPrincipalName</c>, which those who
    /// manage the account choose, and the ticket can have that name. <see cref="KerberosIdentity.TicketName"/> tells which name it is.
    /// </remarks>
    string? ClientName { get; }

    /// <summary>
    /// On the server side, whether the client bound its authentication to the channel; null when that is not known.
    /// A binding to another channel always fails the exchange when the server knows its own.
    /// </summary>
    bool? IsChannelBound { get; }

    /// <summary>
    /// On the server side, whether the client asked for signing: LDAP protects the messages after a GSS-SPNEGO bind only if
    /// it asked for this or for <see cref="IsEncryptionRequested"/>. Null when that is not known.
    /// </summary>
    /// <remarks>
    /// A client may leave its NTLM messages open to changes on the way, so this is no proof of what it wanted. A server that
    /// requires protection refuses a client that did not ask for it.
    /// </remarks>
    bool? IsSigningRequested => null;

    /// <summary>The same as <see cref="IsSigningRequested"/>, for encryption.</summary>
    bool? IsEncryptionRequested => null;

    /// <summary>
    /// On the client side, whether the server got what it needs to log in elsewhere as the user, which
    /// <see cref="ClientSecurityOptions.Delegate"/> asks for and the domain decides. False where that cannot be asked for.
    /// </summary>
    bool IsDelegated => false;

    /// <summary>
    /// On the server side, the SIDs of the client's account and of its groups, from the ticket of a Kerberos client.
    /// </summary>
    /// <returns>Null if the ticket has none, as those of some KDCs that are not Active Directory.</returns>
    /// <exception cref="SecurityContextException">
    /// What the ticket has of it failed a check. Do not go on as if there were none. The other members do not tell: a server that
    /// uses <see cref="ClientName"/> only is not concerned.
    /// </exception>
    /// <exception cref="NotSupportedException">The client used NTLM, which does not tell its groups, or this is a client.</exception>
    KerberosIdentity? GetClientIdentity() =>
        throw new NotSupportedException("only the server of a Kerberos client knows the client's groups");

    /// <summary>The session key, from which SMB derives its own keys.</summary>
    byte[] GetSessionKey();

    /// <summary>The size of the signature or encryption token, to lay out messages before protecting them.</summary>
    SecuritySizes Sizes { get; }

    /// <summary>
    /// Encrypts <paramref name="data"/> in place and returns the token. <paramref name="signedPrefix"/> and
    /// <paramref name="signedSuffix"/> are authenticated but left in clear (the headers of an RPC PDU). With
    /// Kerberos, Windows takes a suffix from this library only in the DCE style, after whole blocks of 16 bytes, as in RPC.
    /// </summary>
    byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix);

    /// <summary>
    /// Checks <paramref name="token"/> and decrypts <paramref name="data"/> in place. Throws, with
    /// <paramref name="data"/> cleared, when anything was altered or was not encrypted.
    /// </summary>
    void Unseal(
        ReadOnlySpan<byte> signedPrefix,
        Span<byte> data,
        ReadOnlySpan<byte> signedSuffix,
        ReadOnlySpan<byte> token);

    /// <summary>
    /// Signs <paramref name="data"/> without encrypting it: the NTLM signature, or the Kerberos MIC token
    /// (<c>GSS_GetMIC</c>). To sign several segments, pass them as one contiguous buffer.
    /// </summary>
    byte[] Sign(ReadOnlySpan<byte> data);

    /// <summary>Checks the signature of <paramref name="data"/>; throws when either was altered.</summary>
    void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token);

    /// <summary>Encrypts <paramref name="data"/> into one token (<c>GSS_Wrap</c>), as in a SASL buffer.</summary>
    byte[] Wrap(ReadOnlySpan<byte> data);

    /// <summary>
    /// Checks a token of the peer's <see cref="Wrap"/> and returns its data. The peer may have only signed it:
    /// <paramref name="encrypted"/> tells, and the caller refuses that where it expects confidentiality.
    /// </summary>
    byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted);
}

/// <summary>Sizes of the protection tokens of a <see cref="ISecurityContext"/>.</summary>
/// <param name="MaxSignature">The size of the token of <see cref="ISecurityContext.Sign"/>.</param>
/// <param name="SecurityTrailer">The size of the token of <see cref="ISecurityContext.Seal"/>.</param>
/// <param name="BlockSize">The block size the encrypted data must be padded to; 0 or 1 for none.</param>
public readonly record struct SecuritySizes(int MaxSignature, int SecurityTrailer, int BlockSize);
