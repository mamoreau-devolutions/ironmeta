using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Proxy;

/// <summary>How a proxy that terminates the sessions of its clients presents itself to them.</summary>
public sealed record InboundOptions
{
    /// <summary>
    /// Creates the security contexts that accept clients; <c>SspiSecurityContextFactory.Instance</c>, for one.
    /// </summary>
    public required ISecurityContextFactory SecurityContextFactory { get; init; }

    /// <summary>
    /// The accounts of the proxy, which clients authenticate with; not those of the server. One with a domain also logs
    /// in without it.
    /// </summary>
    public required IReadOnlyList<NetworkCredential> Accounts { get; init; }

    /// <summary>The dialects offered; the proxy selects the highest one the client also offers.</summary>
    public IReadOnlyList<Dialect> Dialects { get; init; } = Pdu.Dialects.All;

    public Guid ServerGuid { get; init; } = Guid.NewGuid();

    /// <summary>The ciphers in order of preference (3.x).</summary>
    public IReadOnlyList<Cipher> Ciphers { get; init; } = Crypto.Ciphers.Preference;

    /// <summary>The signing algorithms in order of preference (3.1.1).</summary>
    public IReadOnlyList<SigningAlgorithm> SigningAlgorithms { get; init; } =
        [SigningAlgorithm.AesGmac, SigningAlgorithm.AesCmac];

    public bool RequireSigning { get; init; } = true;

    /// <summary>
    /// Asks clients to encrypt every message of their sessions; those that cannot (before 3.0) are refused.
    /// </summary>
    public bool EncryptSessions { get; init; }

    /// <summary>
    /// The largest read, write and transaction offered (2.1 and later), at most what the session to the server takes.
    /// </summary>
    public int MaxIOSize { get; init; } = 1024 * 1024;
}
