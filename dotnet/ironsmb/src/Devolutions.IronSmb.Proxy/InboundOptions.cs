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
    /// in without it. Windows' own client always sends a domain, so its account needs one.
    /// </summary>
    public required IReadOnlyList<NetworkCredential> Accounts { get; init; }

    /// <summary>
    /// The service that Kerberos clients ask for, <c>cifs/proxy.example.com</c>, and its account; null to accept NTLM
    /// only. The name is the one by which clients reach the proxy.
    /// </summary>
    /// <remarks>
    /// A ticket is not enough: the client must also be one of <see cref="Accounts"/>, whose password Kerberos does not
    /// check. The domain of the account is the realm of the client, or <see cref="NetBiosDomainName"/> for clients of
    /// this service's realm. An account without a domain accepts this service's realm only: the user of that name in a
    /// trusted realm is someone else, who must not get the session to the server.
    /// </remarks>
    public KerberosServiceKey? KerberosKey { get; init; }

    /// <summary>
    /// The names of this proxy that an NTLM client gets, before it has authenticated; each null to send an empty one.
    /// </summary>
    public string? NetBiosDomainName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? NetBiosComputerName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? DnsDomainName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? DnsComputerName { get; init; }

    internal ServerSecurityOptions Security => new()
    {
        Accounts = Accounts,
        KerberosKey = KerberosKey,
        NetBiosDomainName = NetBiosDomainName,
        NetBiosComputerName = NetBiosComputerName,
        DnsDomainName = DnsDomainName,
        DnsComputerName = DnsComputerName,
    };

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

    /// <summary>
    /// How long a client may take to log in, 45 seconds by default as on Windows: a connection on which nobody has by
    /// then is closed ([MS-SMB2] 3.3.6.3). <see cref="Timeout.InfiniteTimeSpan"/> for no limit.
    /// </summary>
    public TimeSpan LoginTimeout { get; init; } = TimeSpan.FromSeconds(45);

    /// <summary>The clock of <see cref="LoginTimeout"/>.</summary>
    internal TimeProvider Time { get; init; } = TimeProvider.System;
}
