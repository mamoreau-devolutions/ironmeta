using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb.Server;

/// <summary>How a server behaves, whom it accepts and what it shares.</summary>
public sealed record SmbServerOptions
{
    /// <summary>
    /// Creates the security contexts that accept clients; <c>SspiSecurityContextFactory.Instance</c>, for one.
    /// </summary>
    public required ISecurityContextFactory SecurityContextFactory { get; init; }

    /// <summary>The dialects the server accepts; it selects the highest one the client also offers.</summary>
    public IReadOnlyList<Dialect> Dialects { get; init; } = Pdu.Dialects.All;

    public Guid ServerGuid { get; init; } = Guid.NewGuid();

    /// <summary>Requires every session to sign (<c>SMB2_NEGOTIATE_SIGNING_REQUIRED</c>).</summary>
    public bool RequireSigning { get; init; }

    /// <summary>Encrypts every session (<c>SMB2_SESSION_FLAG_ENCRYPT_DATA</c>), for 3.x dialects.</summary>
    public bool EncryptSessions { get; init; }

    /// <summary>The ciphers in order of preference; none disables encryption.</summary>
    public IReadOnlyList<Cipher> Ciphers { get; init; } = Crypto.Ciphers.Preference;

    /// <summary>The signing algorithms in order of preference (3.1.1).</summary>
    public IReadOnlyList<SigningAlgorithm> SigningAlgorithms { get; init; } =
        [SigningAlgorithm.AesGmac, SigningAlgorithm.AesCmac, SigningAlgorithm.HmacSha256];

    /// <summary>Grants large MTU (requests of several credits) for 2.1 and later.</summary>
    public bool LargeMtu { get; init; } = true;

    /// <summary>
    /// The most credits a client may hold, one at least: with large MTU, each is worth 64 KiB of a read or a write.
    /// </summary>
    public uint MaxCredits { get; init; } = 512;

    /// <summary>The largest read, write and transaction, when large MTU is granted.</summary>
    public int MaxIOSize { get; init; } = 8 * 1024 * 1024;

    /// <summary>
    /// How long a session stays valid after it authenticates. Requests on an expired session fail with
    /// <c>STATUS_NETWORK_SESSION_EXPIRED</c> until the client reauthenticates ([MS-SMB2] 3.3.5.2.9). Null, the default,
    /// never expires sessions.
    /// </summary>
    public TimeSpan? SessionLifetime { get; init; }

    /// <summary>
    /// How long a client may take to log in, 45 seconds by default as on Windows: a connection on which nobody has by
    /// then is closed ([MS-SMB2] 3.3.6.3). <see cref="Timeout.InfiniteTimeSpan"/> for no limit.
    /// </summary>
    public TimeSpan LoginTimeout { get; init; } = TimeSpan.FromSeconds(45);

    /// <summary>The clock of <see cref="LoginTimeout"/>.</summary>
    internal TimeProvider Time { get; init; } = TimeProvider.System;

    /// <summary>Grants leases (<c>SMB2_GLOBAL_CAP_LEASING</c>) for 2.1 and later.</summary>
    public bool Leasing { get; init; } = true;

    /// <summary>
    /// Grants leases on directories (<c>SMB2_GLOBAL_CAP_DIRECTORY_LEASING</c>) for 3.x, when <see cref="Leasing"/> is
    /// set: read or read and handle caching, whose read caching breaks when an entry of the directory changes.
    /// </summary>
    public bool DirectoryLeasing { get; init; } = true;

    /// <summary>
    /// How long an open waits for the holders of an oplock or a lease to acknowledge its break, before they lose it
    /// ([MS-SMB2] 3.3.2.1: 35 seconds by default).
    /// </summary>
    public TimeSpan OplockBreakTimeout { get; init; } = TimeSpan.FromSeconds(35);

    /// <summary>
    /// Grants durable handles: opens with a batch oplock, or a lease with handle caching, that survive the loss of
    /// their connection ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.10).
    /// </summary>
    public bool DurableHandles { get; init; } = true;

    /// <summary>
    /// Grants persistent handles (<c>SMB2_GLOBAL_CAP_PERSISTENT_HANDLES</c>, 3.x) on continuously available shares:
    /// durable handles that need no oplock or lease ([MS-SMB2] 3.3.5.9.10).
    /// </summary>
    public bool PersistentHandles { get; init; } = true;

    /// <summary>
    /// How long a durable open waits for its client after the connection broke, unless a version 2 request asks for
    /// another time (up to 300 seconds).
    /// </summary>
    public TimeSpan DurableHandleTimeout { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Lets clients bind more connections to their SMB 3.x sessions (<c>SMB2_GLOBAL_CAP_MULTI_CHANNEL</c>).
    /// </summary>
    public bool Multichannel { get; init; } = true;

    /// <summary>
    /// Answers domain, DC and domain root referrals as a domain controller of this domain ([MS-DFSC] 3.2.5.5).
    /// </summary>
    public DfsDomain? DfsDomain { get; init; }

    /// <summary>
    /// The interfaces that <c>FSCTL_QUERY_NETWORK_INTERFACE_INFO</c> reports; none, the default, reports the address
    /// the client reached, RSS-capable at 10 Gbit/s. A port of 0 means the port of the connection.
    /// </summary>
    public IReadOnlyList<NetworkInterfaceInfo> NetworkInterfaces { get; init; } = [];

    /// <summary>
    /// Over QUIC, accepts a client's offer to rely on QUIC's TLS instead of SMB encryption
    /// (<c>DisableEncryptionOverSecureTransport</c>, [MS-SMB2] 3.3.5.4): its sessions and shares are not encrypted.
    /// </summary>
    public bool DisableEncryptionOverSecureTransport { get; init; }

    /// <summary>
    /// The compression algorithms (3.1.1) and chaining the server supports; null disables compression. The server
    /// decompresses requests, and compresses the READ responses that ask for it.
    /// </summary>
    public CompressionContext? Compression { get; init; } = CompressionContext.Supported;

    /// <summary>
    /// The accounts the server accepts. One with a domain also logs in without it. Windows' own client always sends a
    /// domain, so its account needs one.
    /// </summary>
    public IReadOnlyList<NetworkCredential> Accounts { get; init; } = [];

    /// <summary>
    /// The service that Kerberos clients ask for, <c>cifs/server.example.com</c>, and its account; null to accept NTLM
    /// only.
    /// </summary>
    /// <remarks>
    /// A ticket is not enough: the client must also be one of <see cref="Accounts"/>, whose password Kerberos does not
    /// check. The domain of the account is the realm of the client, or <see cref="NetBiosDomainName"/> for clients of
    /// this service's realm. An account without a domain accepts this service's realm only: the user of that name in a
    /// trusted realm is someone else.
    /// </remarks>
    public KerberosServiceKey? KerberosKey { get; init; }

    /// <summary>
    /// The names of this server that an NTLM client gets, before it has authenticated; each null to send an empty one.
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

    /// <summary>
    /// Accepts anonymous logins ([MS-SMB2] 3.3.5.5.3), with the access of any account. Nothing protects their sessions:
    /// they are refused where the server or the share encrypts.
    /// </summary>
    public bool AllowAnonymous { get; init; }

    /// <summary>
    /// Makes a guest of a user who is none of the <see cref="Accounts"/>, whatever the password, as anonymous logins
    /// are treated. A wrong password for an account is still refused. The client must use NTLM.
    /// </summary>
    public bool UnknownUsersAreGuests { get; init; }

    public IReadOnlyList<SmbShare> Shares { get; init; } = [];

    /// <summary>
    /// The named pipes of <c>IPC$</c> served besides <c>srvsvc</c>, by name without <c>\PIPE\</c>: each open gets a
    /// handler of its own.
    /// </summary>
    public IReadOnlyDictionary<string, Func<IPipeHandler>> Pipes { get; init; } =
        new Dictionary<string, Func<IPipeHandler>>();

    /// <summary>
    /// Hears why a connection ended, when it did not end well: a client that broke the protocol, or a transport that
    /// failed. It must not throw.
    /// </summary>
    public Action<Exception>? OnConnectionFailed { get; init; }

    internal Func<IPipeHandler>? FindPipe(string name) => Pipes
        .FirstOrDefault(pipe => pipe.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;

    internal SmbShare? FindShare(string name) =>
        Shares.FirstOrDefault(share => share.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
}

/// <summary>A disk share: a local directory.</summary>
public sealed record SmbShare
{
    private readonly string _path = "";

    /// <param name="name">The name of the share, in any case.</param>
    /// <param name="path">The directory it exposes.</param>
    public SmbShare(string name, string path)
    {
        Name = name;
        Path = path;
    }

    public string Name { get; init; }

    public string Path
    {
        get => _path;
        init => _path = System.IO.Path.TrimEndingDirectorySeparator(System.IO.Path.GetFullPath(value));
    }

    /// <summary>
    /// Requires encryption for this share (<c>SMB2_SHAREFLAG_ENCRYPT_DATA</c>, 3.x only).
    /// </summary>
    public bool Encrypt { get; init; }

    /// <summary>Refuses writes with <c>STATUS_ACCESS_DENIED</c>.</summary>
    public bool ReadOnly { get; init; }

    /// <summary>The description that listing the shares returns.</summary>
    public string Remark { get; init; } = "";

    /// <summary>Makes the share a DFS root ([MS-DFSC]), even without links.</summary>
    public bool DfsRoot { get; init; }

    /// <summary>
    /// The DFS links of the share, which make it a DFS root: requests for these paths and below get
    /// <c>STATUS_PATH_NOT_COVERED</c>, and referrals send the client to their targets.
    /// </summary>
    public IReadOnlyList<DfsLink> DfsLinks { get; init; } = [];

    /// <summary>
    /// A continuously available share (<c>SMB2_SHARE_CAP_CONTINUOUS_AVAILABILITY</c>): its opens can be persistent,
    /// when the server grants persistent handles.
    /// </summary>
    public bool ContinuouslyAvailable { get; init; }

    /// <summary>
    /// Asks clients to compress reads and writes (<c>SMB2_SHAREFLAG_COMPRESS_DATA</c>), when the connection negotiated
    /// compression.
    /// </summary>
    public bool CompressData { get; init; }

    internal bool IsDfs => DfsRoot || DfsLinks.Count != 0;

    /// <summary>
    /// The link that covers the path made of <paramref name="components"/>, with the number of components it spans.
    /// </summary>
    internal (DfsLink Link, int Depth)? FindLink(ReadOnlySpan<string> components)
    {
        foreach (var link in DfsLinks)
        {
            var parts = link.Components;
            if (parts.Length <= components.Length
                && components[..parts.Length].SequenceEqual(parts, StringComparer.OrdinalIgnoreCase))
            {
                return (link, parts.Length);
            }
        }

        return null;
    }
}

/// <summary>A DFS link: a path of a DFS root share whose content lives elsewhere.</summary>
public sealed record DfsLink
{
    /// <summary>A link whose targets form one set.</summary>
    /// <param name="path">The path inside the share.</param>
    /// <param name="targets">Where it leads, such as <c>\\server\share\dir</c>, in order of preference.</param>
    public DfsLink(string path, params IReadOnlyList<string> targets)
        : this(path, [targets])
    {
    }

    /// <summary>A link whose targets come in sets, in order of preference ([MS-DFSC] 3.2.1.1).</summary>
    public DfsLink(string path, IReadOnlyList<IReadOnlyList<string>> targetSets)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(targetSets);
        Components = path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        TargetSets =
        [
            .. targetSets.Select(set => (IReadOnlyList<string>)
                [.. set.Select(target => "\\" + target.TrimStart('\\', '/').Replace('/', '\\'))]),
        ];
    }

    internal string[] Components { get; }

    /// <summary>The targets, by set.</summary>
    public IReadOnlyList<IReadOnlyList<string>> TargetSets { get; }

    /// <summary>How many seconds clients keep the referral.</summary>
    public uint TimeToLive { get; init; } = 300;

    /// <summary>
    /// <c>TargetFailback</c> ([MS-DFSC] 2.2.4): clients go back to the first target set when they refresh the referral.
    /// </summary>
    public bool TargetFailback { get; init; }
}

/// <summary>A domain whose DFS referrals the server answers as one of its domain controllers.</summary>
/// <param name="Name">The full name (<c>corp.example</c>); the NetBIOS name is its first label.</param>
/// <param name="Controllers">The domain controllers that DC referrals list, by host name.</param>
public sealed record DfsDomain(string Name, IReadOnlyList<string> Controllers)
{
    /// <summary>
    /// The domain-based namespaces <c>\\domain\name</c>, by name, with the targets of their root
    /// (<c>\\server\share</c>).
    /// </summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> Namespaces { get; init; } =
        new Dictionary<string, IReadOnlyList<string>>();

    internal string NetBiosName => Name.Split('.')[0].ToUpperInvariant();

    /// <summary>Whether <paramref name="name"/> is the domain, by either name.</summary>
    internal bool Is(string name) => name.Equals(Name, StringComparison.OrdinalIgnoreCase)
        || name.Equals(NetBiosName, StringComparison.OrdinalIgnoreCase);
}
