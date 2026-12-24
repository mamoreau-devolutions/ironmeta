using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <summary>Settings of an <see cref="AdwsClient"/>.</summary>
public sealed record AdwsClientOptions
{
    /// <summary>The port of Active Directory Web Services.</summary>
    public const int DefaultPort = 9389;

    /// <summary>
    /// The name of the domain controller, from which its service principal name is made. Kerberos needs the full one.
    /// </summary>
    public required string ServerName { get; init; }

    /// <summary>
    /// Where to connect, when it is not <see cref="ServerName"/>: an address, or the end of a tunnel.
    /// </summary>
    public string? Host { get; init; }

    public int Port { get; init; } = DefaultPort;

    /// <summary>
    /// Which directory of the server to use, by its LDAP port: 389 for the domain, 3268 for the global catalog, or the port of
    /// an AD LDS instance. Nothing connects to it.
    /// </summary>
    public int DirectoryPort { get; init; } = 389;

    /// <summary>
    /// Who connects. The service principal name is <c>host/</c> and <see cref="ServerName"/>, unless they have one.
    /// </summary>
    public required LdapCredentials Credentials { get; init; }

    /// <summary>Opens the connections: directly over TCP by default.</summary>
    public IStreamConnector Connector { get; init; } = LdapTcpConnector.Instance;

    /// <summary>The time to open a session, authentication included.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>The time to wait for each response; null for no limit.</summary>
    public TimeSpan? OperationTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>The largest message that the server may send, in bytes.</summary>
    public int MaxMessage { get; init; } = AdwsChannel.DefaultMaxMessage;

    /// <summary>
    /// The most objects that <see cref="AdwsClient.SearchAsync"/> gathers. Past it, the call gives the search up and throws
    /// <see cref="LdapLimitExceededException"/>. Null (the default) for no limit.
    /// </summary>
    public int? MaxResults { get; init; }

    /// <summary>The most bytes that <see cref="AdwsClient.SearchAsync"/> receives, as <see cref="MaxResults"/>.</summary>
    public long? MaxResultBytes { get; init; }
}

/// <summary>What a search has besides those of LDAP.</summary>
public sealed record AdwsSearchOptions
{
    /// <summary>The attribute that orders the objects. The web services have no ordering rules.</summary>
    public SortKey? Sort { get; init; }

    /// <summary>The LDAP controls of the search, such as the one that shows deleted objects.</summary>
    public IReadOnlyList<Control> Controls { get; init; } = [];

    /// <summary>The most objects to ask for at once. A domain controller gives at most 256.</summary>
    public int PageSize { get; init; } = 256;
}
