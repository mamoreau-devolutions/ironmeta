using System.Net;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Proxy;

/// <summary>Settings of an <see cref="AdwsProxy"/>.</summary>
public sealed record AdwsProxyOptions
{
    /// <summary>The server, and the credentials for it.</summary>
    public required AdwsClientOptions Upstream { get; init; }

    /// <summary>
    /// Who may log on to the proxy, as for <see cref="LdapProxyOptions.ClientAccounts"/>: with NTLM, or with a ticket for
    /// <see cref="KerberosKey"/>.
    /// </summary>
    public required IReadOnlyList<NetworkCredential> ClientAccounts { get; init; }

    /// <summary>Authenticates the clients.</summary>
    public ISecurityContextFactory SecurityContextFactory { get; init; } = SspiSecurityContextFactory.Instance;

    /// <summary>The key of the service that Kerberos clients ask for; null for NTLM alone.</summary>
    public KerberosServiceKey? KerberosKey { get; init; }

    /// <summary>The domain that the proxy says it is in, to NTLM clients.</summary>
    public string? NetBiosDomainName { get; init; }

    /// <summary>The name of the proxy, for NTLM clients.</summary>
    public string? NetBiosComputerName { get; init; }

    /// <summary>What the clients may do: everything by default.</summary>
    public Policy Policy { get; init; } = new();

    /// <summary>
    /// Has the last word on a client that logged on, and gives the credentials for the server: null for those of
    /// <see cref="Upstream"/>. An <see cref="LdapResultException"/> refuses the client.
    /// </summary>
    public Func<ClientIdentity, CancellationToken, ValueTask<LdapCredentials?>>? Authorize { get; init; }

    /// <summary>The largest message that a client may send, in bytes.</summary>
    public int MaxMessage { get; init; } = AdwsChannel.DefaultMaxMessage;

    /// <summary>
    /// How long a client has to log on; null for no limit. The time that the server takes is not in it.
    /// </summary>
    public TimeSpan? InitialReceiveTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>How long a client may be idle, or take nothing of an answer; null for no limit.</summary>
    public TimeSpan? MaxIdleTime { get; init; } = TimeSpan.FromSeconds(900);

    /// <summary>
    /// Is told of what ends a connection of <see cref="AdwsProxy.ListenAsync"/>, or keeps it from being accepted.
    /// </summary>
    public Action<Exception>? OnFailure { get; init; }
}
