using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Proxy;

/// <summary>
/// A proxy that ends the encryption on both sides: the client logs in to it, it logs in to the server with credentials of its
/// own, and what goes through in between can be filtered and recorded with a <see cref="ProxyFilter"/>.
/// </summary>
/// <remarks>
/// Channels of every type go through, both ways, with their requests, data and exit status, and so do the forwardings, those of
/// ports, sockets, agents and X11 displays included. A side that is slow to read holds the other one back.
/// </remarks>
/// <param name="config">
/// How clients log in to the proxy: its host key, methods and algorithms. The proxy sets
/// <see cref="ServerConfig.Delegate"/>.
/// </param>
public sealed class SshProxy(ServerConfig config)
{
    /// <summary>
    /// How long a client may take to log in, the login to the server included; <see cref="Timeout.InfiniteTimeSpan"/> for no
    /// limit.
    /// </summary>
    public TimeSpan LoginGraceTime { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>
    /// Creates the server side of a Kerberos exchange, for clients that log in with <c>gssapi-with-mic</c>, which
    /// <see cref="ServerConfig.AcceptGssapi"/> offers; without it, these logins are refused.
    /// </summary>
    public Func<ISecurityContext>? KerberosAcceptor { get; init; }

    /// <summary>The clock of the keepalives and of the end. Tests change it.</summary>
    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>
    /// Serves one client until either side ends, and disposes of both connections. What is queued then still goes out: it may
    /// take two minutes, but not five seconds without any progress.
    /// </summary>
    /// <param name="client">The connection of the client.</param>
    /// <param name="filter">What to let through. It serves one connection only.</param>
    /// <param name="cancellationToken">Ends the connection.</param>
    /// <exception cref="IOException">A connection failed, or the server does not answer any more.</exception>
    /// <exception cref="TimeoutException">The client did not log in within <see cref="LoginGraceTime"/>.</exception>
    /// <exception cref="WireFormatException">
    /// A side broke the protocol, or failed to log in too often, or too many clients are not logged in yet
    /// (<see cref="ServerConfig.LoginSlots"/>): see <see cref="SshConnectionException"/>.
    /// </exception>
    public async Task ServeAsync(Stream client, ProxyFilter filter, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(filter);
        using var down = new RelaySide(client);
        using var session = new RelaySession(
            down, new ServerConnector(config with { Delegate = true, AutoWindowAdjust = false }), filter, KerberosAcceptor, Clock);
        await session.RunAsync(LoginGraceTime, cancellationToken).ConfigureAwait(false);
    }
}
