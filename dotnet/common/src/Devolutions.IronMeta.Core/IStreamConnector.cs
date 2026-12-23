using System.Net;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronMeta.Core;

/// <summary>A connection to a server, ready for the protocol's first byte.</summary>
/// <param name="Stream">The connection. The protocol client owns it and disposes it.</param>
/// <param name="IsTlsTerminated">
/// Whether whoever opened the connection already does TLS to the server, as Devolutions Gateway can. The client then
/// skips its own TLS, and has no channel binding to offer: it never sees the server's certificate.
/// </param>
public readonly record struct ConnectedStream(Stream Stream, bool IsTlsTerminated = false)
{
    /// <summary>
    /// The account to authenticate with on this connection, instead of the client's own, even if that is the current user.
    /// Devolutions Gateway gives a temporary one per connection, which it replaces by the real one. Null for the client's
    /// own; an empty user name is an error, not a way to say so.
    /// </summary>
    public NetworkCredential? Credential { get; init; }

    /// <summary>
    /// The KDC of this connection, or the URL of its KDC proxy, instead of the client's own: see
    /// <see cref="Security.ClientSecurityOptions.KdcUrl"/>. It is a secret too: that of Devolutions Gateway has a token in
    /// it. Null for the client's own.
    /// </summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>What <see cref="object.ToString"/> shows: nothing of the credential or the KDC.</summary>
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append($"{nameof(Stream)} = {Stream}, {nameof(IsTlsTerminated)} = {IsTlsTerminated}");
        return true;
    }
}

/// <summary>
/// Opens the connections of a protocol client. An application supplies its own to go through a tunnel, a proxy or
/// Devolutions Gateway. It is called once per connection, since several protocols open more than one (LDAP referrals,
/// RPC dynamic ports, DFS), and possibly concurrently. What it returns is for that connection alone: a client does not
/// keep its credential for the next one.
/// </summary>
public interface IStreamConnector
{
    /// <summary>
    /// Connects to <paramref name="host"/>, which is where to connect, and not necessarily the name the server is
    /// authenticated by.
    /// </summary>
    ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default);
}

/// <summary>Connects directly over TCP: the default.</summary>
public sealed class TcpStreamConnector : IStreamConnector
{
    public static TcpStreamConnector Instance { get; } = new();

    /// <inheritdoc/>
    public async ValueTask<ConnectedStream> ConnectAsync(
        string host,
        int port,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);

        // Without an address family, the socket is dual-stack and tries every address of the host.
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            // Windows finds no host for a user whom the thread may only identify. Nothing of the connection is theirs.
            await ProcessUser.RunAsync(() => socket.ConnectAsync(host, port, cancellationToken).AsTask())
                .ConfigureAwait(false);
            return new ConnectedStream(new NetworkStream(socket, ownsSocket: true));
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
