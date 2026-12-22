using System.Threading.Channels;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh;

/// <summary>A connection that the server accepted for a remote forwarding.</summary>
/// <param name="Channel">The connection.</param>
/// <param name="OriginatorAddress">Where it comes from, as the server says; empty for a socket.</param>
/// <param name="OriginatorPort">The port it comes from.</param>
public sealed record RemoteConnection(SshChannel Channel, string OriginatorAddress, uint OriginatorPort);

/// <summary>
/// A port or socket where the server listens for this client. Disposing of it ends the forwarding, and closes the connections
/// that no one accepted.
/// </summary>
public sealed class RemoteListener : IDisposable
{
    private readonly Connection _connection;
    private readonly Channel<RemoteConnection> _incoming = Channel.CreateUnbounded<RemoteConnection>();
    private bool _isDisposed;

    internal RemoteListener(Connection connection, string address, uint port, string? socketPath) =>
        (_connection, Address, Port, SocketPath) = (connection, address, port, socketPath);

    /// <summary>The address where the server listens, as requested.</summary>
    public string Address { get; }

    /// <summary>The port where the server listens, the one it chose when 0 was requested; 0 for a socket.</summary>
    public uint Port { get; private set; }

    /// <summary>The path of the Unix socket where the server listens, if it is one.</summary>
    public string? SocketPath { get; }

    /// <summary>Waits for a connection. Null once the listener is disposed of, or the connection to the server ended.</summary>
    public async Task<RemoteConnection?> AcceptAsync(CancellationToken cancellationToken = default)
    {
        while (await _incoming.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (_incoming.Reader.TryRead(out var connection))
            {
                return connection;
            }
        }

        return null;
    }

    public void Dispose()
    {
        lock (_connection.Gate)
        {
            if (_isDisposed)
            {
                return;
            }

            _isDisposed = true;
            _connection.CancelForward(this);
            _incoming.Writer.TryComplete();
            while (_incoming.Reader.TryRead(out var connection))
            {
                connection.Channel.Dispose();
            }
        }
    }

    // ---- For the connection, under the lock ----

    /// <summary>Takes the port that the server chose.</summary>
    internal void SetPort(byte[] data)
    {
        if (Port == 0 && data.Length >= sizeof(uint))
        {
            Port = new RequestSuccess(data).ReadBoundPort();
        }
    }

    internal bool OnConnection(RemoteConnection connection) => _incoming.Writer.TryWrite(connection);

    internal void OnEnded() => _incoming.Writer.TryComplete();
}
