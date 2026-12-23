using System.Net.Security;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc;

/// <summary>
/// A connection-oriented RPC transport, which carries whole PDUs. One receive and one send may run at the same time.
/// </summary>
public interface IRpcTransport : IAsyncDisposable
{
    /// <summary>Receives one PDU; null when the peer closed the connection.</summary>
    ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default);

    /// <summary>Sends one PDU.</summary>
    ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default);

    /// <summary>
    /// Tells the peer that nothing more will be sent, after the last send. The peer can still send. Returns whether it could:
    /// some transports can only close both ways.
    /// </summary>
    /// <remarks>
    /// Receive to the end after this, then dispose: a socket that is closed before all of it was read resets the connection, and
    /// what was sent last may not get there.
    /// </remarks>
    ValueTask<bool> EndSendingAsync(CancellationToken cancellationToken = default) => new(false);

    /// <summary>
    /// The session key of the transport, if it has one: that of SMB, for a named pipe. Some interfaces encrypt passwords
    /// with it. The caller clears it.
    /// </summary>
    byte[]? GetSessionKey() => null;
}

/// <summary>
/// <c>ncacn_ip_tcp</c>, or any byte stream: PDUs are delimited by their <c>frag_length</c>. It never reads more than the PDU
/// it returns.
/// </summary>
public sealed class StreamTransport : IRpcTransport
{
    private readonly Stream _stream;

    /// <param name="stream">The connection, which the transport owns.</param>
    public StreamTransport(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        _stream = stream;
    }

    /// <inheritdoc/>
    public ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default) =>
        ReadPduAsync(_stream, cancellationToken);

    /// <inheritdoc/>
    public async ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default)
    {
        // Flushed: over a buffered stream (TLS, a WebSocket) the PDU would otherwise wait for the next one.
        await _stream.WriteAsync(pdu, cancellationToken).ConfigureAwait(false);
        await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public ValueTask<bool> EndSendingAsync(CancellationToken cancellationToken = default) =>
        EndSendingAsync(_stream, cancellationToken);

    public ValueTask DisposeAsync() => _stream.DisposeAsync();

    /// <summary><see cref="IRpcTransport.EndSendingAsync"/> of a socket, or of TLS.</summary>
    internal static async ValueTask<bool> EndSendingAsync(Stream stream, CancellationToken cancellationToken)
    {
        try
        {
            switch (stream)
            {
                case NetworkStream network:
                    network.Socket.Shutdown(SocketShutdown.Send);
                    return true;
                case SslStream tls:
                    await tls.ShutdownAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
                    return true;
                default:
                    return false;
            }
        }
        catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException or InvalidOperationException)
        {
            // It is broken already.
            return false;
        }
    }

    /// <summary>Reads one PDU from a byte stream; null at its end.</summary>
    internal static async ValueTask<byte[]?> ReadPduAsync(Stream stream, CancellationToken cancellationToken)
    {
        var header = new byte[PduHeader.Size];
        var read = await stream
            .ReadAtLeastAsync(header, header.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
        if (read == 0)
        {
            return null;
        }

        if (read < header.Length)
        {
            throw new EndOfStreamException("the connection ended in the header of an RPC PDU");
        }

        var pdu = new byte[PduHeader.FrameLength(header)!.Value];
        header.CopyTo(pdu, 0);
        await stream.ReadExactlyAsync(pdu.AsMemory(header.Length), cancellationToken).ConfigureAwait(false);
        return pdu;
    }
}
