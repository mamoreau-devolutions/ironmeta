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

    public ValueTask DisposeAsync() => _stream.DisposeAsync();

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

        var length = PduHeader.FrameLength(header) ?? 0;
        if (length < header.Length)
        {
            throw new WireFormatException($"frag_length {length} is shorter than the header of an RPC PDU");
        }

        var pdu = new byte[length];
        header.CopyTo(pdu, 0);
        await stream.ReadExactlyAsync(pdu.AsMemory(header.Length), cancellationToken).ConfigureAwait(false);
        return pdu;
    }
}
