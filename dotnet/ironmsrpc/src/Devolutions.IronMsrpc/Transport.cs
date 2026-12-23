using System.Net.Security;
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
    /// Receive to the end after this, or <see cref="DropAsync"/>, then dispose: a socket that is closed before all of it was read
    /// resets the connection, and what was sent last may not get there. A receive may be in progress.
    /// </remarks>
    ValueTask<bool> EndSendingAsync(CancellationToken cancellationToken = default) => new(false);

    /// <summary>
    /// Whether what the peer sends can still be received after <see cref="EndSendingAsync"/>. If not, receive what is still
    /// needed first: then only <see cref="DropAsync"/> is of use.
    /// </summary>
    bool ReceivesAfterEnding => true;

    /// <summary>
    /// Drops what the peer still sends, until it closes the connection. Not while a receive is in progress. Does not fail.
    /// </summary>
    /// <param name="onReceived">Called for whatever comes: the peer goes on.</param>
    /// <param name="cancellationToken">Gives up.</param>
    async Task DropAsync(Action onReceived, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(onReceived);
        try
        {
            while (await ReceiveAsync(cancellationToken).ConfigureAwait(false) is not null)
            {
                onReceived();
            }
        }
        catch (Exception)
        {
            // It ended.
        }
    }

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

    /// <param name="stream">
    /// The connection, which the transport owns. For TLS, a <see cref="TlsStream"/>: a mere <see cref="SslStream"/> cannot end its
    /// writing while it reads, so its peer is not told when nothing more comes, and the end of the connection may take
    /// <see cref="LastWrites.Patience"/>.
    /// </param>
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
        new(LastWrites.EndWritingAsync(_stream, cancellationToken));

    /// <summary>Not over TLS, which decrypts nothing more on Windows once its own writing ended.</summary>
    public bool ReceivesAfterEnding => _stream is not SslStream;

    /// <inheritdoc/>
    public Task DropAsync(Action onReceived, CancellationToken cancellationToken = default) =>
        LastWrites.DropAsync(_stream, null, onReceived, cancellationToken);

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

        var pdu = new byte[PduHeader.FrameLength(header)!.Value];
        header.CopyTo(pdu, 0);
        await stream.ReadExactlyAsync(pdu.AsMemory(header.Length), cancellationToken).ConfigureAwait(false);
        return pdu;
    }
}
