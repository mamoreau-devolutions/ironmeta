using System.Buffers;
using System.Buffers.Binary;
using System.Net.Security;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Connector;

/// <summary>
/// Direct TCP framing over a stream ([MS-SMB2] 2.1): a 4-byte header with a 24-bit big-endian length.
/// </summary>
public static class SmbTransport
{
    /// <summary>
    /// How much of a frame is copied behind its header, so that this never goes alone: that would cost a packet, and with
    /// Nagle's algorithm a round trip.
    /// </summary>
    private const int CoalescedFrame = 16 * 1024;

    /// <summary>The first buffer for a frame, which grows as its bytes come.</summary>
    private const int FirstRead = 64 * 1024;

    /// <summary>The most that is written at once where it is told how far a write is.</summary>
    private const int Piece = 256 * 1024;

    /// <summary>Reads one frame and returns its payload; null at a clean end of the stream.</summary>
    public static ValueTask<byte[]?> ReadFrameAsync(Stream stream, CancellationToken cancellationToken = default) =>
        ReadFrameAsync(stream, null, cancellationToken);

    /// <summary>The same, telling <paramref name="ending"/> about whatever comes.</summary>
    public static async ValueTask<byte[]?> ReadFrameAsync(
        Stream stream, SmbEnding? ending, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var header = new byte[Framing.TransportHeaderSize];
        var read = await stream.ReadAtLeastAsync(header, header.Length, throwOnEndOfStream: false, cancellationToken)
            .ConfigureAwait(false);
        if (read < header.Length)
        {
            return null;
        }

        // At most 16 MiB. A peer that announces them and sends nothing costs little.
        var length = Framing.TransportFrameLength(header);
        var payload = new byte[Math.Min(length, FirstRead)];
        await FillAsync(stream, payload, ending, cancellationToken).ConfigureAwait(false);
        while (payload.Length < length)
        {
            var filled = payload.Length;
            Array.Resize(ref payload, (int)Math.Min(length, 8L * filled));
            await FillAsync(stream, payload.AsMemory(filled), ending, cancellationToken).ConfigureAwait(false);
        }

        return payload;
    }

    /// <summary>
    /// Tells the peer that nothing more comes, and returns whether it is worth waiting for the peer to close the connection:
    /// for a stream of TCP, of TLS, or of <c>SmbQuic</c>. The peer can still send, and a read may be in progress. Does not
    /// fail when the peer is gone.
    /// </summary>
    /// <remarks>
    /// A socket that is closed before everything was read, or that gets something afterwards, resets the connection, and
    /// what was just written may not get there. So whoever wrote something that nobody answers calls this, then
    /// <see cref="DrainAsync(Stream, SmbEnding, CancellationToken)"/>, before closing the stream, for as long as a
    /// <see cref="SmbEnding"/> gives. For TLS, pass a <see cref="TlsStream"/>: any other <see cref="SslStream"/> cannot end
    /// its writing while it reads, so its peer is not told, and only gets the same time to close the connection.
    /// </remarks>
    public static async Task<bool> EndWritingAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        try
        {
            switch (stream)
            {
                case NetworkStream or SslStream:
                    // When the peer is gone, or does not read, reading finds out.
                    await LastWrites.EndWritingAsync(stream, cancellationToken).ConfigureAwait(false);
                    cancellationToken.ThrowIfCancellationRequested();
                    return true;
                case IEndingStream other:
                    await other.EndWritingAsync(cancellationToken).ConfigureAwait(false);
                    return true;
                default:
                    return false;
            }
        }
        catch (Exception e) when (IsClosed(e))
        {
            return true;
        }
    }

    /// <summary>
    /// Reads what still comes, and drops it, until the peer closes the connection. Does not fail when it does so badly.
    /// </summary>
    public static Task DrainAsync(Stream stream, CancellationToken cancellationToken = default) =>
        DrainAsync(stream, null, cancellationToken);

    /// <summary>The same, telling <paramref name="ending"/> about whatever comes.</summary>
    public static async Task DrainAsync(
        Stream stream, SmbEnding? ending, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        await LastWrites.DropAsync(stream, null, () => ending?.Progress(), cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (stream is IEndingStream other)
        {
            try
            {
                await other.WaitForPeerAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (IsClosed(e))
            {
            }
        }
    }

    /// <summary>Writes one frame.</summary>
    public static ValueTask WriteFrameAsync(
        Stream stream, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default) =>
        WriteFrameAsync(stream, payload, null, cancellationToken);

    /// <summary>The same, telling <paramref name="ending"/> about whatever the peer takes.</summary>
    public static async ValueTask WriteFrameAsync(
        Stream stream,
        ReadOnlyMemory<byte> payload,
        SmbEnding? ending,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var start = payload[..Math.Min(payload.Length, CoalescedFrame)];
        var first = Framing.TransportHeaderSize + start.Length;
        var buffer = ArrayPool<byte>.Shared.Rent(first);
        try
        {
            BinaryPrimitives.WriteUInt32BigEndian(buffer, (uint)payload.Length);
            start.CopyTo(buffer.AsMemory(Framing.TransportHeaderSize));
            await stream.WriteAsync(buffer.AsMemory(0, first), cancellationToken).ConfigureAwait(false);
            ending?.Progress();
            var rest = payload[start.Length..];
            if (!rest.IsEmpty)
            {
                while (ending is not null && rest.Length > Piece)
                {
                    await stream.WriteAsync(rest[..Piece], cancellationToken).ConfigureAwait(false);
                    ending.Progress();
                    rest = rest[Piece..];
                }

                await stream.WriteAsync(rest, cancellationToken).ConfigureAwait(false);
                ending?.Progress();
            }

            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async ValueTask FillAsync(
        Stream stream, Memory<byte> buffer, SmbEnding? ending, CancellationToken cancellationToken)
    {
        while (!buffer.IsEmpty)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException();
            }

            ending?.Progress();
            buffer = buffer[read..];
        }
    }

    private static bool IsClosed(Exception error) =>
        error is IOException or SocketException or ObjectDisposedException or InvalidOperationException;
}

/// <summary>A stream of this library that can end its writes, and go on reading.</summary>
internal interface IEndingStream
{
    /// <summary>Returns once the transport of the peer has everything that was written.</summary>
    Task EndWritingAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Waits, after the end of what the peer sends, until it closes the connection too, or fails.
    /// </summary>
    Task WaitForPeerAsync(CancellationToken cancellationToken);
}
