using System.Buffers;
using System.Buffers.Binary;
using System.Net.Security;
using System.Net.Sockets;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Connector;

/// <summary>
/// Direct TCP framing over a stream ([MS-SMB2] 2.1): a 4-byte header with a 24-bit big-endian length.
/// </summary>
public static class SmbTransport
{
    /// <summary>Frames up to this size are written with their header in one piece.</summary>
    private const int CoalescedFrame = 16 * 1024;

    /// <summary>The first buffer for a frame, which grows as its bytes come.</summary>
    private const int FirstRead = 64 * 1024;

    /// <summary>
    /// How long the end of a connection may take after the last write: see <see cref="EndWritingAsync"/>.
    /// </summary>
    public static TimeSpan EndingTimeout { get; } = TimeSpan.FromSeconds(5);

    /// <summary>Reads one frame and returns its payload; null at a clean end of the stream.</summary>
    public static async ValueTask<byte[]?> ReadFrameAsync(
        Stream stream, CancellationToken cancellationToken = default)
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
        await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        while (payload.Length < length)
        {
            var filled = payload.Length;
            Array.Resize(ref payload, (int)Math.Min(length, 8L * filled));
            await stream.ReadExactlyAsync(payload.AsMemory(filled), cancellationToken).ConfigureAwait(false);
        }

        return payload;
    }

    /// <summary>
    /// Tells the peer that nothing more comes, and returns whether the stream can: one of TCP, of TLS, or of
    /// <c>SmbQuic</c>. The peer can still send. Does not fail when the peer is gone.
    /// </summary>
    /// <remarks>
    /// A socket that is closed before everything was read, or that gets something afterwards, resets the connection, and
    /// what was just written may not get there. So whoever wrote something that nobody answers calls this, then
    /// <see cref="DrainAsync"/>, for <see cref="EndingTimeout"/> at most, before closing the stream.
    /// </remarks>
    public static async Task<bool> EndWritingAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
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
    public static async Task DrainAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var buffer = ArrayPool<byte>.Shared.Rent(CoalescedFrame);
        try
        {
            while (await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false) != 0)
            {
            }

            if (stream is IEndingStream other)
            {
                await other.WaitForPeerAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (IsClosed(e))
        {
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Writes one frame.</summary>
    public static async ValueTask WriteFrameAsync(
        Stream stream, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var small = payload.Length <= CoalescedFrame;
        var buffer = ArrayPool<byte>.Shared.Rent(Framing.TransportHeaderSize + (small ? payload.Length : 0));
        try
        {
            BinaryPrimitives.WriteUInt32BigEndian(buffer, (uint)payload.Length);
            var first = Framing.TransportHeaderSize;
            if (small)
            {
                payload.CopyTo(buffer.AsMemory(first));
                first += payload.Length;
            }

            await stream.WriteAsync(buffer.AsMemory(0, first), cancellationToken).ConfigureAwait(false);
            if (!small)
            {
                await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
            }

            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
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
