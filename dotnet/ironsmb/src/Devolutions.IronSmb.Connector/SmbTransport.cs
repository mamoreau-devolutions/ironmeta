using System.Buffers;
using System.Buffers.Binary;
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
}
