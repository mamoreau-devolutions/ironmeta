using Devolutions.IronRadius.Pdu;

namespace Devolutions.IronRadius;

/// <summary>Packets over TCP and TLS (RFC 6613).</summary>
internal static class PacketStream
{
    /// <summary>The next packet; null when the peer closed the connection between two.</summary>
    public static async ValueTask<byte[]?> ReadAsync(Stream stream, CancellationToken cancellationToken)
    {
        var start = new byte[4];
        if (await stream.ReadAsync(start.AsMemory(0, 1), cancellationToken).ConfigureAwait(false) == 0)
        {
            return null;
        }

        await stream.ReadExactlyAsync(start.AsMemory(1), cancellationToken).ConfigureAwait(false);
        var packet = new byte[RadiusPacket.ReadLength(start)];
        start.CopyTo(packet, 0);
        await stream.ReadExactlyAsync(packet.AsMemory(4), cancellationToken).ConfigureAwait(false);
        return packet;
    }

    public static async ValueTask WriteAsync(Stream stream, ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(packet, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
