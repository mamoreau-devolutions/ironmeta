using System.Buffers;
using System.Buffers.Binary;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb;

/// <summary>
/// Connects directly over TCP: the default. Unlike <see cref="TcpStreamConnector"/>, it asks TCP to probe a server that
/// stays silent: one that goes without a word (power, network) sends nothing that ends the connection, and a request
/// that waits long for its answer (a watch, a lock) would wait forever. Windows clients do it too ([MS-SMB2]
/// 3.2.5.14.9, note 197).
/// </summary>
public sealed class SmbTcpConnector : IStreamConnector
{
    /// <summary>How long a connection stays idle before TCP probes the server, in seconds.</summary>
    private const int KeepAliveTime = 60;

    /// <summary>The time between the probes, in seconds.</summary>
    private const int KeepAliveInterval = 10;

    public static SmbTcpConnector Instance { get; } = new();

    /// <inheritdoc/>
    public async ValueTask<ConnectedStream> ConnectAsync(
        string host, int port, CancellationToken cancellationToken = default)
    {
        var connected = await TcpStreamConnector.Instance.ConnectAsync(host, port, cancellationToken)
            .ConfigureAwait(false);
        if (connected.Stream is NetworkStream { Socket: var socket })
        {
            try
            {
                socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, KeepAliveTime);
                socket.SetSocketOption(
                    SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, KeepAliveInterval);
            }
            catch (Exception e) when (e is SocketException or PlatformNotSupportedException)
            {
                // A platform without these options probes at its own pace, or not at all.
            }
        }

        return connected;
    }
}

/// <summary>Direct TCP framing ([MS-SMB2] 2.1): a 4-byte header with a 24-bit big-endian length.</summary>
internal static class Transport
{
    /// <summary>Frames up to this size are written with their header in one piece.</summary>
    private const int CoalescedFrame = 16 * 1024;

    /// <summary>Reads one frame and returns its payload; null at a clean end of the stream.</summary>
    public static async ValueTask<byte[]?> ReadFrameAsync(
        Stream stream, CancellationToken cancellationToken = default)
    {
        var header = new byte[Framing.TransportHeaderSize];
        var read = await stream.ReadAtLeastAsync(header, header.Length, throwOnEndOfStream: false, cancellationToken)
            .ConfigureAwait(false);
        if (read < header.Length)
        {
            return null;
        }

        // At most 16 MiB.
        var payload = new byte[Framing.TransportFrameLength(header)];
        await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        return payload;
    }

    /// <summary>Writes one frame.</summary>
    public static async ValueTask WriteFrameAsync(
        Stream stream, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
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
