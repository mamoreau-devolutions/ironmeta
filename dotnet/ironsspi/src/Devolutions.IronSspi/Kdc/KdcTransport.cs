using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronSspi.Kerberos;

namespace Devolutions.IronSspi.Kdc;

/// <summary>
/// Exchanges with a KDC over TCP (<c>tcp://</c>) or first over UDP (<c>udp://</c>, RFC 4120 7.2), or through a KDC
/// proxy (<c>https://</c>, MS-KKDCP).
/// </summary>
internal sealed class KdcTransport(X509Certificate2Collection? authorities) : IKdcTransport
{
    /// <summary>Much more than a ticket takes.</summary>
    internal const int MaxReplySize = 1024 * 1024;

    private const int DefaultPort = 88;
    private const int MaxDatagramSize = 65535;

    /// <summary>Made when there is a proxy: the HTTP of .NET takes a while to load.</summary>
    private KdcProxyClient? _proxy;

    /// <summary>For one address of a KDC to accept a connection. Tests shorten these.</summary>
    internal TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>For the reply to a datagram, before the KDC is asked over TCP.</summary>
    internal TimeSpan DatagramTimeout { get; init; } = TimeSpan.FromSeconds(5);

    internal TimeSpan ExchangeTimeout { get; init; } = TimeSpan.FromSeconds(30);

    internal static bool IsSupported(Uri url) =>
        url.IsAbsoluteUri && url.Host.Length != 0 && url.Scheme is "tcp" or "udp" or "https" or "http";

    public async ValueTask<byte[]> SendAsync(
        Uri kdc, string realm, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        source.CancelAfter(ExchangeTimeout);
        try
        {
            return kdc.Scheme is "tcp" or "udp"
                ? await SendDirectlyAsync(kdc, message, source.Token).ConfigureAwait(false)
                : await (_proxy ??= new(authorities)).SendAsync(kdc, realm, message, source.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested && IsFailure(e))
        {
            // The URL of a proxy may have a token in it: nothing repeats it.
            throw new KdcUnreachableException("the KDC does not answer", e);
        }
    }

    public void Dispose() => _proxy?.Dispose();

    private static bool IsFailure(Exception error) =>
        error is SocketException or IOException or HttpRequestException or AuthenticationException
            or InvalidDataException or OperationCanceledException or AsnContentException or WireFormatException;

    private async ValueTask<byte[]> SendDirectlyAsync(
        Uri kdc, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        var host = kdc.IdnHost;
        var port = kdc.IsDefaultPort || kdc.Port < 0 ? DefaultPort : kdc.Port;
        var addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        Exception? failure = null;
        foreach (var address in addresses)
        {
            var endpoint = new IPEndPoint(address, port);
            try
            {
                if (kdc.Scheme == "udp"
                    && await SendDatagramAsync(endpoint, message, cancellationToken).ConfigureAwait(false) is { } reply
                    && !IsTooBig(reply))
                {
                    return reply;
                }

                return await SendOverTcpAsync(endpoint, message, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (!cancellationToken.IsCancellationRequested
                && e is SocketException or IOException or InvalidDataException or OperationCanceledException)
            {
                failure = e;
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        throw failure ?? new IOException("the KDC has no address");
    }

    private async ValueTask<byte[]> SendOverTcpAsync(
        IPEndPoint kdc, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        using var socket = new Socket(kdc.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        using (var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            source.CancelAfter(ConnectTimeout);
            await socket.ConnectAsync(kdc, source.Token).ConfigureAwait(false);
        }

        using var stream = new NetworkStream(socket);
        await stream.WriteAsync(Frame(message.Span), cancellationToken).ConfigureAwait(false);
        var header = new byte[sizeof(uint)];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length is 0 or > MaxReplySize)
        {
            throw new InvalidDataException("the reply of the KDC is empty or too big");
        }

        var reply = new byte[length];
        await stream.ReadExactlyAsync(reply, cancellationToken).ConfigureAwait(false);
        return reply;
    }

    /// <summary>The message with its length before it (RFC 4120 7.2.2).</summary>
    internal static byte[] Frame(ReadOnlySpan<byte> message)
    {
        var framed = new byte[sizeof(uint) + message.Length];
        BinaryPrimitives.WriteInt32BigEndian(framed, message.Length);
        message.CopyTo(framed.AsSpan(sizeof(uint)));
        return framed;
    }

    /// <summary>
    /// Null when there is no reply in time: many networks lose datagrams that take more than one packet, as those with
    /// a ticket do.
    /// </summary>
    private async ValueTask<byte[]?> SendDatagramAsync(
        IPEndPoint kdc, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        // Connected, it only takes what comes from the KDC.
        using var socket = new Socket(kdc.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        source.CancelAfter(DatagramTimeout);
        try
        {
            await socket.ConnectAsync(kdc, source.Token).ConfigureAwait(false);
            _ = await socket.SendAsync(message, source.Token).ConfigureAwait(false);
            var reply = new byte[MaxDatagramSize];
            var length = await socket.ReceiveAsync(reply, source.Token).ConfigureAwait(false);
            return reply[..length];
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested
            && e is SocketException or OperationCanceledException)
        {
            return null;
        }
    }

    private static bool IsTooBig(byte[] reply)
    {
        if (KerberosAsn.GetMessageType(reply) != KerberosError.MessageType)
        {
            return false;
        }

        try
        {
            return KerberosError.Decode(reply).Code == KerberosErrorCode.ResponseTooBig;
        }
        catch (Exception e) when (e is AsnContentException or WireFormatException)
        {
            // For the client to refuse.
            return false;
        }
    }
}
