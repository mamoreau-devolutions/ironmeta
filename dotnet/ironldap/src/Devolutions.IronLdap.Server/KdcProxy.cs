using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Server;

/// <summary>
/// A KDC proxy (MS-KKDCP), to test clients with: HTTP or HTTPS POSTs of <c>KDC-PROXY-MESSAGE</c>, each forwarded to one
/// KDC over TCP, whatever its target domain.
/// </summary>
/// <param name="kdcHost">The KDC.</param>
/// <param name="kdcPort">Its TCP port.</param>
/// <param name="certificate">For HTTPS; null for HTTP.</param>
public sealed class KdcProxy(string kdcHost, int kdcPort = 88, SslStreamCertificateContext? certificate = null)
{
    /// <summary>The largest request, headers included.</summary>
    private const int MaxRequest = 64 * 1024;
    private const int MaxReply = 1024 * 1024;

    /// <summary>The time allowed for a request, with the exchange with the KDC.</summary>
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    private int _requests;

    /// <summary>The number of messages forwarded.</summary>
    public int Requests => Volatile.Read(ref _requests);

    /// <summary>Serves the connections of a listener, already started, until cancelled.</summary>
    public Task ListenAsync(TcpListener listener, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        return Listening.RunAsync(listener, ServeAsync, null, cancellationToken);
    }

    /// <summary>Reads a POST with a <c>Content-Length</c>; returns its body.</summary>
    internal static async Task<byte[]> ReadRequestAsync(Stream stream, CancellationToken cancellationToken)
    {
        var data = new ReceiveBuffer();
        int end;
        while ((end = data.Span.IndexOf("\r\n\r\n"u8)) < 0)
        {
            await FillAsync().ConfigureAwait(false);
        }

        var lines = Encoding.ASCII.GetString(data.Span[..end]).Split("\r\n");
        if (!lines[0].StartsWith("POST ", StringComparison.Ordinal))
        {
            throw new InvalidDataException("not a POST");
        }

        var header = Array.Find(lines, l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
        if (header is null || !ulong.TryParse(header.AsSpan(header.IndexOf(':') + 1).Trim(), out var length))
        {
            throw new InvalidDataException("no Content-Length");
        }

        var start = end + 4;
        if (length > (ulong)(MaxRequest - start))
        {
            throw new InvalidDataException("request too large");
        }

        while (data.Count < start + (int)length)
        {
            await FillAsync().ConfigureAwait(false);
        }

        return data.Span.Slice(start, (int)length).ToArray();

        async Task FillAsync()
        {
            if (data.Count > MaxRequest)
            {
                throw new InvalidDataException("request too large");
            }

            var count = await stream.ReadAsync(data.GetMemory(4096), cancellationToken).ConfigureAwait(false);
            if (count == 0)
            {
                throw new EndOfStreamException("the client closed the connection in its request");
            }

            data.Advance(count);
        }
    }

    /// <summary>The Kerberos message of a <c>KDC-PROXY-MESSAGE</c>, after its length (4 bytes).</summary>
    internal static byte[] Decode(byte[] message)
    {
        var sequence = new AsnReader(message, AsnEncodingRules.DER).ReadSequence();
        var kerberos = sequence.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadOctetString();
        return kerberos.Length >= 4
            ? kerberos
            : throw new InvalidDataException("a Kerberos message without its length");
    }

    internal static byte[] Encode(byte[] kerberos)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
        {
            writer.WriteOctetString(kerberos);
        }

        return writer.Encode();
    }

    /// <summary>Serves a request, then closes the connection.</summary>
    internal async Task ServeAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        if (certificate is not null)
        {
            var tls = new TlsStream(stream);
            stream = tls;
            var options = new SslServerAuthenticationOptions
            {
                ServerCertificateContext = certificate,

                // Windows would also resume its sessions with another server of this process, which asks for certificates.
                AllowTlsResume = false,
            };

            // Windows may refuse TLS to a user whom the caller impersonates.
            await ProcessUser.RunAsync(() => tls.AuthenticateAsServerAsync(options, timeout.Token))
                .ConfigureAwait(false);
        }

        await using (stream.ConfigureAwait(false))
        {
            var (status, body) = await AnswerAsync(stream, timeout.Token).ConfigureAwait(false);
            var head = $"HTTP/1.1 {(int)status} {status}\r\nContent-Type: application/kerberos\r\n"
                + $"Content-Length: {body.Length}\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync((byte[])[.. Encoding.ASCII.GetBytes(head), .. body], timeout.Token)
                .ConfigureAwait(false);
            await stream.FlushAsync(timeout.Token).ConfigureAwait(false);

            // A request that was refused may not have been read to its end.
            await LastWrites.CloseAsync(stream, null, null, timeout.Token).ConfigureAwait(false);
        }
    }

    private async Task<(HttpStatusCode Status, byte[] Body)> AnswerAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        byte[] request;
        try
        {
            request = Decode(await ReadRequestAsync(stream, cancellationToken).ConfigureAwait(false));
        }
        catch (Exception e) when (e is IOException or InvalidDataException or AsnContentException)
        {
            return (HttpStatusCode.BadRequest, []);
        }

        try
        {
            return (HttpStatusCode.OK, Encode(await ForwardAsync(request, cancellationToken).ConfigureAwait(false)));
        }
        catch (Exception e) when (e is IOException or InvalidDataException or SocketException)
        {
            return (HttpStatusCode.BadGateway, []);
        }
    }

    private async Task<byte[]> ForwardAsync(byte[] request, CancellationToken cancellationToken)
    {
        using var client = new TcpClient();

        // Windows finds no name for a user who is only identified.
        await ProcessUser.RunAsync(() => client.ConnectAsync(kdcHost, kdcPort, cancellationToken).AsTask())
            .ConfigureAwait(false);
        var kdc = client.GetStream();
        await kdc.WriteAsync(request, cancellationToken).ConfigureAwait(false);
        var length = new byte[4];
        await kdc.ReadExactlyAsync(length, cancellationToken).ConfigureAwait(false);
        var size = BinaryPrimitives.ReadUInt32BigEndian(length);
        if (size > MaxReply)
        {
            throw new InvalidDataException("the reply of the KDC is too large");
        }

        var reply = new byte[4 + size];
        length.CopyTo(reply, 0);
        await kdc.ReadExactlyAsync(reply.AsMemory(4), cancellationToken).ConfigureAwait(false);
        Interlocked.Increment(ref _requests);
        return reply;
    }
}
