using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace Devolutions.IronSsh;

/// <summary>
/// The server side of the SOCKS handshake, for dynamic forwarding: SOCKS5 (RFC 1928, <c>CONNECT</c> without authentication),
/// SOCKS4 and SOCKS4a.
/// </summary>
/// <param name="Version">4 or 5.</param>
/// <param name="Host">A host name or an IP address.</param>
/// <param name="Port">The port to connect to.</param>
internal sealed record SocksRequest(byte Version, string Host, ushort Port)
{
    private const byte Socks4 = 4;
    private const byte Socks5 = 5;
    private const byte Connect = 1;
    private const byte NoAuthentication = 0;
    private const byte NoAcceptableMethod = 0xff;
    private const byte ConnectionRefused = 5;
    private const byte CommandNotSupported = 7;
    private const byte AddressNotSupported = 8;

    /// <summary>The longest SOCKS4 user ID or host name accepted.</summary>
    private const int MaxField = 255;

    /// <summary>How long a client may take to say where to connect: one that never does would keep its connection for good.</summary>
    private static readonly TimeSpan s_limit = TimeSpan.FromSeconds(30);

    private static readonly UTF8Encoding s_utf8 = new(false, true);

    /// <summary>
    /// Reads a handshake up to the destination. A request that cannot be served is answered with the refusal of the protocol,
    /// and reported as an <see cref="InvalidDataException"/>. A client that takes longer than <paramref name="limit"/>, 30
    /// seconds by default, is an <see cref="OperationCanceledException"/>.
    /// </summary>
    public static async Task<SocksRequest> AcceptAsync(
        Stream stream, CancellationToken cancellationToken, TimeSpan? limit = null)
    {
        using var ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        ending.CancelAfter(limit ?? s_limit);
        return await ReadRequestAsync(stream, ending.Token).ConfigureAwait(false);
    }

    private static async Task<SocksRequest> ReadRequestAsync(Stream stream, CancellationToken cancellationToken) =>
        await ReadByteAsync(stream, cancellationToken).ConfigureAwait(false) switch
        {
            Socks5 => await AcceptSocks5Async(stream, cancellationToken).ConfigureAwait(false),
            Socks4 => await AcceptSocks4Async(stream, cancellationToken).ConfigureAwait(false),
            _ => throw new InvalidDataException("Not a SOCKS4 or SOCKS5 client."),
        };

    /// <summary>Tells the client whether the connection is made; if so, the stream then carries its data.</summary>
    public ValueTask ReplyAsync(Stream stream, bool granted, CancellationToken cancellationToken) => stream.WriteAsync(
        Version == Socks4
            ? new byte[] { 0, (byte)(granted ? 0x5a : 0x5b), 0, 0, 0, 0, 0, 0 }
            : CreateSocks5Reply(granted ? (byte)0 : ConnectionRefused),
        cancellationToken);

    /// <summary>A reply with the bound address 0.0.0.0:0: that of the server is not known here.</summary>
    private static byte[] CreateSocks5Reply(byte code) => [Socks5, code, 0, 1, 0, 0, 0, 0, 0, 0];

    private static async Task<SocksRequest> AcceptSocks5Async(Stream stream, CancellationToken cancellationToken)
    {
        var count = await ReadByteAsync(stream, cancellationToken).ConfigureAwait(false);
        var methods = await ReadAsync(stream, count, cancellationToken).ConfigureAwait(false);
        if (!methods.Contains(NoAuthentication))
        {
            await stream.WriteAsync(new byte[] { Socks5, NoAcceptableMethod }, cancellationToken).ConfigureAwait(false);
            throw new InvalidDataException("The SOCKS5 client requires authentication.");
        }

        await stream.WriteAsync(new byte[] { Socks5, NoAuthentication }, cancellationToken).ConfigureAwait(false);
        var header = await ReadAsync(stream, 4, cancellationToken).ConfigureAwait(false);
        if (header[0] != Socks5)
        {
            throw new InvalidDataException("Bad version of the SOCKS5 request.");
        }

        string host;
        switch (header[3])
        {
            case 1:
                host = new IPAddress(await ReadAsync(stream, 4, cancellationToken).ConfigureAwait(false)).ToString();
                break;
            case 3:
                var length = await ReadByteAsync(stream, cancellationToken).ConfigureAwait(false);
                host = Decode(await ReadAsync(stream, length, cancellationToken).ConfigureAwait(false));
                break;
            case 4:
                host = new IPAddress(await ReadAsync(stream, 16, cancellationToken).ConfigureAwait(false)).ToString();
                break;
            default:
                await stream.WriteAsync(CreateSocks5Reply(AddressNotSupported), cancellationToken).ConfigureAwait(false);
                throw new InvalidDataException("Unknown SOCKS5 address type.");
        }

        var port = await ReadAsync(stream, 2, cancellationToken).ConfigureAwait(false);
        if (header[1] != Connect)
        {
            await stream.WriteAsync(CreateSocks5Reply(CommandNotSupported), cancellationToken).ConfigureAwait(false);
            throw new InvalidDataException("Only the SOCKS CONNECT command is supported.");
        }

        return new SocksRequest(Socks5, host, BinaryPrimitives.ReadUInt16BigEndian(port));
    }

    private static async Task<SocksRequest> AcceptSocks4Async(Stream stream, CancellationToken cancellationToken)
    {
        // The command, the port and the address.
        var header = await ReadAsync(stream, 7, cancellationToken).ConfigureAwait(false);
        await ReadFieldAsync(stream, cancellationToken).ConfigureAwait(false);

        // SOCKS4a: 0.0.0.x, x not 0, means that a host name follows.
        var host = header is [_, _, _, 0, 0, 0, not 0]
            ? Decode(await ReadFieldAsync(stream, cancellationToken).ConfigureAwait(false))
            : new IPAddress(header.AsSpan(3)).ToString();
        var request = new SocksRequest(Socks4, host, BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(1)));
        if (header[0] != Connect)
        {
            await request.ReplyAsync(stream, false, cancellationToken).ConfigureAwait(false);
            throw new InvalidDataException("Only the SOCKS CONNECT command is supported.");
        }

        return request;
    }

    private static string Decode(byte[] name)
    {
        try
        {
            return s_utf8.GetString(name);
        }
        catch (DecoderFallbackException e)
        {
            throw new InvalidDataException("The SOCKS host name is not UTF-8.", e);
        }
    }

    /// <summary>A field that ends with a zero byte.</summary>
    private static async Task<byte[]> ReadFieldAsync(Stream stream, CancellationToken cancellationToken)
    {
        var field = new List<byte>();
        while (await ReadByteAsync(stream, cancellationToken).ConfigureAwait(false) is var value and not 0)
        {
            if (field.Count == MaxField)
            {
                throw new InvalidDataException("SOCKS4 field too long.");
            }

            field.Add(value);
        }

        return [.. field];
    }

    private static async Task<byte> ReadByteAsync(Stream stream, CancellationToken cancellationToken) =>
        (await ReadAsync(stream, 1, cancellationToken).ConfigureAwait(false))[0];

    private static async Task<byte[]> ReadAsync(Stream stream, int count, CancellationToken cancellationToken)
    {
        var buffer = new byte[count];
        await stream.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
        return buffer;
    }
}
