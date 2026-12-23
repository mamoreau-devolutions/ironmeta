using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Devolutions.IronWmi.WsMan;

/// <summary>
/// WinRM message encryption over HTTP ([MS-WSMV] 2.2.9.1): the SOAP envelope sealed with the security context
/// (SPNEGO/NTLM or Kerberos) in a <c>multipart/encrypted</c> body. Sealing itself belongs to the authentication
/// package; this class frames and unframes the sealed bytes.
/// </summary>
public static class Encryption
{
    private const string Boundary = "Encrypted Boundary";

    private static readonly byte[] LengthTag = "Length="u8.ToArray();
    private static readonly byte[] OctetStream = "application/octet-stream\r\n"u8.ToArray();
    private static readonly byte[] Closing = "--Encrypted Boundary"u8.ToArray();

    /// <summary>The security protocol of the encrypted body.</summary>
    public enum Protocol
    {
        /// <summary><c>application/HTTP-SPNEGO-session-encrypted</c> (Negotiate, NTLM).</summary>
        Spnego,

        /// <summary><c>application/HTTP-Kerberos-session-encrypted</c>.</summary>
        Kerberos,

        /// <summary><c>application/HTTP-CredSSP-session-encrypted</c>.</summary>
        CredSsp,
    }

    /// <summary>The MIME type of the protocol.</summary>
    public static string Name(Protocol protocol) => protocol switch
    {
        Protocol.Spnego => "application/HTTP-SPNEGO-session-encrypted",
        Protocol.Kerberos => "application/HTTP-Kerberos-session-encrypted",
        Protocol.CredSsp => "application/HTTP-CredSSP-session-encrypted",
        _ => throw new ArgumentOutOfRangeException(nameof(protocol)),
    };

    /// <summary>The <c>Content-Type</c> header of an encrypted request.</summary>
    public static string ContentType(Protocol protocol) =>
        $"multipart/encrypted;protocol=\"{Name(protocol)}\";boundary=\"{Boundary}\"";

    /// <summary>
    /// The body of an encrypted message: <paramref name="signature"/> is the security trailer (the token header produced
    /// by sealing) and <paramref name="sealedData"/> the encrypted envelope of <paramref name="plainLength"/> octets.
    /// </summary>
    public static byte[] Encode(
        Protocol protocol,
        long plainLength,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> sealedData)
    {
        var head = Encoding.UTF8.GetBytes(string.Create(
            CultureInfo.InvariantCulture,
            $"--{Boundary}\r\n\tContent-Type: {Name(protocol)}\r\n\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length={plainLength}\r\n--{Boundary}\r\n\tContent-Type: application/octet-stream\r\n"));
        var tail = Encoding.UTF8.GetBytes($"--{Boundary}--\r\n");
        var body = new byte[head.Length + 4 + signature.Length + sealedData.Length + tail.Length];
        var at = 0;
        head.CopyTo(body, at);
        at += head.Length;
        BinaryPrimitives.WriteUInt32LittleEndian(body.AsSpan(at), (uint)signature.Length);
        at += 4;
        signature.CopyTo(body.AsSpan(at));
        at += signature.Length;
        sealedData.CopyTo(body.AsSpan(at));
        at += sealedData.Length;
        tail.CopyTo(body, at);
        return body;
    }

    /// <summary>Splits the body of an encrypted response with one part.</summary>
    /// <exception cref="WsManException">The body is not a well-formed encrypted message.</exception>
    public static Encrypted Decode(ReadOnlyMemory<byte> body) => DecodeAt(body, 0).Part;

    /// <summary>
    /// Splits every part of an encrypted response (<c>multipart/x-multi-encrypted</c> when the message was sealed in
    /// several pieces, as CredSSP does past 16 KiB).
    /// </summary>
    /// <exception cref="WsManException">The body is not a well-formed encrypted message.</exception>
    public static List<Encrypted> DecodeAll(ReadOnlyMemory<byte> body)
    {
        var parts = new List<Encrypted>();
        var at = 0;
        while (Find(body.Span, LengthTag, at) >= 0)
        {
            var (part, next) = DecodeAt(body, at);
            parts.Add(part);
            at = next;
        }

        if (parts.Count == 0)
        {
            throw WsManException.Protocol("encrypted body: no part");
        }

        return parts;
    }

    private static int Find(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle, int from)
    {
        if (from > haystack.Length)
        {
            return -1;
        }

        var i = haystack[from..].IndexOf(needle);
        return i < 0 ? -1 : i + from;
    }

    private static WsManException Bad(string what) => WsManException.Protocol($"encrypted body: {what}");

    private static (Encrypted Part, int Next) DecodeAt(ReadOnlyMemory<byte> memory, int from)
    {
        var body = memory.Span;
        var tag = Find(body, LengthTag, from);
        if (tag < 0)
        {
            throw Bad("no OriginalContent length");
        }

        var at = tag + LengthTag.Length;
        var end = at;
        while (end < body.Length && body[end] is >= (byte)'0' and <= (byte)'9')
        {
            end++;
        }

        if (end == body.Length)
        {
            throw Bad("truncated");
        }

        if (end == at || !uint.TryParse(
                Encoding.ASCII.GetString(body[at..end]),
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out var plainLength))
        {
            throw Bad("bad length");
        }

        var octet = Find(body, OctetStream, end);
        if (octet < 0)
        {
            throw Bad("no octet-stream part");
        }

        var start = octet + OctetStream.Length;
        if (body.Length - start < 4)
        {
            throw Bad("short part");
        }

        var length = BinaryPrimitives.ReadUInt32LittleEndian(body[start..]);
        var dataStart = start + 4;
        if ((ulong)(body.Length - dataStart) < length)
        {
            throw Bad("signature longer than the part");
        }

        var signatureEnd = dataStart + (int)length;
        var stop = Find(body, Closing, signatureEnd);
        if (stop < 0)
        {
            throw Bad("no closing boundary");
        }

        var part = new Encrypted(
            memory[dataStart..signatureEnd],
            memory[signatureEnd..stop],
            plainLength);
        return (part, stop);
    }
}

/// <summary>An encrypted message received: the security trailer, the sealed envelope and its original length.</summary>
/// <param name="Signature">The security trailer.</param>
/// <param name="Sealed">The sealed envelope.</param>
/// <param name="PlainLength">The length of the envelope once unsealed.</param>
public readonly record struct Encrypted(ReadOnlyMemory<byte> Signature, ReadOnlyMemory<byte> Sealed, long PlainLength);
