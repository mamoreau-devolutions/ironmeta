using System.Buffers.Binary;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Connector;

/// <summary>SASL buffers (RFC 4422 section 3.7): a four-byte big-endian length, then the protected data.</summary>
public static class SaslBuffer
{
    public const int HeaderLength = 4;

    /// <summary>
    /// The largest buffer accepted by default: 10 MB, Active Directory's default <c>MaxReceiveBuffer</c>.
    /// </summary>
    public const int DefaultMaxLength = 10_485_760;

    /// <summary>More than what sealing adds to a message: 16 bytes for NTLM, under 100 for Kerberos.</summary>
    internal const int MaxSealOverhead = 256;

    /// <summary>
    /// The size of the buffer at the start of <paramref name="bytes"/>, header included; false while the header is
    /// incomplete. Refuses an empty buffer, or one over <paramref name="maximum"/> (header excluded).
    /// </summary>
    public static bool TryGetLength(ReadOnlySpan<byte> bytes, int maximum, out int length)
    {
        length = 0;
        if (!BinaryPrimitives.TryReadUInt32BigEndian(bytes, out var contents))
        {
            return false;
        }

        if (contents == 0 || contents > maximum || contents > int.MaxValue - HeaderLength)
        {
            throw new LdapFormatException($"SASL buffer of {contents} bytes (at most {maximum})");
        }

        length = HeaderLength + (int)contents;
        return true;
    }

    /// <summary>
    /// The largest buffer the other side accepts, from its part of the <c>GSSAPI</c> layer negotiation (RFC 4752
    /// section 3.3): the layers, then the size in three bytes. Without a size, no limit.
    /// </summary>
    internal static int PeerMaximum(ReadOnlySpan<byte> negotiation)
    {
        var size = (int)(BinaryPrimitives.ReadUInt32BigEndian(negotiation) & 0x00FF_FFFF);
        return size > 0 ? size : int.MaxValue;
    }

    /// <summary>
    /// Protects <paramref name="plaintext"/> in buffers of at most <paramref name="maximum"/> bytes (headers excluded):
    /// a message may span several.
    /// </summary>
    internal static byte[] Wrap(ReadOnlySpan<byte> plaintext, int maximum, SealFunction seal)
    {
        var chunkLength = Math.Max(1, maximum - MaxSealOverhead);
        var output = new MemoryStream(plaintext.Length + MaxSealOverhead);
        Span<byte> header = stackalloc byte[HeaderLength];
        while (!plaintext.IsEmpty)
        {
            var chunk = plaintext[..Math.Min(chunkLength, plaintext.Length)];
            var token = seal(chunk);
            BinaryPrimitives.WriteInt32BigEndian(header, token.Length);
            output.Write(header);
            output.Write(token);
            plaintext = plaintext[chunk.Length..];
        }

        return output.ToArray();
    }

    internal delegate byte[] SealFunction(ReadOnlySpan<byte> plaintext);
}

/// <summary>
/// The security layer a bind negotiated: encrypts outgoing messages, checks and decrypts incoming ones. Messages must
/// go through it in the order they are sent and received. One sender and one receiver may use it at the same time.
/// </summary>
public sealed class SaslLayer : IDisposable
{
    private readonly ISecurityContext _context;
    private readonly object _lock = new();
    private readonly int _maxSend;

    /// <param name="context">The complete security context. The layer owns it.</param>
    /// <param name="maxSend">The largest buffer the peer accepts, header excluded.</param>
    public SaslLayer(ISecurityContext context, int maxSend = int.MaxValue)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxSend);
        _context = context;
        _maxSend = maxSend;
    }

    /// <summary>The largest buffer accepted, header excluded.</summary>
    public int MaxBuffer { get; set; } = SaslBuffer.DefaultMaxLength;

    /// <summary>
    /// Protects one or more encoded messages and returns the bytes to send: one SASL buffer, or several when the peer
    /// accepts only smaller ones.
    /// </summary>
    public byte[] Wrap(ReadOnlySpan<byte> plaintext)
    {
        // Checked before sealing, which takes a sequence number: the peer would refuse every message after one sealed
        // and not sent.
        if (plaintext.Length > MaxBuffer - SaslBuffer.MaxSealOverhead)
        {
            throw new ArgumentException($"message too large: {plaintext.Length} bytes", nameof(plaintext));
        }

        lock (_lock)
        {
            return SaslBuffer.Wrap(plaintext, _maxSend, _context.Wrap);
        }
    }

    /// <summary>The size of the SASL buffer at the start of <paramref name="bytes"/>, header included.</summary>
    public bool TryGetLength(ReadOnlySpan<byte> bytes, out int length) =>
        SaslBuffer.TryGetLength(bytes, MaxBuffer, out length);

    /// <summary>
    /// Checks and decrypts one complete SASL buffer, header included. The plaintext holds one or more messages, the
    /// last of which may continue in the next buffer.
    /// </summary>
    public byte[] Unwrap(ReadOnlySpan<byte> buffer)
    {
        if (!TryGetLength(buffer, out var length) || length != buffer.Length)
        {
            throw new LdapProtocolException($"{buffer.Length} bytes are not one SASL buffer");
        }

        byte[] plaintext;
        bool encrypted;
        lock (_lock)
        {
            plaintext = _context.Unwrap(buffer[SaslBuffer.HeaderLength..], out encrypted);
        }

        return encrypted ? plaintext : throw new LdapProtocolException("a SASL buffer is signed but not encrypted");
    }

    public void Dispose() => _context.Dispose();
}
