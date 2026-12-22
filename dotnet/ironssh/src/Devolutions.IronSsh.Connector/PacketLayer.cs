using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>The binary packet layer: sequence numbers, framing, packet protection and compression.</summary>
internal sealed class PacketLayer : IDisposable
{
    /// <summary>
    /// The packets one key may protect either way before a key exchange is due, as in OpenSSH: the 32-bit sequence number
    /// must not come round (RFC 4344 section 3.1).
    /// </summary>
    internal const long MaxPacketsPerKey = 1L << 31;

    private readonly WireWriter _writer = new(1024);
    private readonly byte[] _padding = new byte[Framing.MaxPadding];
    private readonly Direction _outgoing = new();
    private readonly Direction _incoming = new();
    private Compressor? _compressor;
    private Decompressor? _decompressor;
    private bool _authenticated;

    /// <summary>Whether the keys protected so many packets that they must be replaced.</summary>
    public bool AreKeysWorn => Math.Max(_outgoing.Packets, _incoming.Packets) >= MaxPacketsPerKey;

    /// <summary>For tests of <see cref="AreKeysWorn"/>.</summary>
    internal void SetPacketCounts(long sent, long received)
    {
        _outgoing.Packets = sent;
        _incoming.Packets = received;
    }

    /// <summary>Frames and protects one payload, and adds it to <paramref name="output"/>.</summary>
    public void Send(ReadOnlySpan<byte> payload, ByteQueue output)
    {
        if (_compressor is not null)
        {
            payload = _compressor.Compress(payload);
        }

        var framing = _outgoing.Cipher.Framing;
        var padding = _padding.AsSpan(0, framing.PaddingLength(payload.Length));
        RandomNumberGenerator.Fill(padding);
        _writer.Clear();
        framing.Write(_writer, payload, padding);
        _writer.WriteZeros(framing.MacLength);
        _outgoing.Cipher.Seal(_outgoing.SequenceNumber, _writer.Patch(0, _writer.Length));
        _outgoing.Advance();
        output.Append(_writer.WrittenSpan);
    }

    /// <summary>
    /// Takes one whole packet from the start of <paramref name="input"/>; false when it does not hold one yet.
    /// </summary>
    public bool TryReceive(ByteQueue input, out uint sequenceNumber, out byte[] payload)
    {
        sequenceNumber = _incoming.SequenceNumber;
        payload = [];
        if (input.Length < Framing.LengthSize)
        {
            return false;
        }

        var framing = _incoming.Cipher.Framing;
        var length = framing.WireLength(_incoming.Cipher.ReadLength(sequenceNumber, input.Span[..Framing.LengthSize]));
        if (input.Length < length)
        {
            return false;
        }

        var packet = input.Take(length);
        _incoming.Cipher.Open(sequenceNumber, packet);
        var plaintext = Framing.GetPayload(packet.AsSpan(0, length - framing.MacLength));
        payload = _decompressor is null ? plaintext.ToArray() : _decompressor.Decompress(plaintext);
        _incoming.Advance();
        return true;
    }

    /// <summary>Switches the outgoing direction to new keys, right after sending <c>SSH_MSG_NEWKEYS</c>.</summary>
    public void SetOutgoing(PacketCipher cipher, Compression compression, bool resetSequenceNumber)
    {
        _outgoing.SetCipher(cipher, compression, resetSequenceNumber);
        _compressor?.Dispose();
        _compressor = compression.IsActive(_authenticated) ? new Compressor() : null;
    }

    /// <summary>Switches the incoming direction to new keys, right after receiving <c>SSH_MSG_NEWKEYS</c>.</summary>
    public void SetIncoming(PacketCipher cipher, Compression compression, bool resetSequenceNumber)
    {
        _incoming.SetCipher(cipher, compression, resetSequenceNumber);
        _decompressor?.Dispose();
        _decompressor = compression.IsActive(_authenticated) ? new Decompressor() : null;
    }

    /// <summary>The user is authenticated: delayed compression starts both ways.</summary>
    public void SetAuthenticated()
    {
        _authenticated = true;
        if (_outgoing.Compression.IsActive(true))
        {
            _compressor ??= new Compressor();
        }

        if (_incoming.Compression.IsActive(true))
        {
            _decompressor ??= new Decompressor();
        }
    }

    public void Dispose()
    {
        _outgoing.Cipher.Dispose();
        _incoming.Cipher.Dispose();
        _compressor?.Dispose();
        _decompressor?.Dispose();
        _writer.Clear();
    }

    private sealed class Direction
    {
        public PacketCipher Cipher { get; private set; } = PacketCipher.None;

        public Compression Compression { get; private set; }

        public uint SequenceNumber { get; private set; }

        /// <summary>The packets protected with the current keys.</summary>
        public long Packets { get; set; }

        public void Advance()
        {
            SequenceNumber = unchecked(SequenceNumber + 1);
            Packets++;
        }

        public void SetCipher(PacketCipher cipher, Compression compression, bool resetSequenceNumber)
        {
            Cipher.Dispose();
            Cipher = cipher;
            Compression = compression;
            Packets = 0;
            if (resetSequenceNumber)
            {
                SequenceNumber = 0;
            }
        }
    }
}
