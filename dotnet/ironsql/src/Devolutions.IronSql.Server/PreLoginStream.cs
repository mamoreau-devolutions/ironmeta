using System.Buffers.Binary;
using System.Net.Security;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>
/// What is under the TLS of a server. With TDS 7.x the handshake travels in PRELOGIN packets ([MS-TDS] 2.2.6.5,
/// 3.2.5.2), and once it is done TLS records are on the transport itself.
/// </summary>
/// <remarks>
/// Outside PRELOGIN packets, TLS gets one record at a time and nothing past it. So each read of the TLS stream returns
/// the data of one record, whose layout can be checked; and with login-only encryption, the clear text that follows the
/// first packet of LOGIN7 is not swallowed.
/// </remarks>
internal sealed class PreLoginStream(Stream inner) : Stream
{
    private const int RecordHeaderSize = 5;

    private readonly byte[] _header = new byte[PacketHeader.Size];
    private readonly byte[] _recordHeader = new byte[RecordHeaderSize];
    private readonly WireWriter _handshake = new();
    private byte? _peeked;
    private bool _wrapping;
    private bool _tls;
    private int _packetLeft;
    private int _recordHeaderFilled;
    private int _recordLeft;
    private byte _packetId = 1;

    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>The first byte of the connection, which stays to be read; null when the client sent nothing.</summary>
    public async ValueTask<byte?> PeekAsync(CancellationToken cancellationToken)
    {
        var one = new byte[1];
        if (await inner.ReadAsync(one, cancellationToken).ConfigureAwait(false) == 1)
        {
            _peeked = one[0];
        }

        return _peeked;
    }

    /// <summary>Starts TLS here, its handshake <paramref name="inPreLogin"/> packets or not.</summary>
    public void StartTls(bool inPreLogin)
    {
        _wrapping = inPreLogin;
        _tls = true;
    }

    /// <summary>The handshake is done: what is left of it goes out, and records follow.</summary>
    public async ValueTask EndHandshakeAsync(CancellationToken cancellationToken)
    {
        await FlushAsync(cancellationToken).ConfigureAwait(false);
        _wrapping = false;
    }

    /// <summary>The clear text follows.</summary>
    public void EndTls() => _tls = false;

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        if (_handshake.Length > 0)
        {
            await FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        if (_wrapping || _packetLeft > 0)
        {
            return await ReadPacketAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        if (_tls)
        {
            var limit = _recordLeft > 0 ? _recordLeft : RecordHeaderSize - _recordHeaderFilled;
            buffer = buffer[..Math.Min(buffer.Length, limit)];
        }

        int read;
        if (_peeked is { } first)
        {
            buffer.Span[0] = first;
            _peeked = null;
            read = 1;
        }
        else
        {
            read = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        if (_tls)
        {
            FollowRecord(buffer.Span[..read]);
        }

        return read;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (!_wrapping)
        {
            return inner.WriteAsync(buffer, cancellationToken);
        }

        // What TLS sends at once makes one message: it waits for the flush, or for the next read.
        _handshake.WriteBytes(buffer.Span);
        return ValueTask.CompletedTask;
    }

    public override async Task FlushAsync(CancellationToken cancellationToken)
    {
        if (_handshake.Length > 0)
        {
            var packets = new WireWriter(_handshake.Length + PacketHeader.Size);
            Packet.WriteMessage(
                packets,
                PacketType.PreLogin,
                _handshake.WrittenSpan,
                Packet.DefaultSize,
                PacketStatus.None,
                ref _packetId);
            _handshake.Clear();
            await inner.WriteAsync(packets.WrittenMemory, cancellationToken).ConfigureAwait(false);
        }

        await inner.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <summary>
    /// Nothing to do: <see cref="SslStream"/> calls this when it is disposed of, long after its last flush.
    /// </summary>
    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    private async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        while (_packetLeft == 0)
        {
            var filled = await inner
                .ReadAtLeastAsync(_header, _header.Length, throwOnEndOfStream: false, cancellationToken)
                .ConfigureAwait(false);
            if (filled == 0)
            {
                return 0;
            }

            if (filled < _header.Length)
            {
                throw new EndOfStreamException("the client left in the middle of the TLS handshake");
            }

            var header = PacketHeader.Decode(_header);
            if (header.Type is not (PacketType.PreLogin or PacketType.TabularResult))
            {
                throw new SqlProtocolException($"unexpected {header.Type} packet during the TLS handshake");
            }

            _packetLeft = header.PayloadLength;
        }

        var read = await inner.ReadAsync(buffer[..Math.Min(buffer.Length, _packetLeft)], cancellationToken)
            .ConfigureAwait(false);
        if (read == 0)
        {
            throw new EndOfStreamException("the client left in the middle of the TLS handshake");
        }

        _packetLeft -= read;
        return read;
    }

    private void FollowRecord(ReadOnlySpan<byte> bytes)
    {
        if (_recordLeft > 0)
        {
            _recordLeft -= bytes.Length;
            return;
        }

        bytes.CopyTo(_recordHeader.AsSpan(_recordHeaderFilled));
        _recordHeaderFilled += bytes.Length;
        if (_recordHeaderFilled == RecordHeaderSize)
        {
            _recordHeaderFilled = 0;
            _recordLeft = BinaryPrimitives.ReadUInt16BigEndian(_recordHeader.AsSpan(3));
        }
    }
}
