using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>
/// The stream under TLS. With TDS 7.x, the records of the handshake travel in PRELOGIN packets ([MS-TDS] 2.2.6.5, 3.2.5.2),
/// and in the packets the server answers with; once it is over, records travel on the connection itself.
/// </summary>
/// <param name="wrapping">False for TDS 8.0, where nothing is wrapped.</param>
internal sealed class PreLoginStream(Stream connection, bool wrapping) : Stream
{
    private readonly byte[] _header = new byte[PacketHeader.Size];
    private readonly WireWriter _unframed = new();
    private readonly ReadAhead _ahead = new(connection);
    private bool _wrapping = wrapping;
    private bool _detached;

    /// <summary>What is left of the packet being read.</summary>
    private int _remaining;
    private byte _packetId = 1;

    public override bool CanRead => !_detached;

    public override bool CanWrite => !_detached;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>The handshake is over: what is left of it goes out, and the rest is not wrapped.</summary>
    public async ValueTask StopWrapping(bool async)
    {
        await WriteFlight(async, CancellationToken.None).ConfigureAwait(false);
        _wrapping = false;
    }

    /// <summary>
    /// Cuts TLS from the connection, which goes on in clear (login-only encryption): nothing TLS would still write, to
    /// close, gets there.
    /// </summary>
    public void Detach() => _detached = true;

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        ThrowIfDetached();
        BeforeRead(async: false, default).GetAwaiter().GetResult();
        if (_remaining == 0)
        {
            return _wrapping ? 0 : _ahead.Read(buffer);
        }

        // SslStream waits for data with empty reads.
        return buffer.IsEmpty ? 0 : Received(connection.Read(buffer[..Math.Min(buffer.Length, _remaining)]));
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfDetached();
        await BeforeRead(async: true, cancellationToken).ConfigureAwait(false);
        if (_remaining == 0)
        {
            return _wrapping ? 0 : await _ahead.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        var part = buffer[..Math.Min(buffer.Length, _remaining)];
        return part.IsEmpty ? 0 : Received(await connection.ReadAsync(part, cancellationToken).ConfigureAwait(false));
    }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ThrowIfDetached();
        if (_wrapping)
        {
            _unframed.WriteBytes(buffer);
        }
        else
        {
            connection.Write(buffer);
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfDetached();
        if (!_wrapping)
        {
            return connection.WriteAsync(buffer, cancellationToken);
        }

        _unframed.WriteBytes(buffer.Span);
        return ValueTask.CompletedTask;
    }

    public override void Flush()
    {
        if (_detached)
        {
            return; // TLS flushes when it closes.
        }

        WriteFlight(async: false, default).GetAwaiter().GetResult();
        connection.Flush();
    }

    public override async Task FlushAsync(CancellationToken cancellationToken)
    {
        ThrowIfDetached();
        await WriteFlight(async: true, cancellationToken).ConfigureAwait(false);
        await connection.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>
    /// A flight of the handshake is one message, however many writes it took: it goes out on flush, or before TLS reads.
    /// </summary>
    private async ValueTask WriteFlight(bool async, CancellationToken cancellationToken)
    {
        if (_unframed.Length == 0)
        {
            return;
        }

        var writer = new WireWriter(_unframed.Length + (4 * PacketHeader.Size));
        Packet.WriteMessage(
            writer,
            PacketType.PreLogin,
            _unframed.WrittenSpan,
            Packet.DefaultSize,
            PacketStatus.None,
            ref _packetId);
        _unframed.Clear();
        if (async)
        {
            await connection.WriteAsync(writer.WrittenMemory, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            connection.Write(writer.WrittenSpan);
        }
    }

    /// <summary>Sends what TLS wrote, then finds the next bytes of the handshake.</summary>
    private async ValueTask BeforeRead(bool async, CancellationToken cancellationToken)
    {
        await WriteFlight(async, cancellationToken).ConfigureAwait(false);
        while (_wrapping && _remaining == 0)
        {
            for (var filled = 0; filled < _header.Length;)
            {
                var read = async
                    ? await connection.ReadAsync(_header.AsMemory(filled), cancellationToken).ConfigureAwait(false)
                    : connection.Read(_header, filled, _header.Length - filled);
                if (read == 0)
                {
                    if (filled == 0)
                    {
                        return;
                    }

                    throw new EndOfStreamException("the connection ended inside a packet of the TLS handshake");
                }

                filled += read;
            }

            var header = PacketHeader.Decode(_header);
            if (header.Type is not (PacketType.PreLogin or PacketType.TabularResult))
            {
                throw new WireFormatException($"unexpected packet type {header.Type} during the TLS handshake");
            }

            _remaining = header.Length - PacketHeader.Size;
        }
    }

    private int Received(int count)
    {
        if (count == 0)
        {
            throw new EndOfStreamException("the connection ended inside a packet of the TLS handshake");
        }

        _remaining -= count;
        return count;
    }

    private void ThrowIfDetached()
    {
        if (_detached)
        {
            throw new IOException("TLS is over on this connection");
        }
    }
}
