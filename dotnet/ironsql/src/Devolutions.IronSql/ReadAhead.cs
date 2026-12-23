namespace Devolutions.IronSql;

/// <summary>
/// Reads a connection by whole segments, not by what is asked for. A server that ends a session tells why and resets the
/// connection right after, and Windows then drops what was received but not read yet: the reason would be lost between the
/// read of a header, or the empty read with which <see cref="System.Net.Security.SslStream"/> waits for data, and the next.
/// </summary>
internal sealed class ReadAhead(Stream connection)
{
    /// <summary>More than most packets.</summary>
    private const int Size = 8192;

    private byte[]? _buffer;
    private int _start;
    private int _end;

    /// <summary>Whether something was received that nobody asked for yet.</summary>
    public bool HasData => _start != _end;

    /// <summary>Reads; an empty <paramref name="buffer"/> only waits for data.</summary>
    public int Read(Span<byte> buffer)
    {
        if (!HasData)
        {
            if (buffer.Length >= Size)
            {
                return connection.Read(buffer);
            }

            _buffer ??= new byte[Size];
            Received(connection.Read(_buffer));
        }

        return Take(buffer);
    }

    /// <inheritdoc cref="Read"/>
    public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (!HasData)
        {
            if (buffer.Length >= Size)
            {
                return await connection.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            }

            _buffer ??= new byte[Size];
            Received(await connection.ReadAsync(_buffer, cancellationToken).ConfigureAwait(false));
        }

        return Take(buffer.Span);
    }

    private void Received(int count) => (_start, _end) = (0, count);

    private int Take(Span<byte> buffer)
    {
        var count = Math.Min(buffer.Length, _end - _start);
        _buffer.AsSpan(_start, count).CopyTo(buffer);
        _start += count;
        return count;
    }
}
