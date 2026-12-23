using System.Buffers.Binary;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>Where the packets of a connection, or of one of its MARS sessions, come from and go.</summary>
internal interface IPacketStream
{
    /// <summary>Reads some bytes; 0 when the client sends no more.</summary>
    ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken);

    /// <summary>Sends one packet, by itself.</summary>
    ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken);

    /// <summary>Says that nothing more will be sent.</summary>
    ValueTask CloseAsync(CancellationToken cancellationToken);
}

/// <summary>The bytes of a connection, in TLS or not.</summary>
/// <remarks>
/// SQL Server reads one packet per TLS record: a record that holds a part of a packet, or more than one, ends the
/// connection (error 4014) or leaves it waiting. This refuses such a record too, so that a client or a gateway that
/// joins or splits packets fails here as it would in production.
/// </remarks>
internal sealed class ServerTransport(Stream stream, SqlServerOptions options) : IPacketStream, IDisposable
{
    /// <summary>The first byte of TLS, which TDS 8.0 starts with.</summary>
    public const byte TlsHandshakeRecord = 0x16;

    private const int MaxRecordLength = 16 * 1024;

    private readonly PreLoginStream _raw = new(stream);
    private readonly byte[] _record = new byte[MaxRecordLength];
    private TlsStream? _tls;
    private int _recordStart;
    private int _recordEnd;
    private long _received;

    /// <summary>Whether the client knows that nothing more comes. Not every stream can tell, short of closing.</summary>
    public bool HasEnded { get; private set; }

    /// <summary>How much came from the client, to see whether it goes on.</summary>
    public long Received => Interlocked.Read(ref _received);

    public ValueTask<byte?> PeekAsync(CancellationToken cancellationToken) => _raw.PeekAsync(cancellationToken);

    /// <param name="certificate">Null when the server has none: it refuses the client.</param>
    public async ValueTask AcceptTlsAsync(
        ServerCertificate? certificate,
        bool inPreLogin,
        CancellationToken cancellationToken)
    {
        if (_tls is not null)
        {
            throw new InvalidOperationException("TLS is already in use");
        }

        if (certificate is null)
        {
            throw new SqlProtocolException("the client asks for TLS, but the server has no certificate");
        }

        _raw.StartTls(inPreLogin);
        _tls = new TlsStream(_raw, leaveTransportOpen: true);
        var authentication = new SslServerAuthenticationOptions
        {
            ServerCertificateContext = certificate.Context,

            // Clients do not use TLS 1.3 in PRELOGIN packets.
            EnabledSslProtocols = inPreLogin ? SslProtocols.Tls12 : SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,

            // With TLS 1.3, tickets would follow the handshake.
            AllowTlsResume = false,
        };
        if (!inPreLogin)
        {
            authentication.ApplicationProtocols = [new SslApplicationProtocol(TdsVersion.Tds8Alpn.ToArray())];
        }

        // Windows may refuse TLS to a user whom the caller impersonates.
        await ProcessUser.RunAsync(() => _tls.AuthenticateAsServerAsync(authentication, cancellationToken)).ConfigureAwait(false);
        await _raw.EndHandshakeAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Goes on without TLS; nothing to do when that is already so.</summary>
    public void DisableTls()
    {
        if (_recordStart != _recordEnd)
        {
            throw new SqlProtocolException("data after the first packet of LOGIN7 in its TLS record");
        }

        _tls?.Dispose();
        _tls = null;
        _raw.EndTls();
    }

    public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (_tls is null)
        {
            var count = await _raw.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            Interlocked.Add(ref _received, count);
            return count;
        }

        if (_recordStart == _recordEnd)
        {
            _recordStart = 0;
            _recordEnd = await _tls.ReadAsync(_record, cancellationToken).ConfigureAwait(false);
            if (_recordEnd == 0)
            {
                return 0;
            }

            Interlocked.Add(ref _received, _recordEnd);
            CheckRecord(_record.AsSpan(0, _recordEnd));
        }

        var length = Math.Min(buffer.Length, _recordEnd - _recordStart);
        _record.AsSpan(_recordStart, length).CopyTo(buffer.Span);
        _recordStart += length;
        return length;
    }

    public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
    {
        // One write, so one TLS record.
        Stream target = _tls is null ? _raw : _tls;
        await target.WriteAsync(packet, cancellationToken).ConfigureAwait(false);
        await target.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask CloseAsync(CancellationToken cancellationToken)
    {
        // A client that does not take the end of TLS is gone, or does not read.
        HasEnded = (_tls is null || await LastWrites.EndWritingAsync(_tls, cancellationToken).ConfigureAwait(false))
            && await LastWrites.EndWritingAsync(stream, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// After <see cref="CloseAsync"/>, when nobody reads any more: gives the client the time to get what was written last, and to
    /// close.
    /// </summary>
    public async Task DrainAsync(CancellationToken cancellationToken)
    {
        if (!HasEnded)
        {
            return;
        }

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var dropping = LastWrites.DropAsync(stream, null, () => Interlocked.Increment(ref _received), stop.Token);
        await LastWrites.WaitAsync(dropping, () => Received, cancellationToken).ConfigureAwait(false);
        await stop.CancelAsync().ConfigureAwait(false);
    }

    public void Dispose()
    {
        _tls?.Dispose();
        stream.Dispose();
    }

    private void CheckRecord(ReadOnlySpan<byte> record)
    {
        long? declared = record switch
        {
            [SmpHeader.Smid, ..] when record.Length >= SmpHeader.Size =>
                BinaryPrimitives.ReadUInt32LittleEndian(record[4..]),
            _ when record.Length >= PacketHeader.Size => BinaryPrimitives.ReadUInt16BigEndian(record[2..]),
            _ => null,
        };
        var layout = new ClientRecord(record.Length, declared);
        options.OnClientRecord?.Invoke(layout);
        if (options.RequireOnePacketPerTlsRecord && !layout.IsOnePacket)
        {
            throw new SqlProtocolException(
                $"a TLS record of {record.Length} bytes does not hold exactly one packet, which declares " +
                $"{declared?.ToString() ?? "no"} bytes: SQL Server reads one packet per TLS record");
        }
    }
}
