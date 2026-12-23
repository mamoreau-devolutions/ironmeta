#if NET9_0_OR_GREATER
using System.Net.Quic;
using System.Net.Security;
using System.Runtime.Versioning;

namespace Devolutions.IronSmb.Connector;

/// <summary>
/// SMB over QUIC ([MS-SMB2] 2.1): SMB 3.1.1 on one bidirectional stream of a QUIC connection, with the framing of
/// direct TCP. TLS 1.3 authenticates the server by its certificate, and the session is authenticated as over TCP.
/// </summary>
/// <remarks>It needs MsQuic, which .NET has on Windows, and finds on Linux when it is installed.</remarks>
[SupportedOSPlatform("windows")]
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
public static class SmbQuic
{
    /// <summary>The UDP port of SMB over QUIC.</summary>
    public const int DefaultPort = 443;

    /// <summary>What TLS negotiates for SMB (ALPN).</summary>
    public static SslApplicationProtocol ApplicationProtocol { get; } = new("smb");

    /// <summary>The stream of a connection, which closes the connection with itself.</summary>
    /// <param name="connection">A connection that carries nothing else.</param>
    /// <param name="stream">Its stream.</param>
    public static Stream AsStream(QuicConnection connection, QuicStream stream)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(stream);
        return new ConnectionStream(connection, stream);
    }

    private sealed class ConnectionStream(QuicConnection connection, QuicStream stream) : Stream, IEndingStream
    {
        private int _disposed;

        public override bool CanRead => stream.CanRead;

        public override bool CanWrite => stream.CanWrite;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            stream.ReadAsync(buffer, cancellationToken);

        public override Task<int> ReadAsync(
            byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            stream.ReadAsync(buffer, offset, count, cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => stream.Read(buffer, offset, count);

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            stream.WriteAsync(buffer, cancellationToken);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            stream.WriteAsync(buffer, offset, count, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) => stream.Write(buffer, offset, count);

        public override void Flush() => stream.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => stream.FlushAsync(cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public async Task EndWritingAsync(CancellationToken cancellationToken)
        {
            // The end of the connection would drop what the peer did not acknowledge.
            stream.CompleteWrites();
            await stream.WritesClosed.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        public async Task WaitForPeerAsync(CancellationToken cancellationToken)
        {
            // The peer that did not read yet what it acknowledged loses it with the connection. This fails when it closes
            // that, and at once for a client, which expects no stream: a server ends its own last.
            var other = await connection.AcceptInboundStreamAsync(cancellationToken).ConfigureAwait(false);
            await other.DisposeAsync().ConfigureAwait(false);
        }

        public override async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                // The connection first: the stream would wait for a peer that is gone.
                await connection.DisposeAsync().ConfigureAwait(false);
                await stream.DisposeAsync().ConfigureAwait(false);
            }

            GC.SuppressFinalize(this);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                // QUIC closes with a message to the peer: that is not to wait for here.
                _ = DisposeAsync().AsTask();
            }

            base.Dispose(disposing);
        }
    }
}
#endif
