using System.Net.Security;

namespace Devolutions.IronLdap;

/// <summary>
/// TLS that can end its writing while a read is in progress. An <see cref="SslStream"/> cannot: it reads under a lock
/// that <see cref="SslStream.ShutdownAsync"/> does not take, and the two at once corrupt the memory of the process, on
/// Linux and on Windows. Here the shutdown waits until no data is being decrypted, and holds back what arrives until it is done. As
/// ever, nothing may be written at the same time.
/// </summary>
/// <remarks>The test server is built with this file too.</remarks>
internal sealed class TlsStream : SslStream
{
    private readonly Gate _gate;

    public TlsStream(Stream transport)
        : this(new Gate(transport))
    {
    }

    private TlsStream(Gate gate)
        : base(gate, leaveInnerStreamOpen: false) => _gate = gate;

    /// <summary>
    /// The stream below, to read when TLS reads no more: Windows decrypts nothing once this side ended its writing.
    /// </summary>
    public Stream Transport => _gate.Inner;

    public override async Task ShutdownAsync()
    {
        Task sending;
        await _gate.Decrypting.WaitAsync().ConfigureAwait(false);
        try
        {
            sending = base.ShutdownAsync();
        }
        finally
        {
            _gate.Decrypting.Release();
        }

        await sending.ConfigureAwait(false);
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await _gate.Decrypting.WaitAsync(cancellationToken).ConfigureAwait(false);
        _gate.IsReading = true;
        try
        {
            return await base.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.IsReading = false;
            _gate.Decrypting.Release();
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    /// <summary>The transport. A read of TLS has <see cref="Decrypting"/> except while it waits for data here.</summary>
    private sealed class Gate(Stream inner) : Stream
    {
        /// <summary>Never disposed: a read may end after the stream.</summary>
        public SemaphoreSlim Decrypting { get; } = new(1);

        /// <summary>Whether a read is in progress, rather than the handshake. Changes under the semaphore.</summary>
        public bool IsReading { get; set; }

        public Stream Inner => inner;

        public override bool CanRead => inner.CanRead;

        public override bool CanWrite => inner.CanWrite;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (!IsReading)
            {
                return await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            }

            Decrypting.Release();
            try
            {
                return await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                await Decrypting.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            }
        }

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            inner.WriteAsync(buffer, offset, count, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override async ValueTask DisposeAsync()
        {
            await inner.DisposeAsync().ConfigureAwait(false);
            await base.DisposeAsync().ConfigureAwait(false);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
