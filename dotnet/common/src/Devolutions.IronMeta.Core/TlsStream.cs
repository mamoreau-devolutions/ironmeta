using System.Buffers;
using System.Net.Security;
using System.Runtime.Versioning;

namespace Devolutions.IronMeta.Core;

/// <summary>
/// An <see cref="SslStream"/> that can end its writing while a read is in progress. In a mere <see cref="SslStream"/>,
/// <see cref="ShutdownAsync"/> must not run at the same time as a read or a write: nothing in it keeps them apart, on any
/// system. Here the shutdown waits until a write is over and no data is being decrypted, and what arrives meanwhile waits for
/// it. All else is as in <see cref="SslStream"/>.
/// </summary>
/// <remarks>
/// A write that the peer does not take holds up the shutdown, and so does a read that answers a message of TLS itself, such as a
/// new key or another handshake. So whoever calls it gives it a time limit, then disposes the stream.
/// Windows decrypts nothing more once this side ended its writing: what the peer still sends is to be read from
/// <see cref="Transport"/>, and is of no use then but to see it end. <see cref="LastWrites"/> does both.
/// </remarks>
public sealed class TlsStream : SslStream
{
    private readonly Gate _gate;

    /// <summary>Held by a write until it is over. Never disposed: one may end after the stream.</summary>
    private readonly SemaphoreSlim _writes = new(1);

    private int _isReading;
    private int _isWriting;
    private volatile bool _isDisposed;

    /// <summary>TLS over <paramref name="transport"/>, which is disposed with it.</summary>
    public TlsStream(Stream transport)
        : this(transport, leaveTransportOpen: false)
    {
    }

    /// <summary>TLS over <paramref name="transport"/>.</summary>
    public TlsStream(Stream transport, bool leaveTransportOpen)
        : this(new Gate(transport ?? throw new ArgumentNullException(nameof(transport))), leaveTransportOpen)
    {
    }

    private TlsStream(Gate gate, bool leaveTransportOpen)
        : base(gate, leaveTransportOpen) => _gate = gate;

    /// <summary>The stream below.</summary>
    public Stream Transport => _gate.Inner;

    /// <summary>Whether <see cref="Transport"/> outlives this stream, so that it is not to be ended with it.</summary>
    internal bool LeavesTransportOpen => LeaveInnerStreamOpen;

    /// <inheritdoc/>
    public override async Task ShutdownAsync()
    {
        Task sending;
        await _writes.WaitAsync().ConfigureAwait(false);
        try
        {
            await _gate.Decrypting.WaitAsync().ConfigureAwait(false);
            try
            {
                // Uses the state of TLS before it returns, and only sends afterwards.
                sending = base.ShutdownAsync();
            }
            finally
            {
                _gate.Decrypting.Release();
            }
        }
        finally
        {
            _writes.Release();
        }

        await sending.ConfigureAwait(false);
    }

    /// <inheritdoc/>
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("windows")]
    [SupportedOSPlatform("freebsd")]
    public override async Task NegotiateClientCertificateAsync(CancellationToken cancellationToken = default)
    {
        // It reads and writes.
        Begin(ref _isReading, "read");
        try
        {
            Begin(ref _isWriting, "write");
            try
            {
                await _writes.WaitAsync(CancellationToken.None).ConfigureAwait(false);
                try
                {
                    await _gate.EnterAsync().ConfigureAwait(false);
                    try
                    {
                        await base.NegotiateClientCertificateAsync(cancellationToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        _gate.Leave();
                    }
                }
                finally
                {
                    _writes.Release();
                }
            }
            finally
            {
                Volatile.Write(ref _isWriting, 0);
            }
        }
        finally
        {
            Volatile.Write(ref _isReading, 0);
        }
    }

    // Every other way to read or write (single bytes, copies, exact lengths, the old Begin methods) comes down to these.

    /// <inheritdoc/>
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Begin(ref _isReading, "read");
        try
        {
            // Not for long, and data that is there already is given even to a cancelled read, as in the base class.
            await _gate.EnterAsync().ConfigureAwait(false);
            try
            {
                return await base.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _gate.Leave();
            }
        }
        finally
        {
            Volatile.Write(ref _isReading, 0);
        }
    }

    /// <inheritdoc/>
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    /// <inheritdoc/>
    public override int Read(byte[] buffer, int offset, int count)
    {
        Begin(ref _isReading, "read");
        try
        {
            _gate.Enter();
            try
            {
                return base.Read(buffer, offset, count);
            }
            finally
            {
                _gate.Leave();
            }
        }
        finally
        {
            Volatile.Write(ref _isReading, 0);
        }
    }

    /// <inheritdoc/>
    public override int Read(Span<byte> buffer)
    {
        // The base class of .NET 8 would call the other overload, and that of .NET 10 would not.
        var array = ArrayPool<byte>.Shared.Rent(buffer.Length);
        try
        {
            var count = Read(array, 0, buffer.Length);
            array.AsSpan(0, count).CopyTo(buffer);
            return count;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(array, clearArray: true);
        }
    }

    /// <inheritdoc/>
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Begin(ref _isWriting, "write");
        try
        {
            await _writes.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try
            {
                await base.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _writes.Release();
            }
        }
        finally
        {
            Volatile.Write(ref _isWriting, 0);
        }
    }

    /// <inheritdoc/>
    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count)
    {
        Begin(ref _isWriting, "write");
        try
        {
            _writes.Wait();
            try
            {
                base.Write(buffer, offset, count);
            }
            finally
            {
                _writes.Release();
            }
        }
        finally
        {
            Volatile.Write(ref _isWriting, 0);
        }
    }

    /// <inheritdoc/>
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        var array = ArrayPool<byte>.Shared.Rent(buffer.Length);
        try
        {
            buffer.CopyTo(array);
            Write(array, 0, buffer.Length);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(array, clearArray: true);
        }
    }

    /// <inheritdoc/>
    public override ValueTask DisposeAsync()
    {
        _isDisposed = true;
        return base.DisposeAsync();
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        // The base class has a finalizer, which runs even when the constructor threw: there is nothing to close then, and an
        // exception of it would end the process.
        if (_gate is null)
        {
            return;
        }

        _isDisposed = true;
        base.Dispose(disposing);
    }

    /// <summary>One read and one write at a time, as in the base class, which would only notice it once in the gate.</summary>
    private void Begin(ref int isBusy, string operation)
    {
        if (Interlocked.Exchange(ref isBusy, 1) != 0)
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            throw new NotSupportedException($"another {operation} is in progress on this TLS stream");
        }
    }

    /// <summary>
    /// The transport. A read of TLS has <see cref="Decrypting"/>, except while it waits for data here.
    /// </summary>
    private sealed class Gate(Stream inner) : Stream
    {
        /// <summary>Whether a read has the semaphore, rather than nobody, as in the first handshake.</summary>
        private bool _isEntered;

        /// <summary>Never disposed: a read may end after the stream.</summary>
        public SemaphoreSlim Decrypting { get; } = new(1);

        public Stream Inner => inner;

        public override bool CanRead => inner.CanRead;

        public override bool CanWrite => inner.CanWrite;

        public override bool CanSeek => false;

        public override bool CanTimeout => inner.CanTimeout;

        public override int ReadTimeout
        {
            get => inner.ReadTimeout;
            set => inner.ReadTimeout = value;
        }

        public override int WriteTimeout
        {
            get => inner.WriteTimeout;
            set => inner.WriteTimeout = value;
        }

        public override long Length => inner.Length;

        public override long Position
        {
            get => inner.Position;
            set => throw new NotSupportedException();
        }

        public async Task EnterAsync()
        {
            await Decrypting.WaitAsync().ConfigureAwait(false);
            _isEntered = true;
        }

        public void Enter()
        {
            Decrypting.Wait();
            _isEntered = true;
        }

        public void Leave()
        {
            _isEntered = false;
            Decrypting.Release();
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_isEntered)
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
                // Also when it was cancelled: TLS goes on with its state either way.
                await Decrypting.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(Span<byte> buffer)
        {
            if (!_isEntered)
            {
                return inner.Read(buffer);
            }

            Decrypting.Release();
            try
            {
                return inner.Read(buffer);
            }
            finally
            {
                Decrypting.Wait();
            }
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.WriteAsync(buffer, cancellationToken);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            inner.WriteAsync(buffer, offset, count, cancellationToken);

        public override void Write(ReadOnlySpan<byte> buffer) => inner.Write(buffer);

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => inner.SetLength(value);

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
