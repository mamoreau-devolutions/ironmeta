using System.Buffers;
using System.Net.WebSockets;

namespace Devolutions.IronMeta.Core;

/// <summary>
/// The bytes of a WebSocket's binary messages, as an ordinary stream, for a tunnel such as those of Devolutions Gateway.
/// </summary>
/// <remarks>
/// <para>
/// A read returns what is available, as with a socket, and 0 once the other side has closed normally. Any other end is a
/// <see cref="WebSocketTunnelException"/>, so that nobody takes a broken tunnel for a complete reply. One read and one write
/// may run at the same time; other writes wait for their turn.
/// </para>
/// <para>
/// A cancelled read loses nothing, and the stream is still usable. A cancelled write breaks the tunnel, since a part of the
/// data may have been sent.
/// </para>
/// </remarks>
public sealed class WebSocketTunnelStream : Stream
{
    private const int ReceiveSize = 16 * 1024;
    private const int MaxMessageSize = 64 * 1024;
    private static readonly TimeSpan s_closeTimeout = TimeSpan.FromSeconds(1);

    private readonly WebSocket _webSocket;
    private readonly IDisposable? _owner;
    private readonly SemaphoreSlim _sending = new(1, 1);
    private readonly SemaphoreSlim _reading = new(1, 1);
    private readonly CancellationTokenSource _disposing = new();
    private readonly byte[] _buffer = new byte[ReceiveSize];
    private ReadOnlyMemory<byte> _available;

    /// <summary>
    /// Fills <see cref="_buffer"/>, and gives how much, or 0 at the end. A read that is cancelled leaves it to the next one,
    /// because cancelling it would abort the WebSocket. Kept when it fails, or at the end.
    /// </summary>
    private Task<int>? _receiving;

    private int _isDisposed;

    /// <summary>Takes over an open WebSocket, of a client or of a server, and closes it at the end.</summary>
    public WebSocketTunnelStream(WebSocket webSocket)
        : this(webSocket, null)
    {
    }

    internal WebSocketTunnelStream(WebSocket webSocket, IDisposable? owner)
    {
        ArgumentNullException.ThrowIfNull(webSocket);
        _webSocket = webSocket;
        _owner = owner;
    }

    public override bool CanRead => _isDisposed == 0;

    public override bool CanWrite => _isDisposed == 0;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        if (buffer.IsEmpty)
        {
            return 0;
        }

        if (!_reading.Wait(0, CancellationToken.None))
        {
            ThrowIfDisposed();
            throw new InvalidOperationException("another read is in progress");
        }

        try
        {
            if (_available.IsEmpty)
            {
                _receiving ??= ReceiveAsync();
                var received = await WaitAsync(_receiving, cancellationToken).ConfigureAwait(false);
                if (received == 0)
                {
                    return 0;
                }

                _receiving = null;
                _available = _buffer.AsMemory(0, received);
            }

            var count = Math.Min(buffer.Length, _available.Length);
            _available[..count].CopyTo(buffer);
            _available = _available[count..];
            return count;
        }
        catch (WebSocketTunnelException) when (_isDisposed != 0)
        {
            throw new ObjectDisposedException(GetType().FullName);
        }
        finally
        {
            _reading.Release();
        }
    }

    public override async ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        await _sending.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (!buffer.IsEmpty)
            {
                ThrowIfDisposed();
                var message = buffer[..Math.Min(buffer.Length, MaxMessageSize)];
                await _webSocket
                    .SendAsync(message, WebSocketMessageType.Binary, endOfMessage: true, cancellationToken)
                    .ConfigureAwait(false);
                buffer = buffer[message.Length..];
            }
        }
        catch (Exception exception) when (IsBroken(exception))
        {
            cancellationToken.ThrowIfCancellationRequested();
            ThrowIfDisposed();
            throw new WebSocketTunnelException("the tunnel is closed", exception);
        }
        finally
        {
            _sending.Release();
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        ValidateBufferArguments(buffer, offset, count);
        return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

    public override int Read(Span<byte> buffer)
    {
        var rented = ArrayPool<byte>.Shared.Rent(Math.Min(buffer.Length, ReceiveSize));
        try
        {
            var count = Read(rented, 0, Math.Min(buffer.Length, rented.Length));
            rented.AsSpan(0, count).CopyTo(buffer);
            return count;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented, clearArray: true);
        }
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        var copy = buffer.ToArray();
        try
        {
            Write(copy, 0, copy.Length);
        }
        finally
        {
            copy.AsSpan().Clear();
        }
    }

    // The base class does not let a read and a write run at the same time in this form.
    public override IAsyncResult BeginRead(byte[] buffer, int offset, int count, AsyncCallback? callback, object? state) =>
        TaskToAsyncResult.Begin(ReadAsync(buffer, offset, count, CancellationToken.None), callback, state);

    public override int EndRead(IAsyncResult asyncResult) => TaskToAsyncResult.End<int>(asyncResult);

    public override IAsyncResult BeginWrite(byte[] buffer, int offset, int count, AsyncCallback? callback, object? state) =>
        TaskToAsyncResult.Begin(WriteAsync(buffer, offset, count, CancellationToken.None), callback, state);

    public override void EndWrite(IAsyncResult asyncResult) => TaskToAsyncResult.End(asyncResult);

    /// <summary>Does nothing: every write is sent at once.</summary>
    public override void Flush()
    {
    }

    /// <inheritdoc cref="Flush"/>
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    /// <summary>Tells the other side, and waits a moment for its answer, so that what was written last is not lost.</summary>
    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) == 0)
        {
            await CloseAsync().ConfigureAwait(false);
        }

        await base.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>Like <see cref="DisposeAsync"/>, but in the background.</summary>
    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _isDisposed, 1) == 0)
        {
            _ = Task.Run(CloseAsync);
        }

        base.Dispose(disposing);
    }

    private async Task CloseAsync()
    {
        using var timeout = new CancellationTokenSource(s_closeTimeout);
        var isSending = false;
        try
        {
            // A read in progress fails now, and leaves what it waited for to the end of this.
            await _disposing.CancelAsync().ConfigureAwait(false);
            await _sending.WaitAsync(timeout.Token).ConfigureAwait(false);
            isSending = true;
            if (_webSocket.State is WebSocketState.Open or WebSocketState.CloseReceived)
            {
                await _webSocket
                    .CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, timeout.Token)
                    .ConfigureAwait(false);
            }

            // Closing a socket with unread data resets it, and what is still on its way to the other side is lost.
            // Never released: nobody else reads anymore.
            await _reading.WaitAsync(timeout.Token).ConfigureAwait(false);
            while (await (_receiving ??= ReceiveAsync()).WaitAsync(timeout.Token).ConfigureAwait(false) != 0)
            {
                _receiving = null;
            }
        }
        catch (Exception exception) when (IsBroken(exception) || exception is WebSocketTunnelException)
        {
            // It is closed all the same.
        }
        finally
        {
            _webSocket.Dispose();
            _owner?.Dispose();
            if (isSending)
            {
                // For a write that began just before: it finds the stream disposed.
                _sending.Release();
            }
        }

        // Nobody may be waiting for this one: observed, so that nothing reports it.
        _ = _receiving?.ContinueWith(
            static task => task.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    /// <summary>Waits for data until the read is cancelled or the stream is disposed, neither of which loses any.</summary>
    private async ValueTask<int> WaitAsync(Task<int> receiving, CancellationToken cancellationToken)
    {
        if (receiving.IsCompleted)
        {
            return await receiving.ConfigureAwait(false);
        }

        using var linked = cancellationToken.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposing.Token)
            : null;
        try
        {
            return await receiving.WaitAsync(linked?.Token ?? _disposing.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            throw new ObjectDisposedException(GetType().FullName);
        }
    }

    private async Task<int> ReceiveAsync()
    {
        try
        {
            while (true)
            {
                var result = await _webSocket
                    .ReceiveAsync(_buffer.AsMemory(), CancellationToken.None)
                    .ConfigureAwait(false);
                switch (result.MessageType)
                {
                    case WebSocketMessageType.Close:
                        return _webSocket.CloseStatus
                            is null or WebSocketCloseStatus.NormalClosure or WebSocketCloseStatus.Empty ? 0
                            : throw Closed();
                    case WebSocketMessageType.Text:
                        throw new WebSocketTunnelException("the server sent text in the tunnel");
                    default:
                        // An empty message is not the end.
                        if (result.Count != 0)
                        {
                            return result.Count;
                        }

                        break;
                }
            }
        }
        catch (Exception exception) when (IsBroken(exception))
        {
            throw new WebSocketTunnelException("the tunnel was cut off", exception);
        }
    }

    private WebSocketTunnelException Closed()
    {
        var status = _webSocket.CloseStatus;
        var reason = _webSocket.CloseStatusDescription;
        var message = $"the server closed the tunnel with status {(int)status!}";
        return new WebSocketTunnelException(string.IsNullOrEmpty(reason) ? message : $"{message}: {reason}")
        {
            CloseStatus = status,
        };
    }

    /// <summary>What a WebSocket throws once it is closed, aborted or disposed.</summary>
    private static bool IsBroken(Exception exception) =>
        exception is WebSocketException or OperationCanceledException or ObjectDisposedException or IOException
            or InvalidOperationException
        && exception is not WebSocketTunnelException;

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_isDisposed != 0, this);
}
