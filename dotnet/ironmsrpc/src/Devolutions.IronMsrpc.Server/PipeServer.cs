using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Server;

/// <summary>
/// The server end of an open named pipe (<c>ncacn_np</c>): an SMB server hands it what the client writes, and takes back the
/// messages to return, one for each PDU. Disposing it tells the server that the client closed the pipe.
/// </summary>
public sealed class PipeServer : IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly PipeTransport _transport;
    private readonly Task _serving;

    /// <param name="serve">Serves the pipe until its end, then closes it: a server, or a proxy.</param>
    /// <param name="onFailure">Hears why the association ended, when it did not end well.</param>
    public PipeServer(Func<IRpcTransport, CancellationToken, Task> serve, Action<Exception>? onFailure = null)
        : this(serve, onFailure, Association.MaxStubSize)
    {
    }

    internal PipeServer(
        Func<IRpcTransport, CancellationToken, Task> serve, Action<Exception>? onFailure, int maxBuffered)
    {
        ArgumentNullException.ThrowIfNull(serve);
        _transport = new PipeTransport(maxBuffered);
        _serving = ServeAsync(serve, onFailure);
    }

    /// <summary>
    /// Whether the association ended: the client broke the protocol, or the server closed it. What is written then is ignored.
    /// </summary>
    public bool IsClosed => _transport.IsClosed;

    /// <summary>
    /// Takes what the client wrote, which may hold part of a PDU or several. It does not wait for the calls. A client that
    /// writes on without reading its answers is cut off.
    /// </summary>
    public void Write(ReadOnlySpan<byte> data)
    {
        if (!_transport.Write(data))
        {
            _stop.Cancel();
        }
    }

    /// <summary>The next message for the client; null when the association ended.</summary>
    public ValueTask<byte[]?> ReadAsync(CancellationToken cancellationToken = default) =>
        _transport.ReadMessageAsync(cancellationToken);

    public async ValueTask DisposeAsync()
    {
        if (!_stop.IsCancellationRequested)
        {
            await _stop.CancelAsync().ConfigureAwait(false);
        }

        await _serving.ConfigureAwait(false);
    }

    private async Task ServeAsync(
        Func<IRpcTransport, CancellationToken, Task> serve, Action<Exception>? onFailure)
    {
        try
        {
            await serve(_transport, _stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested)
        {
        }
        catch (Exception e)
        {
            onFailure?.Invoke(e);
        }
    }

    /// <summary>The pipe, as the server sees it.</summary>
    private sealed class PipeTransport(int limit) : IRpcTransport
    {
        private readonly Channel<byte[]> _requests = Channel.CreateUnbounded<byte[]>();
        private readonly Channel<byte[]> _answers = Channel.CreateUnbounded<byte[]>();
        private readonly SemaphoreSlim _taken = new(0);
        private byte[] _partial = [];
        private long _unserved;
        private long _unread;
        private volatile bool _isClosed;

        public bool IsClosed => _isClosed;

        /// <summary>Cuts what the client wrote into PDUs. False when too much of it waits.</summary>
        public bool Write(ReadOnlySpan<byte> data)
        {
            if (_isClosed)
            {
                return true;
            }

            byte[] bytes = [.. _partial, .. data];
            var rest = bytes.AsSpan();
            while (NextLength(rest) is { } length && rest.Length >= length)
            {
                Interlocked.Add(ref _unserved, length);
                _requests.Writer.TryWrite(rest[..length].ToArray());
                rest = rest[length..];
            }

            _partial = rest.ToArray();

            // Room for the largest request, headers included.
            if (Interlocked.Read(ref _unserved) <= limit + (limit / 8L))
            {
                return true;
            }

            _isClosed = true;
            return false;
        }

        private static int? NextLength(ReadOnlySpan<byte> bytes)
        {
            try
            {
                return PduHeader.FrameLength(bytes);
            }
            catch (WireFormatException)
            {
                // Not a PDU: let the connection refuse it.
                return bytes.Length;
            }
        }

        public async ValueTask<byte[]?> ReadMessageAsync(CancellationToken cancellationToken)
        {
            while (await _answers.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                if (_answers.Reader.TryRead(out var message))
                {
                    Interlocked.Add(ref _unread, -message.Length);
                    _taken.Release();
                    return message;
                }
            }

            return null;
        }

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default)
        {
            var pdu = await _requests.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            Interlocked.Add(ref _unserved, -pdu.Length);
            return pdu;
        }

        public async ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default)
        {
            // Room for the largest answer, and as much again.
            while (Interlocked.Read(ref _unread) > 2L * limit)
            {
                await _taken.WaitAsync(cancellationToken).ConfigureAwait(false);
            }

            Interlocked.Add(ref _unread, pdu.Length);
            if (!_answers.Writer.TryWrite(pdu.ToArray()))
            {
                throw new WireFormatException("the pipe is closed");
            }
        }

        public ValueTask DisposeAsync()
        {
            _isClosed = true;
            _answers.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }
}
