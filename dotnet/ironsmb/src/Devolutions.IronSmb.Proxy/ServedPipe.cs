using System.Buffers.Binary;
using System.Threading.Channels;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Proxy;

/// <summary>A pipe that a <see cref="PipeService"/> serves.</summary>
internal sealed class ServedPipe
{
    /// <summary>How long the service may take to finish once its client is gone, before it is cancelled.</summary>
    public static readonly TimeSpan Grace = TimeSpan.FromSeconds(1);

    /// <summary>How long a cancelled service may take to end.</summary>
    private static readonly TimeSpan s_cancelTimeout = TimeSpan.FromSeconds(5);

    /// <summary>The fixed part of a <c>FILE_PIPE_PEEK_BUFFER</c> ([MS-FSCC] 2.3.46).</summary>
    private const int PeekHeader = 16;

    /// <summary><c>FILE_PIPE_CONNECTED_STATE</c>.</summary>
    private const uint Connected = 3;

    /// <summary><c>FILE_PIPE_CLOSING_STATE</c>.</summary>
    private const uint Closing = 4;

    // One message waits in each direction, then who sends the next one waits.
    private readonly Channel<byte[]> _incoming = Channel.CreateBounded<byte[]>(1);
    private readonly Channel<byte[]> _outgoing = Channel.CreateBounded<byte[]>(1);

    /// <summary>Held by the read that gets the next message, and for <see cref="_current"/>.</summary>
    private readonly SemaphoreSlim _reading = new(1, 1);

    /// <summary>Ends the reads once the client closed the pipe. It has no timer, like the other.</summary>
    private readonly CancellationTokenSource _ended = new();

    private readonly CancellationTokenSource _cancelled = new();
    private readonly object _gate = new();
    private readonly Task _serving;
    private Task? _ending;
    private volatile bool _isServed = true;

    /// <summary>The next message, or what is left of it.</summary>
    private ReadOnlyMemory<byte> _current;

    /// <param name="service">What serves it.</param>
    /// <param name="server">The pipe of the server.</param>
    /// <param name="first">What the client wrote.</param>
    /// <param name="start">Starts the service.</param>
    public ServedPipe(PipeService service, LentOpen server, byte[] first, Task start)
    {
        // There is room for the first.
        _incoming.Writer.TryWrite(first);
        _serving = Task.Run(async () =>
        {
            try
            {
                await start.ConfigureAwait(false);
                var client = new ClientPipe(_incoming.Reader, _outgoing.Writer);
                await service(client, server, _cancelled.Token).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // It breaks its own pipe only.
            }

            _isServed = false;
            _incoming.Writer.TryComplete();
            _outgoing.Writer.TryComplete();
        });
    }

    /// <summary>Gives what the client writes to the service; waits while it does not take it.</summary>
    public async Task<NtStatus> WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        if (data.IsEmpty)
        {
            return NtStatus.Success;
        }

        try
        {
            await _incoming.Writer.WriteAsync(data.ToArray(), cancellationToken).ConfigureAwait(false);
            return NtStatus.Success;
        }
        catch (ChannelClosedException)
        {
            return NtStatus.PipeBroken;
        }
    }

    /// <summary>
    /// Up to <paramref name="max"/> bytes of the next message, with <c>STATUS_BUFFER_OVERFLOW</c> when it has more;
    /// waits for one.
    /// </summary>
    /// <param name="max">The room of the client.</param>
    /// <param name="commit">
    /// Whether to take the bytes: the client of a call that was cancelled meanwhile does not get them.
    /// </param>
    /// <param name="cancellationToken">Cancelled with the call; no message is lost.</param>
    public async Task<(NtStatus Status, ReadOnlyMemory<byte> Data)> ReadAsync(
        uint max, Func<bool> commit, CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _ended.Token);
        try
        {
            await _reading.WaitAsync(stop.Token).ConfigureAwait(false);
            try
            {
                while (_current.IsEmpty)
                {
                    if (!await _outgoing.Reader.WaitToReadAsync(stop.Token).ConfigureAwait(false))
                    {
                        return (NtStatus.PipeBroken, default);
                    }

                    if (_outgoing.Reader.TryRead(out var message))
                    {
                        _current = message;
                    }
                }

                if (!commit())
                {
                    return (NtStatus.Cancelled, default);
                }

                var data = Start(max);
                _current = _current[data.Length..];
                return (_current.IsEmpty ? NtStatus.Success : NtStatus.BufferOverflow, data);
            }
            finally
            {
                _reading.Release();
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (NtStatus.PipeBroken, default);
        }
    }

    /// <summary>
    /// The answer to <c>FSCTL_PIPE_PEEK</c> ([MS-FSCC] 2.3.46): the message a read would get now, which stays.
    /// </summary>
    public (NtStatus Status, ReadOnlyMemory<byte> Data) Peek(uint max)
    {
        if (max < PeekHeader)
        {
            return (NtStatus.InfoLengthMismatch, default);
        }

        ReadOnlyMemory<byte> data = default;
        var length = 0;

        // Before the message: the last one may come just before the end.
        var isServed = _isServed;

        // When a read waits, there is nothing.
        if (_reading.Wait(0))
        {
            try
            {
                if (_current.IsEmpty && _outgoing.Reader.TryRead(out var message))
                {
                    _current = message;
                }

                (data, length) = (Start(max - PeekHeader), _current.Length);
            }
            finally
            {
                _reading.Release();
            }
        }

        if (length == 0 && !isServed)
        {
            return (NtStatus.PipeBroken, default);
        }

        // NamedPipeState, ReadDataAvailable, NumberOfMessages, MessageLength.
        var output = new byte[PeekHeader + data.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(output, isServed ? Connected : Closing);
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(4), length);
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(8), length == 0 ? 0 : 1);
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(12), length);
        data.Span.CopyTo(output.AsSpan(PeekHeader));
        return (data.Length < length ? NtStatus.BufferOverflow : NtStatus.Success, output);
    }

    /// <summary>
    /// Ends the client's half, then the service: what the client wrote last still gets through, but a service that has
    /// not ended after <paramref name="grace"/> is cancelled.
    /// </summary>
    public Task EndAsync(TimeSpan grace)
    {
        lock (_gate)
        {
            return _ending ??= EndServiceAsync(grace);
        }
    }

    private async Task EndServiceAsync(TimeSpan grace)
    {
        _ = _ended.CancelAsync();
        _incoming.Writer.TryComplete();
        _outgoing.Writer.TryComplete();
        await _serving.WaitAsync(grace).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        if (!_serving.IsCompleted)
        {
            _ = _cancelled.CancelAsync();
            await _serving.WaitAsync(s_cancelTimeout).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    /// <summary>The start of the current message, at most <paramref name="max"/> bytes of it.</summary>
    private ReadOnlyMemory<byte> Start(uint max) => _current[..(int)Math.Min((uint)_current.Length, max)];
}
