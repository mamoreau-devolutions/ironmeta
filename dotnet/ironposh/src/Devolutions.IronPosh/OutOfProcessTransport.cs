using System.Buffers;
using System.Collections.Concurrent;
using System.Text;
using System.Threading.Channels;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>
/// The transport over a pair of streams, with the framing of PowerShell's server mode: the standard streams of
/// <c>pwsh -s</c> (see <see cref="LocalPowerShell"/>), the channel of the <c>powershell</c> subsystem of an SSH server, a
/// named pipe or a Hyper-V socket.
/// </summary>
/// <remarks>
/// The channel must carry the bytes and nothing else. When a shell or a profile prints a text first, opening the pool
/// fails with that text in the message.
/// </remarks>
public class OutOfProcessTransport : IPsrpTransport
{
    /// <summary>A line of PowerShell has 32 KB of data at most, in base64.</summary>
    private const int MaxLineLength = 4 << 20;

    private readonly Stream _input;
    private readonly Stream _output;
    private readonly bool _leaveOpen;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly CancellationTokenSource _disposing = new();
    private readonly ConcurrentDictionary<(OutOfProcessPacketKind Kind, Guid Id), TaskCompletionSource> _acks = new();

    /// <summary>For the session and for each pipeline that is not closed: what lets one packet of data through.</summary>
    private readonly ConcurrentDictionary<Guid, SemaphoreSlim> _dataLocks = new();
    private readonly Channel<PsrpBlock> _received = Channel.CreateUnbounded<PsrpBlock>(
        new UnboundedChannelOptions { SingleWriter = true });

    private Task _reading = Task.CompletedTask;
    private Exception? _failure;
    private bool _isClosing;
    private int _isDisposed;

    /// <param name="stream">Carries both directions.</param>
    /// <param name="leaveOpen">Whether the stream stays open when this is disposed of.</param>
    public OutOfProcessTransport(Stream stream, bool leaveOpen = false)
        : this(stream, stream, leaveOpen)
    {
    }

    /// <param name="input">Where the server's packets are read from.</param>
    /// <param name="output">Where packets for the server are written to.</param>
    /// <param name="leaveOpen">Whether the streams stay open when this is disposed of.</param>
    public OutOfProcessTransport(Stream input, Stream output, bool leaveOpen = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        _input = input;
        _output = output;
        _leaveOpen = leaveOpen;
    }

    public int MaxFragmentSize => OutOfProcessPacket.MaxFragmentSize;

    /// <summary>Not used: the server sends without being asked.</summary>
    public bool ExpectsSessionData { get; set; }

    public Task OpenAsync(Guid poolId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        _reading = ReadAsync();
        return SendAsync(Guid.Empty, PsrpStream.Default, block, cancellationToken);
    }

    public async Task SendAsync(
        Guid pipelineId, PsrpStream stream, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        // The server gives each line to a thread of its own, so only one that is acknowledged is sure to come first.
        var dataLock = _dataLocks.GetOrAdd(pipelineId, _ => new SemaphoreSlim(1, 1));
        await dataLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await RequestAsync(
                new OutOfProcessPacket(OutOfProcessPacketKind.Data, pipelineId, stream, block),
                OutOfProcessPacketKind.DataAck,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            dataLock.Release();
        }
    }

    public async Task CreatePipelineAsync(Guid pipelineId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken)
    {
        await RequestAsync(
            new OutOfProcessPacket(OutOfProcessPacketKind.Command, pipelineId),
            OutOfProcessPacketKind.CommandAck,
            cancellationToken).ConfigureAwait(false);
        await SendAsync(pipelineId, PsrpStream.Default, block, cancellationToken).ConfigureAwait(false);
    }

    public Task SignalAsync(Guid pipelineId, CancellationToken cancellationToken) => RequestAsync(
        new OutOfProcessPacket(OutOfProcessPacketKind.Signal, pipelineId),
        OutOfProcessPacketKind.SignalAck,
        cancellationToken);

    public async Task ClosePipelineAsync(Guid pipelineId, CancellationToken cancellationToken)
    {
        await RequestAsync(
            new OutOfProcessPacket(OutOfProcessPacketKind.Close, pipelineId),
            OutOfProcessPacketKind.CloseAck,
            cancellationToken).ConfigureAwait(false);
        _dataLocks.TryRemove(pipelineId, out _);
    }

    public async Task CloseAsync(CancellationToken cancellationToken)
    {
        // The server may end the streams instead of acknowledging.
        _isClosing = true;
        try
        {
            // It does not close a session in which a pipeline runs.
            await Task.WhenAll(_dataLocks.Keys.Where(id => id != Guid.Empty).Select(async id =>
            {
                await SignalAsync(id, cancellationToken).ConfigureAwait(false);
                await ClosePipelineAsync(id, cancellationToken).ConfigureAwait(false);
            })).ConfigureAwait(false);
            await RequestAsync(
                new OutOfProcessPacket(OutOfProcessPacketKind.Close, Guid.Empty),
                OutOfProcessPacketKind.CloseAck,
                cancellationToken).ConfigureAwait(false);
        }
        catch (IOException) when (_failure is EndOfStreamException)
        {
        }
    }

    public async ValueTask<PsrpBlock?> ReceiveAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await _received.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException e) when (e.InnerException is null)
        {
            return null;
        }
        catch (ChannelClosedException e)
        {
            throw Lost(e.InnerException!);
        }
    }

    /// <summary>Writes a packet and waits for its acknowledgment.</summary>
    private async Task RequestAsync(
        OutOfProcessPacket packet, OutOfProcessPacketKind answer, CancellationToken cancellationToken)
    {
        var ack = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var pending = _acks.GetOrAdd((answer, packet.Id), ack);
        if (pending != ack)
        {
            // Closing the session does the same as whoever ends a pipeline at that moment.
            await pending.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            return;
        }

        try
        {
            if (_failure is { } failure)
            {
                throw Lost(failure);
            }

            await WriteAsync(packet, cancellationToken).ConfigureAwait(false);
            await ack.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _acks.TryRemove((answer, packet.Id), out _);
        }
    }

    private async Task WriteAsync(OutOfProcessPacket packet, CancellationToken cancellationToken)
    {
        var line = Encoding.UTF8.GetBytes(packet.Encode() + "\n");
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // A line that is cut would spoil the next one: once started it is written, or the transport is over.
            await _output.WriteAsync(line, _disposing.Token).ConfigureAwait(false);
            await _output.FlushAsync(_disposing.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // The end of what the server writes tells more, and it is about to come.
            await _reading.WaitAsync(TimeSpan.FromSeconds(1), CancellationToken.None)
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            throw Lost(_failure ?? e);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task ReadAsync()
    {
        await Task.Yield();
        try
        {
            var reader = new LineReader(_input);
            while (await reader.ReadLineAsync(_disposing.Token).ConfigureAwait(false) is { } line)
            {
                if (line.Length > 0)
                {
                    Handle(OutOfProcessPacket.Decode(line));
                }
            }

            await FailAsync(new EndOfStreamException("PowerShell ended the connection")).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            await FailAsync(e).ConfigureAwait(false);
        }
    }

    private void Handle(OutOfProcessPacket packet)
    {
        switch (packet.Kind)
        {
            case OutOfProcessPacketKind.Data:
                _received.Writer.TryWrite(new PsrpBlock(packet.Id, packet.Data));
                break;
            case OutOfProcessPacketKind.DataAck or OutOfProcessPacketKind.CommandAck or OutOfProcessPacketKind.CloseAck
                or OutOfProcessPacketKind.SignalAck:
                if (_acks.TryRemove((packet.Kind, packet.Id), out var ack))
                {
                    ack.TrySetResult();
                }

                break;

            // The server closes the session on its own.
            case OutOfProcessPacketKind.Close when packet.Id == Guid.Empty:
                throw new EndOfStreamException("PowerShell closed the session");
        }
    }

    private async Task FailAsync(Exception e)
    {
        if (e is EndOfStreamException && !_isClosing && await DescribeEndAsync().ConfigureAwait(false) is { Length: > 0 } text)
        {
            e = new EndOfStreamException($"{e.Message}: {text}");
        }

        _failure = e;
        foreach (var ack in _acks.Values)
        {
            ack.TrySetException(Lost(e));
            _ = ack.Task.Exception;
        }

        _received.Writer.TryComplete(_isClosing && e is EndOfStreamException ? null : e);
    }

    /// <summary>Why the server ended the streams, as far as is known elsewhere, such as from its standard error.</summary>
    protected virtual ValueTask<string?> DescribeEndAsync() => ValueTask.FromResult<string?>(null);

    private static Exception Lost(Exception e) => e switch
    {
        PsrpException => new PsrpException(e.Message, e),
        IOException => new IOException(e.Message, e),
        ObjectDisposedException or OperationCanceledException => new IOException("the connection is closed", e),
        _ => new IOException($"the connection failed: {e.Message}", e),
    };

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) != 0)
        {
            return;
        }

        await _disposing.CancelAsync().ConfigureAwait(false);
        await DisposeCoreAsync().ConfigureAwait(false);
        await _reading.ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    /// <summary>Closes the streams. What reads from them must end by it.</summary>
    protected virtual async ValueTask DisposeCoreAsync()
    {
        if (_leaveOpen)
        {
            return;
        }

        foreach (var stream in new[] { _output, _input }.Distinct())
        {
            try
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }
            catch (IOException)
            {
                // What was still to be written cannot be.
            }
        }
    }

    /// <summary>Reads lines of UTF-8, of limited length.</summary>
    private sealed class LineReader(Stream stream)
    {
        private readonly byte[] _buffer = new byte[64 * 1024];
        private readonly ArrayBufferWriter<byte> _line = new();
        private int _start;
        private int _end;

        public async ValueTask<string?> ReadLineAsync(CancellationToken cancellationToken)
        {
            _line.ResetWrittenCount();
            while (true)
            {
                var available = _buffer.AsMemory(_start, _end - _start);
                var index = available.Span.IndexOf((byte)'\n');
                _line.Write((index < 0 ? available : available[..index]).Span);
                if (index >= 0)
                {
                    _start += index + 1;
                    return Text();
                }

                if (_line.WrittenCount > MaxLineLength)
                {
                    throw new PsrpException("PowerShell sent a line that is too long to be a packet");
                }

                _start = 0;
                _end = await stream.ReadAsync(_buffer, cancellationToken).ConfigureAwait(false);
                if (_end == 0)
                {
                    return _line.WrittenCount > 0 ? Text() : null;
                }
            }
        }

        private string Text()
        {
            // Windows PowerShell may start with a byte order mark.
            var bytes = _line.WrittenSpan;
            return Encoding.UTF8.GetString(
                bytes.StartsWith(Encoding.UTF8.Preamble) ? bytes[Encoding.UTF8.Preamble.Length..] : bytes).TrimEnd('\r');
        }
    }
}
