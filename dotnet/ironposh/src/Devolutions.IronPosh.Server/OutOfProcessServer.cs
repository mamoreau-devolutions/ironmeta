using System.Collections.Concurrent;
using System.Text;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh.Server;

/// <summary>
/// The server end of <see cref="OutOfProcessTransport"/>: offers a session over a pair of streams, as <c>pwsh -s</c> does
/// over its standard ones. For the <c>powershell</c> subsystem of an SSH server, a named pipe or a program that takes the
/// place of <c>pwsh</c>.
/// </summary>
public static class OutOfProcessServer
{
    /// <summary>How many packets are handled at the same time.</summary>
    private const int MaxRequests = 64;

    /// <summary>The most pipelines that the client did not close.</summary>
    private const int MaxPipelines = 1000;

    /// <summary>Serves one session over a stream that carries both directions.</summary>
    /// <inheritdoc cref="RunAsync(Stream, Stream, IPsrpTransport, CancellationToken)"/>
    public static Task RunAsync(Stream stream, IPsrpTransport shell, CancellationToken cancellationToken = default) =>
        RunAsync(stream, stream, shell, cancellationToken);

    /// <summary>Serves one session, until either side ends it. Neither the streams nor the shell are disposed.</summary>
    /// <param name="input">Where the packets of the client are read from.</param>
    /// <param name="output">Where packets for the client are written to.</param>
    /// <param name="shell">What runs the pipelines, not opened yet.</param>
    /// <param name="cancellationToken">Ends the session.</param>
    /// <exception cref="IOException">The connection to the client, or the session behind it, is lost.</exception>
    /// <exception cref="PsrpException">The client sent something that is not a packet, or not a message.</exception>
    public static async Task RunAsync(
        Stream input, Stream output, IPsrpTransport shell, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(shell);
        using var session = new Session(output, shell, cancellationToken);
        await session.RunAsync(input).ConfigureAwait(false);
    }

    private sealed class Session(Stream output, IPsrpTransport shell, CancellationToken cancellationToken) : IDisposable
    {
        private readonly CancellationTokenSource _ending = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private readonly SemaphoreSlim _requests = new(MaxRequests, MaxRequests);
        private readonly ConcurrentDictionary<Task, bool> _running = new();
        private readonly SessionAnswers _answers = new(shell);

        private enum PipelineState
        {
            /// <summary>Its first fragments come after.</summary>
            Announced,

            /// <summary>The shell has it.</summary>
            Created,

            /// <summary>The client stopped it before: the shell never gets it.</summary>
            Stopped,
        }

        /// <summary>The commands that the client did not close.</summary>
        private readonly ConcurrentDictionary<Guid, PipelineState> _pipelines = new();

        /// <summary>Ends with the first failure, or when the session was closed.</summary>
        private readonly TaskCompletionSource _end = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private Guid _poolId;
        private bool _isOpen;

        /// <summary>Whether the shell has its session, and can have pipelines.</summary>
        private volatile bool _isReady;
        private volatile bool _isClosing;

        public void Dispose() => _ending.Dispose();

        public async Task RunAsync(Stream input)
        {
            var reading = ReadAsync(input);
            var forwarding = Task.CompletedTask;
            try
            {
                using var registration = _ending.Token.Register(() => _end.TrySetCanceled(cancellationToken));
                forwarding = ForwardAsync();
                await _end.Task.ConfigureAwait(false);
            }
            finally
            {
                await _ending.CancelAsync().ConfigureAwait(false);
                await Task.WhenAll([reading, forwarding, .. _running.Keys]).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        }

        private async Task ReadAsync(Stream input)
        {
            await Task.Yield();
            try
            {
                var reader = new LineReader(input);
                while (await reader.ReadLineAsync(_ending.Token).ConfigureAwait(false) is { } line)
                {
                    if (line.Length == 0)
                    {
                        continue;
                    }

                    var packet = OutOfProcessPacket.Decode(line);
                    await _requests.WaitAsync(_ending.Token).ConfigureAwait(false);

                    // Clients wait for the answer before they send what must come after, but signals must not wait for data.
                    var task = HandleAsync(packet);
                    _running[task] = true;
                    _ = task.ContinueWith(
                        t => _running.TryRemove(t, out _),
                        CancellationToken.None,
                        TaskContinuationOptions.ExecuteSynchronously,
                        TaskScheduler.Default);
                }

                _end.TrySetException(new EndOfStreamException("the client ended the connection"));
            }
            catch (Exception e)
            {
                _end.TrySetException(e);
            }
        }

        private async Task HandleAsync(OutOfProcessPacket packet)
        {
            try
            {
                switch (packet.Kind)
                {
                    case OutOfProcessPacketKind.Data when packet.Id == Guid.Empty && !_isOpen:
                        _isOpen = true;
                        _poolId = PoolIdOf(packet.Data.Span);
                        _answers.Sending(packet.Data);
                        await shell.OpenAsync(_poolId, packet.Data, _ending.Token).ConfigureAwait(false);
                        _isReady = true;
                        await AnswerAsync(OutOfProcessPacketKind.DataAck).ConfigureAwait(false);
                        break;
                    case OutOfProcessPacketKind.Data:
                        await SendAsync(packet).ConfigureAwait(false);
                        await AnswerAsync(OutOfProcessPacketKind.DataAck).ConfigureAwait(false);
                        break;
                    case OutOfProcessPacketKind.Command:
                        if (!_isReady)
                        {
                            throw new PsrpException("the client announced a pipeline before it opened the session");
                        }

                        if (_pipelines.Count >= MaxPipelines)
                        {
                            throw new PsrpException($"the client has more than {MaxPipelines} pipelines");
                        }

                        if (packet.Id == Guid.Empty || !_pipelines.TryAdd(packet.Id, PipelineState.Announced))
                        {
                            throw new PsrpException($"the client announced the pipeline {packet.Id} again");
                        }

                        await AnswerAsync(OutOfProcessPacketKind.CommandAck).ConfigureAwait(false);
                        break;
                    case OutOfProcessPacketKind.Signal:
                        if (_pipelines.TryGetValue(packet.Id, out var state))
                        {
                            try
                            {
                                await SignalAsync(packet.Id, state).ConfigureAwait(false);
                            }
                            catch (PowerShellException e)
                            {
                                // The client waits for the end, and the other pipelines go on.
                                await FailAsync(packet.Id, e).ConfigureAwait(false);
                            }
                        }

                        await AnswerAsync(OutOfProcessPacketKind.SignalAck).ConfigureAwait(false);
                        break;
                    case OutOfProcessPacketKind.Close when packet.Id != Guid.Empty:
                        if (_pipelines.TryRemove(packet.Id, out state) && state == PipelineState.Created)
                        {
                            try
                            {
                                await shell.ClosePipelineAsync(packet.Id, _ending.Token).ConfigureAwait(false);
                            }
                            catch (PowerShellException)
                            {
                                // The client is done with it: it ends with the session at the latest.
                            }
                        }

                        await AnswerAsync(OutOfProcessPacketKind.CloseAck).ConfigureAwait(false);
                        break;
                    case OutOfProcessPacketKind.Close:
                        _isClosing = true;
                        if (_isOpen)
                        {
                            await shell.CloseAsync(_ending.Token).ConfigureAwait(false);
                        }

                        await AnswerAsync(OutOfProcessPacketKind.CloseAck).ConfigureAwait(false);
                        _end.TrySetResult();
                        break;
                    default:
                        throw new PsrpException($"the client sent a packet of a server ({packet.Kind})");
                }
            }
            catch (Exception e)
            {
                _end.TrySetException(e);
            }
            finally
            {
                _requests.Release();
            }

            Task AnswerAsync(OutOfProcessPacketKind kind) => WriteAsync(new OutOfProcessPacket(kind, packet.Id));
        }

        private async Task SignalAsync(Guid id, PipelineState state)
        {
            if (state == PipelineState.Created)
            {
                await shell.SignalAsync(id, _ending.Token).ConfigureAwait(false);
            }
            else if (state == PipelineState.Announced)
            {
                // Packets are handled one after the other up to here, so its fragments find this.
                _pipelines[id] = PipelineState.Stopped;
                await WriteAsync(PipelineFailure.Stopped(_poolId, id)).ConfigureAwait(false);
            }
        }

        private async Task SendAsync(OutOfProcessPacket packet)
        {
            if (packet.Id == Guid.Empty)
            {
                _answers.Sending(packet.Data);
                await shell.SendAsync(packet.Id, packet.Stream, packet.Data, _ending.Token).ConfigureAwait(false);
                return;
            }

            if (!_pipelines.TryGetValue(packet.Id, out var state) || state == PipelineState.Stopped)
            {
                // It was closed or stopped in the meantime.
                return;
            }

            try
            {
                if (state == PipelineState.Created)
                {
                    await shell.SendAsync(packet.Id, packet.Stream, packet.Data, _ending.Token).ConfigureAwait(false);
                    return;
                }

                _pipelines[packet.Id] = PipelineState.Created;
                await shell.CreatePipelineAsync(packet.Id, packet.Data, _ending.Token).ConfigureAwait(false);
            }
            catch (PowerShellException e)
            {
                // There are no answers for this but messages.
                await FailAsync(packet.Id, e).ConfigureAwait(false);
            }
        }

        /// <summary>What the shell sends.</summary>
        private async Task ForwardAsync()
        {
            await Task.Yield();
            try
            {
                while (await shell.ReceiveAsync(_ending.Token).ConfigureAwait(false) is { } block)
                {
                    if (block.Failure is { } failure)
                    {
                        await FailAsync(block.PipelineId, failure).ConfigureAwait(false);
                        continue;
                    }

                    if (block.PipelineId == Guid.Empty)
                    {
                        _answers.Received(block.Data);
                    }

                    await WriteAsync(new OutOfProcessPacket(
                        OutOfProcessPacketKind.Data, block.PipelineId, PsrpStream.Default, block.Data)).ConfigureAwait(false);
                }

                // Closed by the client, which gets its answer elsewhere, or ended on its own.
                if (!_end.Task.IsCompleted && !_isClosing)
                {
                    await WriteAsync(new OutOfProcessPacket(OutOfProcessPacketKind.Close, Guid.Empty)).ConfigureAwait(false);
                    _end.TrySetResult();
                }
            }
            catch (Exception e)
            {
                _end.TrySetException(e);
            }
        }

        private Task FailAsync(Guid pipelineId, PowerShellException failure) =>
            WriteAsync(PipelineFailure.Blocks(_poolId, pipelineId, failure));

        private async Task WriteAsync(IEnumerable<PsrpBlock> blocks)
        {
            foreach (var block in blocks)
            {
                await WriteAsync(new OutOfProcessPacket(
                    OutOfProcessPacketKind.Data, block.PipelineId, PsrpStream.Default, block.Data)).ConfigureAwait(false);
            }
        }

        private async Task WriteAsync(OutOfProcessPacket packet)
        {
            var line = Encoding.UTF8.GetBytes(packet.Encode() + "\n");
            await _writeLock.WaitAsync(_ending.Token).ConfigureAwait(false);
            try
            {
                await output.WriteAsync(line, _ending.Token).ConfigureAwait(false);
                await output.FlushAsync(_ending.Token).ConfigureAwait(false);
            }
            finally
            {
                _writeLock.Release();
            }
        }

        private static Guid PoolIdOf(ReadOnlySpan<byte> block)
        {
            const int Offset = Fragmenter.HeaderSize + 8;
            return block.Length >= Offset + 16
                ? new Guid(block.Slice(Offset, 16))
                : throw new PsrpException("the first packet of the client has no whole message");
        }
    }
}
