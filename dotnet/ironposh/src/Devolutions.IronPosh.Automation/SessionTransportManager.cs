using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Management.Automation.Remoting;
using System.Management.Automation.Remoting.Client;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh.Automation;

/// <summary>What PowerShell sends and receives for a session, over a transport. PowerShell itself makes the messages.</summary>
internal sealed class SessionTransportManager : BaseClientSessionTransportManager
{
    private readonly TransportConnectionInfo _info;
    private IPsrpTransport _transport;
    private SessionAnswers _answers;
    private readonly ConcurrentDictionary<Guid, CommandTransportManager> _commands = new();
    private readonly CancellationTokenSource _ending = new();
    private readonly TaskCompletionSource _opened = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Completes when PowerShell can take the messages that follow the first one.</summary>
    private readonly TaskCompletionSource _established = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Outbox _outbox;
    private Task _opening = Task.CompletedTask;
    private volatile bool _isClosing;
    private int _isClosed;

    public SessionTransportManager(ClientRemotingTransportCreationContext context, TransportConnectionInfo info)
        : base(context)
    {
        _info = info;
        _transport = info.CreateTransport();
        _answers = new SessionAnswers(_transport);
        _outbox = new Outbox(Guid.Empty, this, Next, Report);
        FragmentSize = _transport.MaxFragmentSize;
    }

    public IPsrpTransport Transport => _transport;

    /// <summary>Canceled when the session ends.</summary>
    public CancellationToken Ending => _ending.Token;

    /// <summary>How long to wait for the server when something ends.</summary>
    public TimeSpan CloseLimit => TimeSpan.FromMilliseconds(_info.CancelTimeout > 0 ? Math.Max(_info.CancelTimeout, 5000) : 60_000);

    public override void CreateAsync()
    {
        if (_info.IsOfWhoOpens)
        {
            // PowerShell made this when the runspace or the pool was created, maybe by another user.
            _ = _transport.DisposeAsync().AsTask();
            _transport = _info.CreateTransport();
            _answers = new SessionAnswers(_transport);
        }

        _opening = Task.Run(OpenAsync);
    }

    private async Task OpenAsync()
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(_ending.Token);
        if (_transport is OutOfProcessTransport && _info.OpenTimeout > 0)
        {
            // A stream has no limits of its own, and PowerShell would wait for ever for a server that says nothing.
            limit.CancelAfter(_info.OpenTimeout);
        }

        try
        {
            var block = ReadDataToSend(registerCallbackIfNoDataAvailable: false, out _)
                ?? throw new InvalidOperationException("PowerShell has no message to open the session with");
            _answers.Sending(block);
            var opening = _transport.OpenAsync(RunspacePoolInstanceId, block, limit.Token);
            _ = Task.Run(ReceiveAsync);
            await opening.ConfigureAwait(false);
            CompleteOpen(_info);
            _opened.TrySetResult();
            _outbox.Continue();
        }
        catch (OperationCanceledException e) when (limit.IsCancellationRequested && !_ending.IsCancellationRequested)
        {
            _opened.TrySetCanceled();
            Report(
                new TimeoutException($"the server did not open the session within {_info.OpenTimeout} milliseconds", e),
                TransportMethodEnum.CreateShellEx);
        }
        catch (Exception e)
        {
            _opened.TrySetCanceled();
            Report(e, TransportMethodEnum.CreateShellEx);
        }
    }

    /// <summary>PowerShell calls this once the server's first message, with its version, has been dealt with.</summary>
    protected override void StartReceivingData() => _established.TrySetResult();

    /// <summary>
    /// Hands the first message of the session to PowerShell, and the others when it is ready for them. It deals with the
    /// first one on the thread that opens the session, which may still be busy: until then it drops any other message, and
    /// closes the session.
    /// </summary>
    private async Task ReceiveFirstAsync(ReadOnlyMemory<byte> block)
    {
        var (end, isWhole) = FirstMessage(block.Span);
        ProcessReceivedData(block[..end].ToArray(), ClientRemotingDataPriority.Default);
        if (isWhole)
        {
            await _established.Task.ConfigureAwait(false);
            if (end < block.Length)
            {
                ProcessReceivedData(block[end..].ToArray(), ClientRemotingDataPriority.Default);
            }
        }
    }

    /// <summary>Where the first message in a block ends, and whether it does. PowerShell refuses what is not valid.</summary>
    private static (int End, bool IsWhole) FirstMessage(ReadOnlySpan<byte> block)
    {
        for (var end = 0; block.Length - end >= Fragmenter.HeaderSize;)
        {
            var header = block[end..];
            var length = BinaryPrimitives.ReadUInt32BigEndian(header[17..]);
            if (length > header.Length - Fragmenter.HeaderSize)
            {
                break;
            }

            end += Fragmenter.HeaderSize + (int)length;
            if ((header[16] & 2) != 0)
            {
                return (end, true);
            }
        }

        return (block.Length, false);
    }

    /// <summary>Hands out what the server sends, until the session ends.</summary>
    private async Task ReceiveAsync()
    {
        try
        {
            while (await _transport.ReceiveAsync(_ending.Token).ConfigureAwait(false) is { } block)
            {
                // PowerShell must know that the session is open before it hears from it.
                await _opened.Task.ConfigureAwait(false);
                if (block.PipelineId == Guid.Empty)
                {
                    _answers.Received(block.Data);
                    if (!_established.Task.IsCompleted)
                    {
                        await ReceiveFirstAsync(block.Data).ConfigureAwait(false);
                        continue;
                    }

                    ProcessReceivedData(block.Data.ToArray(), ClientRemotingDataPriority.Default);
                }
                else if (_commands.TryGetValue(block.PipelineId, out var command))
                {
                    command.Receive(block);
                }
            }

            throw new EndOfStreamException("the server ended the session");
        }
        catch (Exception e) when (_opened.Task.IsCompletedSuccessfully)
        {
            Report(e, TransportMethodEnum.ReceiveShellOutputEx);
        }
        catch (Exception)
        {
            // Opening fails as well, and says why.
        }
    }

    /// <summary>The session is lost, and what runs in it.</summary>
    private void Report(Exception e, TransportMethodEnum method)
    {
        if (_isClosing)
        {
            return;
        }

        foreach (var command in _commands.Values)
        {
            command.Report(e, TransportMethodEnum.ReceiveCommandOutputEx);
        }

        ReportTransportError(e, method);
    }

    protected override void OnDataToSendAvailable(ReadOnlyMemory<byte> data, ClientRemotingDataPriority priority) =>
        _outbox.Send(data.ToArray(), priority);

    private (byte[]? Data, ClientRemotingDataPriority Priority) Next()
    {
        var data = ReadDataToSend(registerCallbackIfNoDataAvailable: true, out var priority);
        return (data, priority);
    }

    public Task SendAsync(Guid pipelineId, PsrpStream stream, byte[] data)
    {
        if (pipelineId == Guid.Empty)
        {
            _answers.Sending(data);
        }

        return _transport.SendAsync(pipelineId, stream, data, _ending.Token);
    }

    protected override BaseClientCommandTransportManager CreateClientCommandTransportManager(
        ClientCommandTransportCreationContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return new CommandTransportManager(context, this);
    }

    public void Add(CommandTransportManager command) => _commands[command.Id] = command;

    public void Remove(CommandTransportManager command) => _commands.TryRemove(new(command.Id, command));

    protected override void ConnectAsync() => throw new NotSupportedException("IronPosh does not connect to a disconnected session");

    public override void CloseAsync()
    {
        if (Interlocked.Exchange(ref _isClosed, 1) != 0)
        {
            return;
        }

        base.CloseAsync();
        _ = Task.Run(async () =>
        {
            try
            {
                await EndAsync().ConfigureAwait(false);
            }
            finally
            {
                CompleteClose();
            }
        });
    }

    private async Task EndAsync()
    {
        _isClosing = true;

        // It may never have come that far, and what the server sends must still be read.
        _established.TrySetResult();
        try
        {
            using var limit = new CancellationTokenSource(CloseLimit);
            if (_opened.Task.IsCompletedSuccessfully)
            {
                await _transport.CloseAsync(limit.Token).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
            // It is lost, which is as good now.
        }

        // This ends an opening in progress as well.
        await _ending.CancelAsync().ConfigureAwait(false);
        await _transport.DisposeAsync().AsTask().ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await _opening.ConfigureAwait(false);
    }

    protected override void Dispose(bool isDisposing)
    {
        if (isDisposing && Interlocked.Exchange(ref _isClosed, 1) == 0)
        {
            // Nobody closed it.
            _ = Task.Run(EndAsync);
        }

        base.Dispose(isDisposing);
    }
}
