using System.Management.Automation.Remoting;
using System.Management.Automation.Remoting.Client;

namespace Devolutions.IronPosh.Automation;

/// <summary>What PowerShell sends and receives for one pipeline.</summary>
internal sealed class CommandTransportManager : BaseClientCommandTransportManager
{
    private readonly SessionTransportManager _session;
    private readonly Outbox _outbox;

    /// <summary>PowerShell calls the host and the handlers of events on the thread that gives it what the server sent.</summary>
    private readonly CallerContext _caller = new();
    private readonly CancellationTokenSource _ending = new();
    private volatile bool _isEnding;
    private int _isClosed;
    private int _isStarted;

    public CommandTransportManager(ClientCommandTransportCreationContext context, SessionTransportManager session)
        : base(context)
    {
        _session = session;
        _outbox = new Outbox(PowerShellInstanceId, session, Next, Report);
        FragmentSize = session.Transport.MaxFragmentSize;
    }

    /// <summary>The number of the pipeline.</summary>
    public Guid Id => PowerShellInstanceId;

    public override void CreateAsync() => _ = Task.Run(async () =>
    {
        try
        {
            var block = ReadInitialCommandData(registerCallbackIfNoDataAvailable: false)
                ?? throw new InvalidOperationException("PowerShell has no message to create the pipeline with");
            _session.Add(this);
            if (_isEnding)
            {
                _session.Remove(this);
                return;
            }

            using var ending = CancellationTokenSource.CreateLinkedTokenSource(_ending.Token, _session.Ending);
            Volatile.Write(ref _isStarted, 1);
            await _session.Transport.CreatePipelineAsync(PowerShellInstanceId, block, ending.Token).ConfigureAwait(false);
            _outbox.Continue();
        }
        catch (Exception e)
        {
            Report(e, TransportMethodEnum.RunShellCommandEx);
        }
    });

    public void Receive(PsrpBlock block)
    {
        if (block.Failure is { } failure)
        {
            Report(failure, TransportMethodEnum.ReceiveCommandOutputEx);
        }
        else
        {
            _caller.Run(() => ProcessReceivedData(block.Data.ToArray(), ClientRemotingDataPriority.Default));
        }
    }

    public void Report(Exception e, TransportMethodEnum method)
    {
        if (!_isEnding)
        {
            _caller.Run(() => ReportTransportError(e, method));
        }
    }

    protected override void OnDataToSendAvailable(ReadOnlyMemory<byte> data, ClientRemotingDataPriority priority) =>
        _outbox.Send(data.ToArray(), priority);

    private (byte[]? Data, ClientRemotingDataPriority Priority) Next()
    {
        // PowerShell keeps the message that creates the pipeline apart, and it may take many fragments.
        if (ReadInitialCommandData(registerCallbackIfNoDataAvailable: false) is { } rest)
        {
            return (rest, ClientRemotingDataPriority.Default);
        }

        var data = ReadDataToSend(registerCallbackIfNoDataAvailable: true, out var priority);
        return (data, priority);
    }

    protected override void SendStopSignal() => _ = Task.Run(async () =>
    {
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(_session.Ending);
            limit.CancelAfter(_session.CloseLimit);
            await _session.Transport.SignalAsync(PowerShellInstanceId, limit.Token).ConfigureAwait(false);
            CompleteSignal();
        }
        catch (Exception e)
        {
            // Without the signal the server never says that it stopped, and nor may PowerShell: it is not told of an end.
            Report(e, TransportMethodEnum.Unknown);
        }
    });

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
            // PowerShell gives the result only after this, and so not after a long wait for an answer that does not come.
            await EndAsync().WaitAsync(Devolutions.IronPosh.RunspacePool.CloseWait).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            CompleteClose();
        });
    }

    private async Task EndAsync()
    {
        _isEnding = true;
        _session.Remove(this);
        await _ending.CancelAsync().ConfigureAwait(false);
        if (Volatile.Read(ref _isStarted) == 0)
        {
            return;
        }

        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(_session.Ending);
            limit.CancelAfter(_session.CloseLimit);
            await _session.Transport.ClosePipelineAsync(PowerShellInstanceId, limit.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // It ends with the session.
        }
    }

    protected override void Dispose(bool isDisposing)
    {
        if (isDisposing && Interlocked.Exchange(ref _isClosed, 1) == 0)
        {
            _ = Task.Run(EndAsync);
        }

        base.Dispose(isDisposing);
    }
}
