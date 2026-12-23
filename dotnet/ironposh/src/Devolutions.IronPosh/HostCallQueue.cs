using System.Threading.Channels;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>
/// Makes the host calls of one pipeline, or of the session, one after the other, apart from the loop that receives: the
/// user may take a while, and other pipelines go on.
/// </summary>
internal sealed class HostCallQueue
{
    private readonly RunspacePool _pool;
    private readonly Guid _pipelineId;
    private readonly CancellationToken _over;

    /// <summary>Of who opened the session or started the pipeline: the host is called as they are.</summary>
    private readonly CallerContext _caller = new();
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly Channel<PsHostCall> _calls = Channel.CreateUnbounded<PsHostCall>(
        new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });

    private Task? _running;

    /// <param name="pool">The pool.</param>
    /// <param name="pipelineId">The pipeline; empty for the session.</param>
    /// <param name="over">Canceled when nobody waits for answers any more.</param>
    public HostCallQueue(RunspacePool pool, Guid pipelineId, CancellationToken over)
    {
        _pool = pool;
        _pipelineId = pipelineId;
        _over = over;
    }

    /// <summary>Takes no more calls. What was written before is still given to the host.</summary>
    public void Complete() => _calls.Writer.TryComplete();

    /// <summary>
    /// Completes when no call is in progress, after <see cref="Complete"/> or once the session is closed.
    /// </summary>
    public Task Completion => _running ?? Task.CompletedTask;

    /// <summary>Called by the loop that receives only.</summary>
    public void Add(PsHostCall call)
    {
        _calls.Writer.TryWrite(call);
        _running ??= _caller.Start(RunAsync);
    }

    private async Task RunAsync()
    {
        try
        {
            await foreach (var call in _calls.Reader.ReadAllAsync(_pool.Closing).ConfigureAwait(false))
            {
                await InvokeIfWantedAsync(call).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (RunspacePool.IsExpected(e))
        {
            // The pipeline or the session is over.
        }
    }

    /// <summary>Makes a call that was not added, now.</summary>
    public async Task InvokeAsync(PsHostCall call)
    {
        try
        {
            await InvokeIfWantedAsync(call).ConfigureAwait(false);
        }
        catch (Exception e) when (RunspacePool.IsExpected(e))
        {
            // The pipeline or the session is over, which the reader is about to learn.
        }
    }

    private Task InvokeIfWantedAsync(PsHostCall call) => call.NeedsResponse && _over.IsCancellationRequested
        ? Task.CompletedTask
        : InvokeAsync(call, call.NeedsResponse ? _over : _pool.Closing);

    private async Task InvokeAsync(PsHostCall call, CancellationToken cancellationToken)
    {
        PsHostResponse response;
        try
        {
            var host = _pool.Options.Host ?? throw new NotSupportedException($"there is no host for {call.Method}");
            var result = call.NeedsResponse
                ? await AskAsync(host, call, cancellationToken).ConfigureAwait(false)
                : await host.InvokeAsync(call, cancellationToken).ConfigureAwait(false);
            response = new PsHostResponse(call.CallId, call.Method, result);
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested)
        {
            // Whatever a host throws, the script gets it: it decides what happens.
            response = Failed(call, e);
        }
        catch (Exception)
        {
            // Nobody waits for it any more, whatever it is.
            return;
        }

        if (!call.NeedsResponse)
        {
            return;
        }

        try
        {
            await AnswerAsync(response, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (!RunspacePool.IsExpected(e) || e is TimeoutException)
        {
            // The answer cannot be written, or the key for the secret in it did not come. Nothing was sent, and the script
            // waits.
            try
            {
                await AnswerAsync(Failed(call, e), cancellationToken).ConfigureAwait(false);
            }
            catch (Exception x)
            {
                NotAnswered(x);
            }
        }
        catch (Exception e)
        {
            NotAnswered(e);
        }

        void NotAnswered(Exception e)
        {
            // The script would wait for ever: its pipeline ends instead, if it has not.
            if (!cancellationToken.IsCancellationRequested)
            {
                _pool.FailPipeline(_pipelineId, e);
            }
        }
    }

    /// <summary>
    /// Has the host ask the user. Some ways to ask cannot be canceled, and block the thread as well: such a host is left behind
    /// once nobody waits for its answer.
    /// </summary>
    private static async Task<PsValue?> AskAsync(PsHost host, PsHostCall call, CancellationToken cancellationToken)
    {
        var asking = Task.Run(async () => await host.InvokeAsync(call, cancellationToken).ConfigureAwait(false), CancellationToken.None);
        try
        {
            return await asking.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!asking.IsCompleted)
        {
            // The others need a moment to take the question back.
            await ((Task)asking).WaitAsync(RunspacePool.CloseWait, CancellationToken.None)
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            throw;
        }
    }

    private static PsHostResponse Failed(PsHostCall call, Exception e) => new(call.CallId, call.Method, Error: new PsErrorRecord(e.Message)
    {
        FullyQualifiedErrorId = e.GetType().Name,
        Category = e is NotSupportedException or NotImplementedException
            ? PsErrorCategory.NotImplemented
            : PsErrorCategory.InvalidOperation,
        CategoryReason = e.GetType().Name,
    });

    private Task AnswerAsync(PsHostResponse response, CancellationToken cancellationToken) => _pool.SendAsync(
        _pipelineId == Guid.Empty ? PsrpMessageType.RunspacePoolHostResponse : PsrpMessageType.PipelineHostResponse,
        _pipelineId,
        PsrpStream.PromptResponse,
        _lock,
        response.ToValue(),
        cancellationToken,
        cancellationToken);
}
