using System.Runtime.ExceptionServices;
using System.Threading.Channels;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Server;

namespace Devolutions.IronSmb.Proxy;

/// <summary>
/// A connection of a client that the proxy terminates: it makes each request again on a session of its own.
/// </summary>
internal sealed class TerminatedSession : IDisposable
{
    /// <summary>
    /// How long a call may take before the client gets an interim response: clients time out requests that neither
    /// complete nor go async.
    /// </summary>
    private static readonly TimeSpan s_interimDelay = TimeSpan.FromMilliseconds(500);

    /// <summary>How long to wait for the server to disconnect the trees of a client that left.</summary>
    private static readonly TimeSpan s_cleanupTimeout = TimeSpan.FromSeconds(5);

    /// <summary>
    /// The answers that may wait for a client that does not read them, in bytes, before the proxy stops reading its
    /// requests.
    /// </summary>
    private const long MaxQueued = 16 << 20;

    /// <summary>The size of the key that names the source of a copy by the server ([MS-SMB2] 2.2.32.3).</summary>
    private const int ResumeKeySize = 24;

    /// <summary>
    /// The calls that may be without a final answer. Credits do not limit those that got an interim response.
    /// </summary>
    private const int MaxCalls = 1024;

    private readonly Stream _client;
    private readonly IRequestSession _upstream;
    private readonly IRequestFilter _filter;
    private readonly IPipeInterceptor? _interceptor;
    private readonly CancellationToken _cancellationToken;
    private readonly TimeSpan _loginTimeout;
    private readonly TimeProvider _time;
    private readonly Terminator _terminator;
    private readonly CancellationTokenSource _stop;

    /// <summary>For the last answers of the server.</summary>
    private readonly SmbEnding _settling;

    /// <summary>For the client to read them.</summary>
    private readonly SmbEnding _ending;

    private readonly Channel<byte[]> _answers = Channel.CreateUnbounded<byte[]>(new() { SingleReader = true });

    /// <summary>For the fields below. The filter has its own, as it is not ours.</summary>
    private readonly object _gate = new();

    private readonly object _filterGate = new();
    private readonly Dictionary<uint, Tree> _trees = [];
    private readonly Dictionary<FileId, Open> _opens = [];

    /// <summary>The open pipes that the interceptor may have; those of a tree that went too, until they
    /// ended.</summary>
    private readonly HashSet<InterceptedPipe> _pipes = [];

    /// <summary>
    /// The calls without a final answer, by message id. Whoever takes one out of here answers it, or drops it.
    /// </summary>
    private readonly Dictionary<ulong, Flight> _flights = [];

    private readonly HashSet<Task> _tasks = [];
    private readonly SemaphoreSlim _written = new(0, 1);
    private long _queued;
    private Exception? _failure;
    private bool _hasClientLeft;

    public TerminatedSession(
        Stream client,
        IRequestSession upstream,
        InboundOptions options,
        IRequestFilter filter,
        IPipeInterceptor? interceptor,
        CancellationToken cancellationToken)
    {
        _client = client;
        _upstream = upstream;
        _filter = filter;
        _interceptor = interceptor;
        _cancellationToken = cancellationToken;
        _loginTimeout = options.LoginTimeout;
        _time = options.Time;

        // The server would refuse a larger request.
        var maxIO = (int)Math.Min((uint)options.MaxIOSize, upstream.MaxIOSize);
        _terminator = new Terminator(options with { MaxIOSize = maxIO });
        _stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _settling = new SmbEnding(_stop.Token);
        _ending = new SmbEnding(_stop.Token);
    }

    /// <summary>
    /// Serves the client until it leaves, or breaks the protocol. It gets the answers to what it asked for before.
    /// </summary>
    public async Task RunAsync()
    {
        using var login = _time.CreateTimer(
            static state => ((TerminatedSession)state!).EndWithoutLogin(), this, _loginTimeout, Timeout.InfiniteTimeSpan);
        var writing = WriteAnswersAsync();
        Exception? error = null;
        try
        {
            while (await SmbProxy.ReadFrameAsync(_client, _ending, _stop.Token).ConfigureAwait(false) is { } frame)
            {
                foreach (var item in await _terminator.ReceiveAsync(frame, _stop.Token).ConfigureAwait(false))
                {
                    Handle(item);
                }

                // A client that does not read its answers gets no more of them.
                while (Interlocked.Read(ref _queued) > MaxQueued)
                {
                    await _written.WaitAsync(_stop.Token).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (_hasClientLeft)
        {
            // A write found out.
        }
        catch (Exception e)
        {
            error = e;
        }

        // What it still sends is read, or it might not read its answers.
        var draining = SmbTransport.DrainAsync(_client, _ending, _stop.Token);
        await SettleAsync().ConfigureAwait(false);

        // The filter must hear nothing more once this ends.
        Task[] tasks;
        lock (_gate)
        {
            foreach (var flight in _flights.Values)
            {
                flight.Cancel();
            }

            _flights.Clear();
            tasks = [.. _tasks];
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
        await EndPipesAsync(static _ => true).ConfigureAwait(false);
        _answers.Writer.TryComplete();

        // The caller may keep the session for other clients.
        await Task.WhenAll(EndClientAsync(writing, draining), DisconnectTreesAsync(TakeTrees(null)))
            .ConfigureAwait(false);
        if ((_failure ?? error) is { } failure)
        {
            ExceptionDispatchInfo.Throw(failure);
        }
    }

    public void Dispose()
    {
        _terminator.Dispose();
        _settling.Dispose();
        _ending.Dispose();
        _stop.Dispose();
        _written.Dispose();
    }

    /// <summary>
    /// Waits for the calls that the server answers by itself, as it would without the proxy; the others end here.
    /// </summary>
    private async Task SettleAsync()
    {
        Task[] tasks;
        lock (_gate)
        {
            foreach (var flight in _flights.Values)
            {
                if (Waits(flight.Call))
                {
                    flight.Cancel();
                }
            }

            tasks = [.. _tasks];
        }

        // Tasks do not fail.
        _settling.Begin();
        await Task.WhenAll(tasks).WaitAsync(_settling.Token)
            .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    /// <summary>
    /// Whether a call may take as long as others please: the other end of the pipe, or whoever holds the range or changes
    /// the directory. Under the gate.
    /// </summary>
    private bool Waits(Call call) => call.Body switch
    {
        ChangeNotifyRequest => true,
        LockRequest request => request.Locks.Any(
            range => (range.Flags & (LockFlags.FailImmediately | LockFlags.Unlock)) == 0),
        ReadRequest or IoctlRequest =>
            _trees.GetValueOrDefault(call.Header.TreeId) is { Response.ShareType: ShareType.Pipe },
        _ => false,
    };

    /// <summary>
    /// Writes the last answers, and waits for the client to close the connection: see
    /// <see cref="SmbTransport.EndWritingAsync"/>.
    /// </summary>
    private async Task EndClientAsync(Task writing, Task draining)
    {
        _ending.Begin();
        try
        {
            await writing.WaitAsync(_ending.Token).ConfigureAwait(false);
            if (await SmbTransport.EndWritingAsync(_client, _ending.Token).ConfigureAwait(false))
            {
                await draining.WaitAsync(_ending.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        await Task.WhenAll(writing, draining).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    private async Task WriteAnswersAsync()
    {
        try
        {
            await foreach (var answer in _answers.Reader.ReadAllAsync(_stop.Token).ConfigureAwait(false))
            {
                if (!await SmbProxy.TryWriteFrameAsync(_client, answer, _ending, _stop.Token).ConfigureAwait(false))
                {
                    End(null);
                    return;
                }

                Interlocked.Add(ref _queued, -answer.Length);
                if (_written.CurrentCount == 0)
                {
                    // Only here: it stays at one at most.
                    _written.Release();
                }
            }
        }
        catch (Exception e)
        {
            Fail(e);
        }
    }

    private void Send(byte[] frame)
    {
        _settling.Progress();
        Interlocked.Add(ref _queued, frame.Length);
        _answers.Writer.TryWrite(frame);
    }

    private void Fail(Exception error) => End(error);

    /// <summary>Ends the connection, unless it is ending: for an error, or because the client left.</summary>
    private void End(Exception? error)
    {
        lock (_gate)
        {
            if (_stop.IsCancellationRequested)
            {
                return;
            }

            _failure ??= error;
            _hasClientLeft = _failure is null;
        }

        _ = _stop.CancelAsync();
    }

    private void EndWithoutLogin()
    {
        if (!_terminator.HasLoggedIn)
        {
            Fail(new TimeoutException("nobody logged in in time"));
        }
    }

    private void Handle(ClientEvent item)
    {
        switch (item)
        {
            case ClientEvent.Send(var frame):
                Send(frame);
                break;
            case ClientEvent.Cancel cancel:
                Cancel(cancel);
                break;
            case ClientEvent.LoggedOff(var sessionId, var answer):
                LogOff(sessionId);
                var trees = TakeTrees(sessionId);
                Start(async () =>
                {
                    await EndPipesAsync(pipe => pipe.SessionId == sessionId).ConfigureAwait(false);
                    await DisconnectTreesAsync(trees).ConfigureAwait(false);
                    Send(answer);
                });
                break;
            case ClientEvent.Calls(var calls) when calls.Exists(call => call.IsRelated):
                Make(calls);
                break;
            case ClientEvent.Calls(var calls):
                calls.ForEach(call => Make([call]));
                break;
        }
    }

    private void Start(Func<Task> work)
    {
        lock (_gate)
        {
            _tasks.RemoveWhere(static task => task.IsCompleted);
            _tasks.Add(Task.Run(async () =>
            {
                try
                {
                    await work().ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    Fail(e);
                }
            }));
        }
    }

    private void Make(List<Call> calls)
    {
        List<Flight> flights;
        lock (_gate)
        {
            if (_flights.Count + calls.Count > MaxCalls)
            {
                calls.ForEach(call =>
                    Send(_terminator.RespondError(call, NtStatus.InsufficientResources, null)));
                return;
            }

            flights = calls.ConvertAll(call => new Flight(call));
            flights.ForEach(flight => _flights[flight.Call.Header.MessageId] = flight);
        }

        Start(() => RunAsync(flights));
    }

    private void Cancel(ClientEvent.Cancel cancel)
    {
        lock (_gate)
        {
            var flight = _flights.Values.FirstOrDefault(flight =>
                flight.Call.Header.SessionId == cancel.SessionId
                && (cancel.AsyncId is { } asyncId
                    ? flight.AsyncId == asyncId
                    : flight.Call.Header.MessageId == cancel.MessageId));

            // The client gave up what a CLOSE closes: were that not made, it would stay open on the server.
            if (flight is { IsCommitted: false }
                && flight.Call.Body is not (CloseRequest or TreeDisconnectRequest)
                && _flights.Remove(flight.Call.Header.MessageId))
            {
                flight.Cancel();
                Send(_terminator.RespondError(flight.Call, NtStatus.Cancelled, flight.AsyncId));
            }
        }
    }

    /// <summary>The calls of the session end unanswered: the keys to answer them are gone.</summary>
    private void LogOff(ulong sessionId)
    {
        lock (_gate)
        {
            foreach (var (messageId, flight) in _flights)
            {
                if (flight.Call.Header.SessionId == sessionId)
                {
                    _flights.Remove(messageId);
                    flight.Cancel();
                    _terminator.Abandon(flight.Call, flight.AsyncId);
                }
            }
        }
    }

    /// <summary>
    /// Makes the calls of a group in order; a related call uses the handle the previous one opened.
    /// </summary>
    private async Task RunAsync(List<Flight> flights)
    {
        FileId? previousFile = null;

        // A failed CREATE fails the related calls after it. After another failure they go on, so that the CLOSE of a
        // CREATE, READ, CLOSE chain is made whatever the READ gives.
        NtStatus? createFailed = null;

        // The tree that a TREE_CONNECT of this group connected.
        uint? connected = null;
        foreach (var flight in flights)
        {
            var call = flight.Call;
            if (!call.IsRelated)
            {
                (previousFile, createFailed, connected) = (null, null, null);
            }
            else if (createFailed is { } failed)
            {
                Answer(flight, Outcome.Error(failed));
                continue;
            }

            // [MS-SMB2] 3.3.5.2.7.2: a related request uses the tree of the one before it.
            if (call.IsRelated && connected is { } tree)
            {
                call = call with { Header = call.Header with { TreeId = tree } };
            }

            if (previousFile is { } file && RequestHandles.HandleOf(call.Body) == FileId.Related)
            {
                call = call with { Body = RequestHandles.WithHandle(call.Body, file) };
            }

            // The handle that a later related call means: the one this call names, or opens.
            previousFile = RequestHandles.HandleOf(call.Body) ?? previousFile;
            flight.Call = call;
            var outcome = await MakeAsync(flight).ConfigureAwait(false);
            switch (outcome.Body)
            {
                case CreateResponse created:
                    previousFile = created.FileId;
                    break;
                case TreeConnectResponse:
                    connected = outcome.TreeId;
                    break;
                default:
                    createFailed = call.Body is CreateRequest ? outcome.Status : createFailed;
                    break;
            }

            Answer(flight, outcome);
        }
    }

    /// <summary>Answers a call, unless it was cancelled: then the client has its answer.</summary>
    private void Answer(Flight flight, Outcome outcome)
    {
        lock (_gate)
        {
            if (_flights.GetValueOrDefault(flight.Call.Header.MessageId) == flight)
            {
                _flights.Remove(flight.Call.Header.MessageId);
                Send(_terminator.Respond(
                    flight.Call,
                    outcome.Status,
                    outcome.TreeId ?? flight.Call.Header.TreeId,
                    outcome.Body,
                    flight.AsyncId));
            }
        }
    }

    private async Task<Outcome> MakeAsync(Flight flight)
    {
        if (flight.IsCancelled)
        {
            return Outcome.Error(NtStatus.Cancelled);
        }

        var call = flight.Call;
        RequestInfo info;
        Tree? tree;
        Open? open;
        lock (_gate)
        {
            if (CheckOwner(call) is { } status)
            {
                return Outcome.Error(status);
            }

            info = Describe(call);
            tree = _trees.GetValueOrDefault(call.Header.TreeId);
            open = info.FileId is { } file ? _opens.GetValueOrDefault(file) : null;
        }

        var encrypt = tree?.Encrypt ?? false;

        Verdict verdict;
        lock (_filterGate)
        {
            verdict = _filter.OnRequest(info);
        }

        if (verdict is Verdict.Deny denied)
        {
            return Outcome.Error(denied.Status);
        }

        var body = verdict is Verdict.Rewrite rewrite ? rewrite.Body : call.Body;
        if (body is CreateRequest create)
        {
            // Oplocks, leases and durable handles belong to a connection the client does not have.
            body = create with
            {
                RequestedOplockLevel = OplockLevel.None,
                Contexts = [.. create.Contexts.Where(context => !IsOfConnection(context))],
            };
        }

        RawResponse response;
        try
        {
            var responding = AnswerAsync(flight, body, encrypt);
            using (var responded = new CancellationTokenSource())
            {
                await Task.WhenAny(responding, Task.Delay(s_interimDelay, responded.Token)).ConfigureAwait(false);
                await responded.CancelAsync().ConfigureAwait(false);
            }

            // Not for a TREE_CONNECT: an async response has no field for the id of the new tree.
            if (!responding.IsCompleted && call.Body is not TreeConnectRequest)
            {
                SendInterim(flight);
            }

            response = await responding.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (flight.IsCancelled)
        {
            return Outcome.Error(NtStatus.Cancelled);
        }
        catch (Exception)
        {
            // The session to the server failed, not the client.
            return Outcome.Error(NtStatus.UnexpectedNetworkError);
        }

        (RequestBody Body, uint TreeId)? undo = null;
        lock (_gate)
        {
            // From here on it is too late to cancel the call. When it was, the client knows nothing of what it made.
            if (!Commit(flight))
            {
                undo = Undo(body, call.Header.TreeId, response);
            }

            if (undo is null)
            {
                Learn(info, response, call.User, tree, open);
            }
        }

        lock (_filterGate)
        {
            _filter.OnResponse(info, response.Header.Status);
        }

        if (undo is var (undoing, treeId))
        {
            await CleanUpAsync([(undoing, treeId, encrypt)]).ConfigureAwait(false);
            return Outcome.Error(NtStatus.Cancelled);
        }

        return new Outcome(response.Header.Status, response.Header.TreeId, response.Body);
    }

    /// <summary>
    /// The request that undoes what a cancelled one made, on its tree: nobody would close the handle, disconnect the
    /// tree or unlock the range.
    /// </summary>
    private static (RequestBody Body, uint TreeId)? Undo(RequestBody request, uint treeId, RawResponse response) =>
        (request, response.Body) switch
        {
            _ when !response.Header.Status.IsSuccess() => null,
            (_, CreateResponse created) => (new CloseRequest { FileId = created.FileId }, treeId),
            (_, TreeConnectResponse) => (new TreeDisconnectRequest(), response.Header.TreeId),
            (LockRequest locking, LockResponse) when locking.Undo() is { } unlocking => (unlocking, treeId),
            _ => null,
        };

    /// <summary>Makes a request that the filter let through: on the server, or on the service of its pipe.</summary>
    private async Task<RawResponse> AnswerAsync(Flight flight, RequestBody body, bool encrypt)
    {
        if (_interceptor is null)
        {
            return await ForwardAsync(flight, body, encrypt, flight.Cancellation).ConfigureAwait(false);
        }

        if (body is TreeDisconnectRequest)
        {
            var treeId = flight.Call.Header.TreeId;
            await EndPipesAsync(pipe => pipe.TreeId == treeId).ConfigureAwait(false);
        }

        InterceptedPipe? pipe;
        lock (_gate)
        {
            pipe = RequestHandles.HandleOf(body) is { } file ? _opens.GetValueOrDefault(file)?.Pipe : null;
        }

        switch (pipe is null ? null : body)
        {
            case CloseRequest:
                await EndPipesAsync(other => other == pipe).ConfigureAwait(false);
                break;
            case WriteRequest write:
                if (await WritePipeAsync(flight, pipe!, write.Data).ConfigureAwait(false) is { } written)
                {
                    return Local(flight, written, new WriteResponse { Count = (uint)write.Data.Length });
                }

                break;
            case ReadRequest read:
                return await ReadPipeAsync(
                    flight,
                    pipe!,
                    body,
                    encrypt,
                    read.Length,
                    static data => new ReadResponse { Data = data }).ConfigureAwait(false);
            case IoctlRequest { ControlCode: ControlCode.PipeTransceive } ioctl:
                switch (await WritePipeAsync(flight, pipe!, ioctl.Input).ConfigureAwait(false))
                {
                    case { } status when status != NtStatus.Success:
                        return Local(flight, status, new ErrorResponse());

                    // Without input it only reads, also while nobody has the pipe.
                    case null when !ioctl.Input.IsEmpty:
                        break;
                    default:
                        return await ReadPipeAsync(
                            flight,
                            pipe!,
                            body,
                            encrypt,
                            ioctl.MaxOutputResponse,
                            data => ResponseTo(ioctl, data)).ConfigureAwait(false);
                }

                break;
            case IoctlRequest { ControlCode: ControlCode.PipePeek } ioctl when pipe!.Service is { } service:
                var (peeked, output) = service.Peek(ioctl.MaxOutputResponse);
                return Local(flight, peeked, ResponseTo(ioctl, output));
        }

        return await ForwardAsync(flight, body, encrypt, flight.Cancellation).ConfigureAwait(false);

        static IoctlResponse ResponseTo(IoctlRequest request, ReadOnlyMemory<byte> output) =>
            new() { ControlCode = request.ControlCode, FileId = request.FileId, Output = output };
    }

    /// <summary>
    /// Gives what the client writes to the service of a pipe; null when it is for the server. The first bytes decide.
    /// </summary>
    private static async Task<NtStatus?> WritePipeAsync(
        Flight flight, InterceptedPipe pipe, ReadOnlyMemory<byte> data) => pipe.Decide(data.Span) switch
        {
            (PipeState.Broken, _) => NtStatus.PipeBroken,
            (PipeState.Served, true) => NtStatus.Success,
            (PipeState.Served, false) =>
                await pipe.Service!.WriteAsync(data, flight.Cancellation).ConfigureAwait(false),
            _ => null,
        };

    /// <summary>
    /// Reads a message from whoever has the pipe. A read that waits at the server when the pipe is taken is cancelled
    /// there, and goes to the service.
    /// </summary>
    private async Task<RawResponse> ReadPipeAsync(
        Flight flight,
        InterceptedPipe pipe,
        RequestBody body,
        bool encrypt,
        uint max,
        Func<ReadOnlyMemory<byte>, ResponseBody> respond)
    {
        switch (pipe.StartRead())
        {
            case PipeState.Relayed:
                return await ForwardAsync(flight, body, encrypt, flight.Cancellation).ConfigureAwait(false);
            case PipeState.Undecided:
                try
                {
                    using var stop = CancellationTokenSource.CreateLinkedTokenSource(flight.Cancellation, pipe.Taken);
                    return await ForwardAsync(flight, body, encrypt, stop.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!flight.IsCancelled && pipe.Taken.IsCancellationRequested)
                {
                }
                finally
                {
                    pipe.EndRead();
                }

                break;
        }

        if (pipe.Service is not { } service)
        {
            return Local(flight, NtStatus.PipeBroken, new ErrorResponse());
        }

        var (status, data) = await service.ReadAsync(max, () => Commit(flight), flight.Cancellation)
            .ConfigureAwait(false);
        return Local(flight, status, respond(data));
    }

    /// <summary>Makes a request on the server.</summary>
    private Task<RawResponse> ForwardAsync(
        Flight flight, RequestBody body, bool encrypt, CancellationToken cancellationToken) =>
        _upstream.RequestRawAsync(
            body,
            flight.Call.Header.TreeId,
            encrypt,
            flight.Call.Header.Flags & HeaderFlags.DfsOperations,
            cancellationToken);

    /// <summary>An answer that is not the server's. Only a success, or a part of a message, has a body.</summary>
    private static RawResponse Local(Flight flight, NtStatus status, ResponseBody body) => new(
        new Header { Status = status, TreeId = flight.Call.Header.TreeId },
        status is NtStatus.Success or NtStatus.BufferOverflow ? body : new ErrorResponse(),
        false);

    /// <summary>
    /// The client can no longer cancel the call, which was made, or whose answer takes a message out of a pipe; false
    /// when it did.
    /// </summary>
    private bool Commit(Flight flight)
    {
        lock (_gate)
        {
            flight.IsCommitted = _flights.GetValueOrDefault(flight.Call.Header.MessageId) == flight;
            return flight.IsCommitted;
        }
    }

    /// <summary>Ends the services of pipes, all at once.</summary>
    private async Task EndPipesAsync(Func<InterceptedPipe, bool> which)
    {
        InterceptedPipe[] pipes;
        lock (_gate)
        {
            pipes = [.. _pipes.Where(which)];
        }

        var grace = _cancellationToken.IsCancellationRequested ? TimeSpan.Zero : ServedPipe.Grace;
        await Task.WhenAll(pipes.Select(pipe => pipe.EndAsync(grace))).ConfigureAwait(false);
        lock (_gate)
        {
            _pipes.ExceptWith(pipes);
        }
    }

    private void SendInterim(Flight flight)
    {
        lock (_gate)
        {
            // Not after the answer to a CANCEL.
            if (_flights.GetValueOrDefault(flight.Call.Header.MessageId) == flight)
            {
                (flight.AsyncId, var frame) = _terminator.Interim(flight.Call);
                Send(frame);
            }
        }
    }

    private static bool IsOfConnection(CreateContext context) =>
        CreateContext.Find([context], CreateContext.RequestLease) is not null
        || CreateContext.Find([context], CreateContext.DurableHandleRequest) is not null
        || CreateContext.Find([context], CreateContext.DurableHandleRequestV2) is not null
        || CreateContext.Find([context], CreateContext.DurableHandleReconnect) is not null
        || CreateContext.Find([context], CreateContext.DurableHandleReconnectV2) is not null;

    /// <summary>
    /// The status of a call on a tree or a handle of another session of the client ([MS-SMB2] 3.3.5.2.11, 3.3.5.10):
    /// the server cannot tell them apart, as they all come from the proxy's session.
    /// </summary>
    private NtStatus? CheckOwner(Call call)
    {
        if (call.Body is TreeConnectRequest)
        {
            return null;
        }

        var sessionId = call.Header.SessionId;
        if (_trees.GetValueOrDefault(call.Header.TreeId)?.SessionId != sessionId)
        {
            return NtStatus.NetworkNameDeleted;
        }

        // A copy names its source, which must be of the session too.
        if (call.Body is IoctlRequest
            {
                ControlCode: ControlCode.SrvCopyChunk or ControlCode.SrvCopyChunkWrite,
            } copy
            && (copy.Input.Length < ResumeKeySize || !_opens.Values.Any(open => open.SessionId == sessionId
                && open.ResumeKey.Span.SequenceEqual(copy.Input.Span[..ResumeKeySize]))))
        {
            return NtStatus.ObjectNameNotFound;
        }

        // Requests that are not about a handle (some control codes) carry the related one.
        return RequestHandles.HandleOf(call.Body) is { } file && file != FileId.Related
            && _opens.GetValueOrDefault(file)?.SessionId != sessionId
            ? NtStatus.FileClosed
            : null;
    }

    private RequestInfo Describe(Call call)
    {
        var handle = RequestHandles.HandleOf(call.Body);
        var open = handle is { } id ? _opens.GetValueOrDefault(id) : null;
        var tree = _trees.GetValueOrDefault(call.Header.TreeId);
        return new RequestInfo
        {
            Command = call.Body.Command,
            MessageId = call.Header.MessageId,
            SessionId = call.Header.SessionId,
            TreeId = call.Header.TreeId,
            Share = call.Body is TreeConnectRequest connect
                ? connect.Path
                : tree?.Share ?? open?.Share,
            Path = call.Body is CreateRequest create ? create.Name : open?.Path,
            IsDfs = (call.Header.Flags & HeaderFlags.DfsOperations) != 0,
            IsDfsShare = tree?.IsDfs ?? false,
            FileId = handle,
            Visibility = Visibility.Terminated,
            Body = call.Body,
        };
    }

    /// <summary>Follows the trees and opens.</summary>
    /// <param name="request">The request.</param>
    /// <param name="response">Its answer.</param>
    /// <param name="user">Who made it.</param>
    /// <param name="tree">Its tree, when it was made: the server may have given the id to another one since.</param>
    /// <param name="open">Its open, likewise.</param>
    private void Learn(RequestInfo request, RawResponse response, string user, Tree? tree, Open? open)
    {
        switch (request.Command, response.Body)
        {
            case (Command.TreeConnect, TreeConnectResponse connected):
                ForgetTree(response.Header.TreeId);
                _trees[response.Header.TreeId] = new Tree(
                    request.SessionId,
                    request.Share ?? "",
                    (connected.ShareFlags & ShareFlags.EncryptData) != 0,
                    connected,
                    RequestInfo.SaysDfs(connected));
                break;
            case (Command.TreeDisconnect, _)
                when ReferenceEquals(_trees.GetValueOrDefault(request.TreeId), tree):
                ForgetTree(request.TreeId);
                break;
            case (Command.Create, CreateResponse created):
                _opens[created.FileId] = new Open(
                    request.SessionId,
                    request.TreeId,
                    request.Share,
                    request.Path ?? "",
                    LearnPipe(request, created, user));
                break;
            case (Command.Ioctl, IoctlResponse { ControlCode: ControlCode.SrvRequestResumeKey } key)
                when open is not null && key.Output.Length >= ResumeKeySize:
                open.ResumeKey = key.Output[..ResumeKeySize].ToArray();
                break;
            case (Command.Close, _) when request.FileId is { } closed
                && ReferenceEquals(_opens.GetValueOrDefault(closed), open):
                _opens.Remove(closed);
                break;
        }
    }

    /// <summary>What was opened, if it is a pipe that the interceptor may take.</summary>
    private InterceptedPipe? LearnPipe(RequestInfo request, CreateResponse created, string user)
    {
        if (_interceptor is null
            || _trees.GetValueOrDefault(request.TreeId) is not { Response.ShareType: ShareType.Pipe } tree)
        {
            return null;
        }

        var pipe = new InterceptedPipe(
            request.SessionId,
            new PipeOpen(request.Path ?? "", user),
            new LentOpen(request.TreeId, tree.Share, tree.Encrypt, tree.Response, created),
            _interceptor);
        _pipes.Add(pipe);
        return pipe;
    }

    /// <summary>Forgets a tree and its opens, which the server closes with it.</summary>
    private void ForgetTree(uint treeId)
    {
        _trees.Remove(treeId);
        foreach (var (file, open) in _opens)
        {
            if (open.TreeId == treeId)
            {
                _opens.Remove(file);
            }
        }
    }

    /// <summary>Takes out the trees of a session, or all of them.</summary>
    private List<(uint TreeId, bool Encrypt)> TakeTrees(ulong? sessionId)
    {
        lock (_gate)
        {
            var trees = _trees.Where(tree => sessionId is null || tree.Value.SessionId == sessionId)
                .Select(tree => (tree.Key, tree.Value.Encrypt)).ToList();
            trees.ForEach(tree => ForgetTree(tree.Key));
            return trees;
        }
    }

    /// <summary>Disconnects trees on the server, which closes what is open on them.</summary>
    private Task DisconnectTreesAsync(List<(uint TreeId, bool Encrypt)> trees) => CleanUpAsync(
        trees.ConvertAll(static tree => ((RequestBody)new TreeDisconnectRequest(), tree.TreeId, tree.Encrypt)));

    /// <summary>Makes requests of the proxy itself, one after the other.</summary>
    private async Task CleanUpAsync(List<(RequestBody Body, uint TreeId, bool Encrypt)> requests)
    {
        using var limit = new CancellationTokenSource(s_cleanupTimeout);
        try
        {
            foreach (var (body, treeId, encrypt) in requests)
            {
                await _upstream.RequestRawAsync(
                    body, treeId, encrypt, cancellationToken: limit.Token).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
            // Then they end with the session.
        }
    }

    /// <param name="SessionId">
    /// The client's session, the only one that may use the tree: they all share the proxy's.
    /// </param>
    /// <param name="Share">The path of the share, as the client gave it.</param>
    /// <param name="Encrypt">Whether the server wants its requests encrypted.</param>
    /// <param name="Response">What the server answered.</param>
    /// <param name="IsDfs">Whether the server said that the share is a DFS one.</param>
    private sealed record Tree(
        ulong SessionId, string Share, bool Encrypt, TreeConnectResponse Response, bool IsDfs);

    private sealed record Open(ulong SessionId, uint TreeId, string? Share, string Path, InterceptedPipe? Pipe)
    {
        /// <summary>What names it as the source of a copy by the server; empty when nobody asked.</summary>
        public ReadOnlyMemory<byte> ResumeKey { get; set; }
    }

    /// <summary>The final response to a call.</summary>
    private sealed record Outcome(NtStatus Status, uint? TreeId, ResponseBody Body)
    {
        public static Outcome Error(NtStatus status) => new(status, null, new ErrorResponse());
    }

    /// <summary>A call being made.</summary>
    private sealed class Flight
    {
        /// <summary>Ends this call, not the others of its compound. It has no timer, so nothing to dispose
        /// of.</summary>
        private readonly CancellationTokenSource _cancellation = new();

        public Flight(Call call) => Call = call;

        public Call Call { get; set; }

        /// <summary>That of the interim response, once it was sent.</summary>
        public ulong? AsyncId { get; set; }

        /// <summary>
        /// It has a message of a pipe that nobody else gets: too late for the client to cancel it.
        /// </summary>
        public bool IsCommitted { get; set; }

        public CancellationToken Cancellation => _cancellation.Token;

        public bool IsCancelled => _cancellation.IsCancellationRequested;

        /// <summary>Without running what waits for it, as the caller holds a lock.</summary>
        public void Cancel() => _ = _cancellation.CancelAsync();
    }
}
