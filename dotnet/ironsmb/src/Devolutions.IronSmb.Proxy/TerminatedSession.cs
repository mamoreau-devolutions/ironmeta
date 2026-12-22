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

    /// <summary>
    /// The calls that may be without a final answer. Credits do not limit those that got an interim response.
    /// </summary>
    private const int MaxCalls = 1024;

    private readonly Stream _client;
    private readonly IRequestSession _upstream;
    private readonly IRequestFilter _filter;
    private readonly Terminator _terminator;
    private readonly CancellationTokenSource _stop;
    private readonly Channel<byte[]> _answers = Channel.CreateUnbounded<byte[]>(new() { SingleReader = true });

    /// <summary>For the fields below. The filter has its own, as it is not ours.</summary>
    private readonly object _gate = new();

    private readonly object _filterGate = new();
    private readonly Dictionary<uint, Tree> _trees = [];
    private readonly Dictionary<FileId, Open> _opens = [];

    /// <summary>
    /// The calls without a final answer, by message id. Whoever takes one out of here answers it, or drops it.
    /// </summary>
    private readonly Dictionary<ulong, Flight> _flights = [];

    private readonly HashSet<Task> _tasks = [];
    private readonly SemaphoreSlim _written = new(0, 1);
    private long _queued;
    private Exception? _failure;

    public TerminatedSession(
        Stream client,
        IRequestSession upstream,
        InboundOptions options,
        IRequestFilter filter,
        CancellationToken cancellationToken)
    {
        _client = client;
        _upstream = upstream;
        _filter = filter;

        // The server would refuse a larger request.
        var maxIO = (int)Math.Min((uint)options.MaxIOSize, upstream.MaxIOSize);
        _terminator = new Terminator(options with { MaxIOSize = maxIO });
        _stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
    }

    /// <summary>Serves the client until it closes the connection.</summary>
    public async Task RunAsync()
    {
        var writing = WriteAnswersAsync();
        Exception? error = null;
        try
        {
            while (await SmbTransport.ReadFrameAsync(_client, _stop.Token).ConfigureAwait(false) is { } frame)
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
        catch (Exception e)
        {
            error = e;
        }

        // The filter must hear nothing more once this ends.
        await _stop.CancelAsync().ConfigureAwait(false);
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
        _answers.Writer.TryComplete();
        await writing.ConfigureAwait(false);

        // The caller may keep the session for other clients.
        await DisconnectTreesAsync(TakeTrees(null)).ConfigureAwait(false);
        if ((_failure ?? error) is { } failure)
        {
            ExceptionDispatchInfo.Throw(failure);
        }
    }

    public void Dispose()
    {
        _terminator.Dispose();
        _stop.Dispose();
        _written.Dispose();
    }

    private async Task WriteAnswersAsync()
    {
        try
        {
            await foreach (var answer in _answers.Reader.ReadAllAsync(_stop.Token).ConfigureAwait(false))
            {
                await SmbTransport.WriteFrameAsync(_client, answer, _stop.Token).ConfigureAwait(false);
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
        Interlocked.Add(ref _queued, frame.Length);
        _answers.Writer.TryWrite(frame);
    }

    /// <summary>Ends the connection, unless it is ending.</summary>
    private void Fail(Exception error)
    {
        lock (_gate)
        {
            if (_stop.IsCancellationRequested)
            {
                return;
            }

            _failure ??= error;
        }

        _ = _stop.CancelAsync();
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
            if (flight is not null && _flights.Remove(flight.Call.Header.MessageId))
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
        bool encrypt;
        lock (_gate)
        {
            if (CheckOwner(call) is { } status)
            {
                return Outcome.Error(status);
            }

            info = Describe(call);
            encrypt = _trees.GetValueOrDefault(call.Header.TreeId)?.Encrypt ?? false;
        }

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
            var responding = _upstream.RequestRawAsync(
                body, call.Header.TreeId, encrypt, call.Header.Flags & HeaderFlags.DfsOperations, flight.Cancellation);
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

        lock (_gate)
        {
            Learn(info, response);
        }

        lock (_filterGate)
        {
            _filter.OnResponse(info, response.Header.Status);
        }

        return new Outcome(response.Header.Status, response.Header.TreeId, response.Body);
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
    private void Learn(RequestInfo request, RawResponse response)
    {
        switch (request.Command, response.Body)
        {
            case (Command.TreeConnect, TreeConnectResponse connected):
                _trees[response.Header.TreeId] = new Tree(
                    request.SessionId,
                    request.Share ?? "",
                    (connected.ShareFlags & ShareFlags.EncryptData) != 0,
                    RequestInfo.SaysDfs(connected));
                break;
            case (Command.TreeDisconnect, _):
                ForgetTree(request.TreeId);
                break;
            case (Command.Create, CreateResponse created):
                _opens[created.FileId] = new Open(request.SessionId, request.TreeId, request.Share, request.Path ?? "");
                break;
            case (Command.Close, _) when request.FileId is { } closed:
                _opens.Remove(closed);
                break;
        }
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
    private async Task DisconnectTreesAsync(List<(uint TreeId, bool Encrypt)> trees)
    {
        using var limit = new CancellationTokenSource(s_cleanupTimeout);
        try
        {
            foreach (var (treeId, encrypt) in trees)
            {
                await _upstream.RequestRawAsync(
                    new TreeDisconnectRequest(), treeId, encrypt, cancellationToken: limit.Token).ConfigureAwait(false);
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
    /// <param name="IsDfs">Whether the server said that the share is a DFS one.</param>
    private sealed record Tree(ulong SessionId, string Share, bool Encrypt, bool IsDfs);

    private sealed record Open(ulong SessionId, uint TreeId, string? Share, string Path);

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

        public CancellationToken Cancellation => _cancellation.Token;

        public bool IsCancelled => _cancellation.IsCancellationRequested;

        /// <summary>Without running what waits for it, as the caller holds a lock.</summary>
        public void Cancel() => _ = _cancellation.CancelAsync();
    }
}
