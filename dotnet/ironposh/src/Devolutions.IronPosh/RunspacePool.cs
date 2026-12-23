using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Security.Authentication;
using Devolutions.IronMeta.Core;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>
/// A session with a remote PowerShell: a pool of runspaces in which pipelines run (MS-PSRP). Its members may be used by
/// several threads at once.
/// </summary>
/// <example>
/// <code>
/// await using var pool = await RunspacePool.OpenAsync(transport);
/// var result = await pool.InvokeAsync(PsPipeline.Script("param($Name) Get-Service $Name").AddParameter("Name", "W*"));
/// foreach (var service in result.EnsureNoErrors().Output)
/// {
///     Console.WriteLine(service["DisplayName"]);
/// }
/// </code>
/// </example>
public sealed class RunspacePool : IAsyncDisposable
{
    private readonly IPsrpTransport _transport;
    private readonly RunspacePoolOptions _options;
    private readonly Fragmenter _fragmenter;

    /// <summary>Messages must be sent in the order they were numbered in, within a stream.</summary>
    private readonly SemaphoreSlim _sessionLock = new(1, 1);

    private readonly ConcurrentDictionary<Guid, RunningPipeline> _pipelines = new();
    private readonly ConcurrentDictionary<long, TaskCompletionSource<PsValue>> _requests = new();
    private readonly TaskCompletionSource _opened = NewCompletion();
    private readonly TaskCompletionSource<SessionKey> _key = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _closing = new();
    private readonly HostCallQueue _hostCalls;
    private readonly object _stateLock = new();

    private SessionKeyExchange? _keyExchange;

    /// <summary>The sending of the public key.</summary>
    private Task? _publicKey;
    private Task _receiving = Task.CompletedTask;
    private RunspacePoolException? _failure;
    private long _lastRequest;
    private int _sessionAnswers;
    private bool _isClosing;
    private Task _closed = Task.CompletedTask;
    private int _isDisposed;

    private RunspacePool(IPsrpTransport transport, RunspacePoolOptions options)
    {
        _transport = transport;
        _options = options;
        _fragmenter = new Fragmenter(transport.MaxFragmentSize);
        _hostCalls = new HostCallQueue(this, Guid.Empty, _closing.Token);
    }

    /// <summary>The number of the pool, which is that of the session on the server.</summary>
    public Guid Id { get; } = Guid.NewGuid();

    /// <summary>What the server tells about itself, such as its <c>PSVersionTable</c>; null when it tells nothing.</summary>
    public PsDictionary? ApplicationPrivateData { get; private set; }

    /// <summary>The version of PowerShell on the server, when it tells it.</summary>
    public Version? ServerVersion => ApplicationPrivateData?["PSVersionTable"]?["PSVersion"]?.ToClrValue() switch
    {
        Version version => version,

        // PowerShell 7 sends a semantic version, which may have a label.
        PsObject o when Version.TryParse(o.ToString().Split('-', '+')[0], out var version) => version,
        string text when Version.TryParse(text.Split('-', '+')[0], out var version) => version,
        _ => null,
    };

    /// <summary>The version of the remoting protocol of the server.</summary>
    public Version? ServerProtocolVersion { get; private set; }

    /// <summary>
    /// Whether the session can be used. A lost connection makes it false when it is noticed, which may take until the next
    /// use.
    /// </summary>
    public bool IsOpen => _opened.Task.IsCompletedSuccessfully && _failure is null && !_isClosing;

    /// <summary>Completes when the session has ended, for whatever reason.</summary>
    public Task Closed => _receiving;

    /// <summary>Opens a pool over a transport, of which it takes ownership, even when it fails.</summary>
    /// <param name="transport">A transport that is not open yet.</param>
    /// <param name="options">How to open it.</param>
    /// <param name="cancellationToken">Gives up.</param>
    /// <exception cref="RunspacePoolException">
    /// The connection was lost, or the server refused, sent something else than PowerShell does, or took too long to open
    /// the session.
    /// </exception>
    /// <remarks>
    /// Other exceptions of the transport come as they are, such as those for refused credentials or certificates, a
    /// <see cref="SocketException"/> for a refused connection, or a <see cref="TimeoutException"/> for one that took too long.
    /// </remarks>
    public static async Task<RunspacePool> OpenAsync(
        IPsrpTransport transport, RunspacePoolOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        options ??= new RunspacePoolOptions();
        ArgumentOutOfRangeException.ThrowIfLessThan(options.MinRunspaces, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.MaxRunspaces, options.MinRunspaces);
        var pool = new RunspacePool(transport, options);
        try
        {
            await pool.OpenAsync(cancellationToken).ConfigureAwait(false);
            return pool;
        }
        catch
        {
            pool.Fail(new RunspacePoolException("the session was not opened"));
            await pool.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async Task OpenAsync(CancellationToken cancellationToken)
    {
        var host = _options.Host is null ? PsHostInfo.None : PsHostInfo.WithUi(_options.Host.Console);
        var blocks = _fragmenter.Fragment(
            Message(PsrpMessageType.SessionCapability, Guid.Empty, SessionCapability.Default.ToValue()),
            Message(
                PsrpMessageType.InitRunspacePool,
                Guid.Empty,
                new InitRunspacePool(
                    _options.MinRunspaces, _options.MaxRunspaces, host, _options.ApplicationArguments,
                    _options.ThreadOptions, _options.ApartmentState).ToValue()));

        ExpectSessionData(1);
        _receiving = ReceiveAsync();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (_transport is OutOfProcessTransport)
        {
            // It is connected already, and has no limits of its own: a server that says nothing is one that does not open.
            limit.CancelAfter(_options.OpenTimeout);
        }

        try
        {
            await _transport.OpenAsync(Id, blocks[0], limit.Token).ConfigureAwait(false);
            foreach (var block in blocks.Skip(1))
            {
                await _transport.SendAsync(Guid.Empty, PsrpStream.Default, block, limit.Token).ConfigureAwait(false);
            }

            limit.CancelAfter(_options.OpenTimeout);
            await _opened.Task.WaitAsync(limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException e) when (limit.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new RunspacePoolException(
                $"the server did not open the session within {_options.OpenTimeout.TotalSeconds} seconds", e);
        }
        catch (Exception e) when (e is IOException or PsrpException)
        {
            throw new RunspacePoolException($"the session could not be opened: {e.Message}", e);
        }
        finally
        {
            ExpectSessionData(-1);
        }
    }

    /// <summary>Runs a pipeline to its end and returns all that it wrote.</summary>
    /// <param name="pipeline">What to run: a script, or the commands of a <see cref="PsPipeline"/>.</param>
    /// <param name="input">The input of its first command; null for none.</param>
    /// <param name="cancellationToken">Stops the pipeline.</param>
    /// <exception cref="PipelineFailedException">An exception ended it.</exception>
    /// <exception cref="PipelineStoppedException">The server stopped it.</exception>
    /// <exception cref="RunspacePoolException">The session is lost or closed.</exception>
    /// <remarks>
    /// Errors that did not end the pipeline are in <see cref="PipelineResult.Errors"/>, and are not thrown. The input is
    /// enumerated on another thread, and may wait for its next item for as long as it wants: when the pipeline ends before, or is
    /// canceled, that item is not used.
    /// </remarks>
    public async Task<PipelineResult> InvokeAsync(
        PsPipeline pipeline, IEnumerable<object?>? input = null, CancellationToken cancellationToken = default)
    {
        var running = await StartAsync(pipeline, input is not null, cancellationToken).ConfigureAwait(false);

        // The pipeline may end before it has read its input, and the output must not wait for it.
        using var inputCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var inputToken = inputCancellation.Token;
        var sending = input is null
            ? Task.CompletedTask
            : Task.Run(() => SendInputAsync(running, input, inputToken), CancellationToken.None);
        try
        {
            await using (running.ConfigureAwait(false))
            {
                var result = new PipelineResult();
                await foreach (var record in running.ReadAllAsync(cancellationToken).ConfigureAwait(false))
                {
                    result.Add(record);
                }

                return result;
            }
        }
        finally
        {
            await inputCancellation.CancelAsync().ConfigureAwait(false);

            // Nothing cancels an enumerator that waits.
            await sending.WaitAsync(CloseWait, CancellationToken.None).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private static async Task SendInputAsync(
        RunningPipeline running, IEnumerable<object?> input, CancellationToken cancellationToken)
    {
        try
        {
            foreach (var item in input)
            {
                // The input may have no end: nothing is sent, and so nothing waits, once the pipeline is over.
                cancellationToken.ThrowIfCancellationRequested();
                if (running.Completion.IsCompleted)
                {
                    return;
                }

                await running.WriteInputAsync(item, cancellationToken).ConfigureAwait(false);
            }

            await running.CompleteInputAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // An item that cannot be sent, or an error of the caller's enumerator: without its input the pipeline would
            // wait forever.
            running.Fail(e);
        }
    }

    /// <summary>Starts a pipeline, to read what it writes while it runs.</summary>
    /// <param name="pipeline">What to run.</param>
    /// <param name="hasInput">
    /// Whether it gets input. If so it waits until <see cref="RunningPipeline.CompleteInputAsync"/> is called.
    /// </param>
    /// <param name="cancellationToken">Gives up starting it.</param>
    /// <exception cref="RunspacePoolException">The session is lost or closed.</exception>
    /// <exception cref="TimeoutException">
    /// The server does not take it; see <see cref="RunspacePoolOptions.OperationTimeout"/>.
    /// </exception>
    public async Task<RunningPipeline> StartAsync(
        PsPipeline pipeline, bool hasInput = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pipeline);
        ThrowIfNotOpen();
        var value = pipeline.ToMessage(hasInput).ToValue();
        var key = await KeyForAsync(value, cancellationToken).ConfigureAwait(false);
        var running = new RunningPipeline(this, hasInput);
        _pipelines.TryAdd(running.Id, running);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        try
        {
            var blocks = _fragmenter.Fragment(Message(PsrpMessageType.CreatePipeline, running.Id, value, key));
            ThrowIfNotOpen();
            timeout.CancelAfter(_options.OperationTimeout);
            await _transport.CreatePipelineAsync(running.Id, blocks[0], timeout.Token).ConfigureAwait(false);
            foreach (var block in blocks.Skip(1))
            {
                // Each block has the time: a large script may take a while.
                timeout.CancelAfter(_options.OperationTimeout);
                await _transport.SendAsync(running.Id, PsrpStream.Default, block, timeout.Token).ConfigureAwait(false);
            }

            return running;
        }
        catch (Exception e)
        {
            running.Abandon();
            var closing = ClosePipelineAsync(running);
            if (e is OperationCanceledException && _failure is null)
            {
                // The server may not answer this either, and nobody has to wait for it.
                cancellationToken.ThrowIfCancellationRequested();
                throw new TimeoutException("the server did not take the pipeline in time", e);
            }

            await closing.ConfigureAwait(false);
            throw Translate(e);
        }
    }

    /// <summary>Changes how many pipelines run at the same time.</summary>
    /// <returns>Whether the server did it.</returns>
    /// <inheritdoc cref="RequestAsync" path="/exception"/>
    public async Task<bool> SetMaxRunspacesAsync(int count, CancellationToken cancellationToken = default) =>
        (await RequestAsync(PsrpMessageType.SetMaxRunspaces, id => new SetMaxRunspaces(count, id), cancellationToken)
            .ConfigureAwait(false)).AsBoolean() ?? false;

    /// <summary>Changes how many runspaces the server keeps open.</summary>
    /// <returns>Whether the server did it.</returns>
    /// <inheritdoc cref="RequestAsync" path="/exception"/>
    public async Task<bool> SetMinRunspacesAsync(int count, CancellationToken cancellationToken = default) =>
        (await RequestAsync(PsrpMessageType.SetMinRunspaces, id => new SetMinRunspaces(count, id), cancellationToken)
            .ConfigureAwait(false)).AsBoolean() ?? false;

    /// <summary>How many more pipelines could run right now.</summary>
    /// <inheritdoc cref="RequestAsync" path="/exception"/>
    public async Task<long> GetAvailableRunspacesAsync(CancellationToken cancellationToken = default) =>
        (await RequestAsync(PsrpMessageType.GetAvailableRunspaces, id => new RunspacePoolRequest(id), cancellationToken)
            .ConfigureAwait(false)).AsInt64() ?? 0;

    /// <summary>Clears the variables and the state of the runspace. The server needs PowerShell 5.</summary>
    /// <returns>
    /// Whether the server did it. It does not when it has more than one runspace open, which can last for a while after
    /// <see cref="SetMaxRunspacesAsync"/>.
    /// </returns>
    /// <inheritdoc cref="RequestAsync" path="/exception"/>
    public async Task<bool> ResetRunspaceStateAsync(CancellationToken cancellationToken = default) =>
        (await RequestAsync(PsrpMessageType.ResetRunspaceState, id => new RunspacePoolRequest(id), cancellationToken)
            .ConfigureAwait(false)).AsBoolean() ?? false;

    /// <exception cref="RunspacePoolException">The session is lost or closed.</exception>
    /// <exception cref="TimeoutException">The server does not answer.</exception>
    private async Task<PsValue> RequestAsync(
        PsrpMessageType type, Func<long, IPsrpBody> body, CancellationToken cancellationToken)
    {
        ThrowIfNotOpen();
        var id = Interlocked.Increment(ref _lastRequest);
        var completion = new TaskCompletionSource<PsValue>(TaskCreationOptions.RunContinuationsAsynchronously);
        _requests.TryAdd(id, completion);
        ExpectSessionData(1);
        try
        {
            await SendSessionAsync(Message(type, Guid.Empty, body(id).ToValue()), cancellationToken)
                .ConfigureAwait(false);
            ThrowIfNotOpen();
            return await completion.Task.WaitAsync(_options.OperationTimeout, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not TimeoutException)
        {
            throw Translate(e);
        }
        finally
        {
            ExpectSessionData(-1);
            _requests.TryRemove(id, out _);
        }
    }

    /// <summary>
    /// Closes the session: pipelines that still run are stopped. <see cref="DisposeAsync"/> does it as well, without errors.
    /// </summary>
    /// <exception cref="IOException">The connection is lost.</exception>
    /// <exception cref="TimeoutException">The server does not answer.</exception>
    public Task CloseAsync(CancellationToken cancellationToken = default)
    {
        lock (_stateLock)
        {
            if (!_isClosing && _failure is null)
            {
                _isClosing = true;
                _closed = CloseCoreAsync(cancellationToken);
            }

            // Someone else may be closing it: it is not closed before that is done.
            return _closed.WaitAsync(cancellationToken);
        }
    }

    private async Task CloseCoreAsync(CancellationToken cancellationToken)
    {
        await Task.Yield();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.OperationTimeout);
        try
        {
            await _transport.CloseAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("the server did not close the session in time", e);
        }
        finally
        {
            Fail(new RunspacePoolException("the session is closed"));
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) != 0)
        {
            return;
        }

        try
        {
            await CloseAsync().ConfigureAwait(false);
        }
        catch (Exception)
        {
            // It is as closed as it can be. What an application gave for new connections may throw anything.
        }

        await _closing.CancelAsync().ConfigureAwait(false);
        await _transport.DisposeAsync().ConfigureAwait(false);
        await _receiving.ConfigureAwait(false);
        await _hostCalls.Completion.ConfigureAwait(false);
        lock (_stateLock)
        {
            _keyExchange?.Dispose();
        }

        if (_key.Task.IsCompletedSuccessfully)
        {
            _key.Task.Result.Dispose();
        }
    }

    #region Used by pipelines and host calls

    internal RunspacePoolOptions Options => _options;

    /// <summary>Canceled when the pool is disposed of.</summary>
    internal CancellationToken Closing => _closing.Token;

    private bool IsKeyComing
    {
        get
        {
            lock (_stateLock)
            {
                return _keyExchange is not null && !_key.Task.IsCompleted;
            }
        }
    }

    internal SessionKey? Key => _key.Task.IsCompletedSuccessfully ? _key.Task.Result : null;

    /// <summary>Sends a message of a pipeline, or an answer to a host call.</summary>
    /// <param name="type">The type.</param>
    /// <param name="pipelineId">The pipeline; empty for the session.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="streamLock">What keeps the messages of the stream in order.</param>
    /// <param name="value">The data; null for none.</param>
    /// <param name="over">Canceled when the stream is of no more use.</param>
    /// <param name="cancellationToken">
    /// Gives up. A message that is sent in part breaks its stream, so it only counts before the first fragment.
    /// </param>
    internal async Task SendAsync(
        PsrpMessageType type, Guid pipelineId, PsrpStream stream, SemaphoreSlim streamLock, PsValue? value,
        CancellationToken over, CancellationToken cancellationToken)
    {
        var key = await KeyForAsync(value, cancellationToken).ConfigureAwait(false);
        await SendAsync(pipelineId, stream, streamLock, Message(type, pipelineId, value, key), over, cancellationToken)
            .ConfigureAwait(false);
    }

    internal async Task SignalAsync(Guid pipelineId, CancellationToken cancellationToken)
    {
        ThrowIfFailed();
        try
        {
            await _transport.SignalAsync(pipelineId, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            throw Translate(e);
        }
    }

    /// <summary>
    /// How long to wait for the answer of the server when it is told to forget a pipeline. The answer says nothing, and the
    /// caller, who may have all of the output, must not wait long for one that does not come on a lost connection.
    /// </summary>
    internal static readonly TimeSpan CloseWait = TimeSpan.FromSeconds(2);

    /// <summary>Forgets a pipeline here and on the server. Errors do not matter: the server ends it with the session.</summary>
    internal async Task ClosePipelineAsync(RunningPipeline pipeline) =>
        await ForgetAsync(pipeline).WaitAsync(CloseWait).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);

    private async Task ForgetAsync(RunningPipeline pipeline)
    {
        _pipelines.TryRemove(pipeline.Id, out _);
        if (_failure is not null || _isClosing)
        {
            return;
        }

        using var timeout = new CancellationTokenSource(_options.OperationTimeout);
        try
        {
            await _transport.ClosePipelineAsync(pipeline.Id, timeout.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
    }

    #endregion

    private PsrpMessage Message(PsrpMessageType type, Guid pipelineId, PsValue? value, SessionKey? key = null) =>
        PsrpMessage.Create(PsrpDestination.Server, type, Id, pipelineId, value, key);

    /// <exception cref="TimeoutException">The server does not take it.</exception>
    private Task SendSessionAsync(PsrpMessage message, CancellationToken cancellationToken) =>
        SendAsync(Guid.Empty, PsrpStream.Default, _sessionLock, message, _closing.Token, cancellationToken)
            .WaitAsync(_options.OperationTimeout, cancellationToken);

    private async Task SendAsync(
        Guid pipelineId, PsrpStream stream, SemaphoreSlim streamLock, PsrpMessage message, CancellationToken over,
        CancellationToken cancellationToken)
    {
        await streamLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfFailed();
            foreach (var block in _fragmenter.Fragment(message))
            {
                await _transport.SendAsync(pipelineId, stream, block, over).ConfigureAwait(false);
            }
        }
        catch (Exception e)
        {
            throw Translate(e);
        }
        finally
        {
            streamLock.Release();
        }
    }

    /// <summary>The session key, when the value needs it: the first time, it is exchanged.</summary>
    private async Task<SessionKey?> KeyForAsync(PsValue? value, CancellationToken cancellationToken)
    {
        if (value is null || !ClixmlWriter.HasSecureString(value))
        {
            return null;
        }

        return Key ?? await ExchangeKeyAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<SessionKey> ExchangeKeyAsync(CancellationToken cancellationToken)
    {
        ExpectSessionData(1);
        try
        {
            await SendPublicKeyOnceAsync().WaitAsync(_options.OperationTimeout, cancellationToken).ConfigureAwait(false);
            return await _key.Task.WaitAsync(_options.OperationTimeout, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException e)
        {
            throw new TimeoutException("the server did not send the session key in time", e);
        }
        finally
        {
            ExpectSessionData(-1);
        }
    }

    /// <summary>
    /// Starts the exchange, unless it was started before. Whoever needs the key only waits for it, and may give up: the
    /// server answers a public key once it has it, and there is only one key for the session.
    /// </summary>
    private Task SendPublicKeyOnceAsync()
    {
        lock (_stateLock)
        {
            // One that was not sent may be sent again.
            return _publicKey is null or { IsFaulted: true } or { IsCanceled: true } ? _publicKey = SendPublicKeyAsync() : _publicKey;
        }
    }

    private async Task SendPublicKeyAsync()
    {
        await Task.Yield();
        var exchange = new SessionKeyExchange();
        lock (_stateLock)
        {
            _keyExchange?.Dispose();
            _keyExchange = exchange;
        }

        var message = Message(PsrpMessageType.PublicKey, Guid.Empty, new PublicKeyMessage(exchange.PublicKey).ToValue());
        await SendAsync(Guid.Empty, PsrpStream.Default, _sessionLock, message, _closing.Token, _closing.Token).ConfigureAwait(false);
    }

    private void ExpectSessionData(int change)
    {
        lock (_stateLock)
        {
            _sessionAnswers += change;
            _transport.ExpectsSessionData = _sessionAnswers > 0;
        }
    }

    private async Task ReceiveAsync()
    {
        // On its own from the first line: the caller goes on to open the transport.
        await Task.Yield();
        var defragmenters = new Dictionary<Guid, Defragmenter>();

        // The key comes with the messages of the session, which may overtake those of the pipelines or be overtaken.
        var waitingForKey = new Dictionary<Guid, List<Action>>();
        try
        {
            while (await _transport.ReceiveAsync(_closing.Token).ConfigureAwait(false) is { } block)
            {
                if (block.Failure is { } failure)
                {
                    if (waitingForKey.TryGetValue(block.PipelineId, out var before))
                    {
                        before.Add(() => FailPipeline(block.PipelineId, failure));
                    }
                    else
                    {
                        FailPipeline(block.PipelineId, failure);
                    }

                    continue;
                }

                // Data of a pipeline that is over may still come.
                if (block.PipelineId != Guid.Empty && !_pipelines.ContainsKey(block.PipelineId))
                {
                    defragmenters.Remove(block.PipelineId);
                    continue;
                }

                if (!defragmenters.TryGetValue(block.PipelineId, out var defragmenter))
                {
                    foreach (var over in defragmenters.Keys.Where(k => k != Guid.Empty && !_pipelines.ContainsKey(k)).ToArray())
                    {
                        defragmenters.Remove(over);
                    }

                    defragmenter = new Defragmenter(_options.MaxMessageSize);
                    defragmenters.Add(block.PipelineId, defragmenter);
                }

                foreach (var message in defragmenter.Add(block.Data))
                {
                    if (waitingForKey.TryGetValue(message.PipelineId, out var waiting))
                    {
                        waiting.Add(() => Handle(message));
                        continue;
                    }

                    if (message.PipelineId != Guid.Empty && message.HasSecureString && IsKeyComing)
                    {
                        waitingForKey.Add(message.PipelineId, [() => Handle(message)]);
                        continue;
                    }

                    Handle(message);
                    if (message.Type == PsrpMessageType.EncryptedSessionKey)
                    {
                        foreach (var action in waitingForKey.Values.SelectMany(a => a))
                        {
                            action();
                        }

                        waitingForKey.Clear();
                    }
                }
            }

            Fail(new RunspacePoolException("the server closed the session"));
        }
        catch (Exception e)
        {
            Fail(e is RunspacePoolException known ? known : new RunspacePoolException(Describe(e), e));
        }

        static string Describe(Exception e) => e switch
        {
            OperationCanceledException or ObjectDisposedException => "the session is closed",
            WireFormatException => $"the session is over, because of an unexpected message: {e.Message}",
            _ => $"the session is lost: {e.Message}",
        };
    }

    /// <summary>Nothing more comes for a pipeline, or its script waits for something that it will not get.</summary>
    internal void FailPipeline(Guid id, Exception failure)
    {
        if (_pipelines.TryGetValue(id, out var pipeline))
        {
            pipeline.Fail(failure);
        }
    }

    private void Handle(PsrpMessage message)
    {
        if (message.Destination != PsrpDestination.Client)
        {
            throw new PsrpException($"the server sent a message for a server ({message.Type})");
        }

        if (message.PipelineId != Guid.Empty)
        {
            if (_pipelines.TryGetValue(message.PipelineId, out var pipeline))
            {
                pipeline.Handle(message);
            }

            return;
        }

        switch (message.Type)
        {
            case PsrpMessageType.SessionCapability:
                ServerProtocolVersion = SessionCapability.Read(message.ReadValue()).ProtocolVersion;
                if (ServerProtocolVersion.Major != 2)
                {
                    throw new RunspacePoolException(
                        $"the server has version {ServerProtocolVersion} of the remoting protocol, not 2");
                }

                break;
            case PsrpMessageType.ApplicationPrivateData:
                ApplicationPrivateData = Psrp.ApplicationPrivateData.Read(message.ReadValue()).Data;
                break;
            case PsrpMessageType.RunspacePoolState:
                Handle(RunspacePoolStateMessage.Read(message.ReadValue()));
                break;
            case PsrpMessageType.RunspaceAvailability:
                var availability = RunspaceAvailability.Read(message.ReadValue());
                if (_requests.TryRemove(availability.CallId, out var completion))
                {
                    completion.TrySetResult(availability.Response);
                }

                break;
            case PsrpMessageType.PublicKeyRequest:
                _ = AnswerPublicKeyRequestAsync();
                break;
            case PsrpMessageType.EncryptedSessionKey:
                HandleSessionKey(EncryptedSessionKeyMessage.Read(message.ReadValue()));
                break;
            case PsrpMessageType.RunspacePoolHostCall:
                _hostCalls.Add(PsHostCall.Read(message.ReadValue(Key)));
                break;
            case PsrpMessageType.UserEvent:
                _options.UserEvent?.Invoke(PsUserEvent.Read(message.ReadValue(Key)));
                break;
        }
    }

    private void Handle(RunspacePoolStateMessage state)
    {
        switch (state.State)
        {
            case PsRunspacePoolState.Opened:
                _opened.TrySetResult();
                break;
            case PsRunspacePoolState.Broken or PsRunspacePoolState.Closed:
                var what = _opened.Task.IsCompleted ? "the server ended the session" : "the server did not open the session";
                throw new RunspacePoolException(
                    state.Error is null ? what : $"{what}: {state.Error.Message}", errorRecord: state.Error);
        }
    }

    private void HandleSessionKey(EncryptedSessionKeyMessage message)
    {
        lock (_stateLock)
        {
            if (_keyExchange is null || _key.Task.IsCompleted)
            {
                throw new PsrpException("the server sent a session key that it was not asked for");
            }

            _key.TrySetResult(_keyExchange.Decrypt(message.EncryptedSessionKey));
        }
    }

    private async Task AnswerPublicKeyRequestAsync()
    {
        try
        {
            _ = await ExchangeKeyAsync(_closing.Token).ConfigureAwait(false);
        }
        catch (TimeoutException e)
        {
            // The server has encrypted something with a key that nobody will ever have.
            Fail(new RunspacePoolException($"the session is over: {e.Message}", e));
        }
        catch (Exception e) when (IsExpected(e))
        {
            // The session is over, and says why.
        }
    }

    /// <summary>Ends everything, once: nothing can be received any more.</summary>
    private void Fail(RunspacePoolException failure)
    {
        lock (_stateLock)
        {
            if (_failure is not null)
            {
                return;
            }

            if (_isClosing)
            {
                // The server says so as well, and how is not why.
                failure = new RunspacePoolException("the session is closed", failure);
            }

            _failure = failure;
        }

        _opened.TrySetException(failure);
        _key.TrySetException(failure);
        foreach (var completion in _requests.Values)
        {
            completion.TrySetException(failure);
        }

        // One that is added from now on finds the failure when it is sent.
        foreach (var pipeline in _pipelines.Values)
        {
            pipeline.Fail(failure);
        }

        // Most of these may have nobody who waits for them.
        _ = _opened.Task.Exception;
        _ = _key.Task.Exception;
    }

    private void ThrowIfFailed()
    {
        if (_failure is { } failure)
        {
            throw new RunspacePoolException(failure.Message, failure.InnerException, failure.ErrorRecord);
        }
    }

    private void ThrowIfNotOpen()
    {
        ObjectDisposedException.ThrowIf(_isDisposed != 0, this);
        ThrowIfFailed();
        if (_isClosing)
        {
            throw new RunspacePoolException("the session is closed");
        }
    }

    /// <summary>The errors of a transport, and of a session that is over.</summary>
    internal static bool IsExpected(Exception e) =>
        e is IOException or SocketException or OperationCanceledException or ObjectDisposedException or PowerShellException
            or WireFormatException or TimeoutException or AuthenticationException;

    /// <summary>What a failed operation throws: why the session is over, if it is.</summary>
    private Exception Translate(Exception e) => e switch
    {
        PowerShellException => e,
        _ when _failure is { } failure => new RunspacePoolException(
            failure.Message, failure.InnerException ?? e, failure.ErrorRecord),
        IOException or SocketException => new RunspacePoolException($"the session is lost: {e.Message}", e),
        _ => e,
    };

    private static TaskCompletionSource NewCompletion() => new(TaskCreationOptions.RunContinuationsAsynchronously);
}
