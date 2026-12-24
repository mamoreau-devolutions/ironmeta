using System.Net.Sockets;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.WinRm;

/// <summary>
/// Sends WS-Management envelopes to one WinRM server, whatever they are about: WMI, PowerShell remoting. It opens and
/// authenticates connections as needed, up to <see cref="WinRmOptions.MaxConnections"/>, and replaces the ones that are
/// lost. Safe for concurrent use: requests beyond that number wait for their turn, in the order they came.
/// </summary>
public sealed class WinRmTransport : IAsyncDisposable, IDisposable
{
    private readonly object _gate = new();
    private readonly Stack<Connection> _idle = new();
    private readonly SlotQueue _slots;
    private readonly CancellationTokenSource _disposal = new();

    /// <summary>The current user, for the connections that later requests open, on whatever thread.</summary>
    private readonly CapturedUser? _user;
    private bool _disposed;

    /// <summary>The server's challenge, for all the connections.</summary>
    private readonly DigestState _digest = new();

    /// <summary>Whether the server said that it keeps answers for a client that lost its connection.</summary>
    private bool _keepsAnswers;
    private bool _keepsShellAnswers;

    /// <summary>
    /// Connects nowhere yet: the first request, or <see cref="ConnectAsync"/>, does. With
    /// <see cref="WinRmOptions.UseCurrentUser"/>, all the connections are of the user of the thread that calls this.
    /// </summary>
    /// <exception cref="ArgumentException">The options contradict each other.</exception>
    public WinRmTransport(WinRmOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        Options = options;
        _slots = new SlotQueue(options.MaxConnections);

        // Elsewhere, connecting fails.
        _user = options.UseCurrentUser && OperatingSystem.IsWindows() ? CapturedUser.Capture() : null;
    }

    public WinRmOptions Options { get; }

    /// <summary>The address of the service, for the <c>a:To</c> of requests.</summary>
    public string Endpoint => Options.Endpoint;

    /// <summary>A message ID for a new request: a random <c>uuid:</c>.</summary>
    public static string NewMessageId() => $"uuid:{Guid.NewGuid():D}";

    /// <summary>
    /// What the server on <paramref name="options"/> is, asked without authenticating, with a connection of its own. It
    /// gives no details of the operating system then.
    /// </summary>
    /// <exception cref="WinRmException">The server refuses it.</exception>
    public static async Task<Identity> IdentifyAsync(WinRmOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        // No authentication, so nothing to check of it.
        (options with { Authentication = WinRmAuthentication.Basic }).Validate();
        return Identity.Decode(await Connection.IdentifyAsync(options, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// Makes sure that a connection is open and authenticated, to fail early. <see cref="SendAsync"/> does it otherwise.
    /// </summary>
    /// <inheritdoc cref="SendAsync" path="/exception"/>
    public async Task ConnectAsync(CancellationToken cancellationToken = default)
    {
        using var linked = await EnterAsync(cancellationToken).ConfigureAwait(false);
        Connection? connection = null;
        try
        {
            connection = await TakeIdleAsync().ConfigureAwait(false)
                ?? await OpenAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_disposal.IsCancellationRequested)
        {
            throw new ObjectDisposedException(nameof(WinRmTransport));
        }
        finally
        {
            await LeaveAsync(connection).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Sends an envelope and returns that of the response, SOAP faults included: <see cref="Response.Body"/> throws for
    /// them.
    /// </summary>
    /// <remarks>
    /// A server closes connections that stay idle: those, and the ones that are idle for longer than
    /// <see cref="WinRmOptions.IdleTimeout"/>, are replaced before the request is sent. A request that was sent
    /// whole is never sent again. If the connection is lost before the response, or the request is canceled or times out,
    /// the server may have processed it. With <see cref="WinRmOptions.RobustConnections"/>, the server may still give the
    /// response when the connection is lost.
    /// </remarks>
    /// <param name="envelope">The envelope, whose <c>a:To</c> is <see cref="Endpoint"/>.</param>
    /// <param name="timeout">
    /// The time to wait for the response, once connected; null for <see cref="WinRmOptions.RequestTimeout"/>.
    /// </param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="WinRmException">The server refused the credentials, or its response is not a message.</exception>
    /// <exception cref="IOException">The connection failed.</exception>
    /// <exception cref="TimeoutException">The server did not answer in time.</exception>
    /// <exception cref="System.Security.Authentication.AuthenticationException">
    /// The server's certificate was refused, or, as <see cref="Devolutions.IronMeta.Security.SecurityContextException"/>,
    /// the authentication failed.
    /// </exception>
    public async Task<string> SendAsync(
        string envelope,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        using var linked = await EnterAsync(cancellationToken).ConfigureAwait(false);
        Connection? connection = null;

        // Whether the server may have processed the request.
        var isSent = false;
        try
        {
            if (!Options.RobustConnections || RobustRequest.Of(envelope) is not { } request)
            {
                return await SendOnceAsync(envelope).ConfigureAwait(false);
            }

            // The server cannot have lost the connection earlier, and it keeps the answer for longer than this from then on.
            var start = Options.TimeProvider.GetTimestamp();
            try
            {
                var answer = Robust.Answer(await SendOnceAsync(request.Envelope(isRepeated: false)).ConfigureAwait(false));
                Volatile.Write(ref KeepsAnswers(request), request.IsNamedBy(answer));
                return answer;
            }
            catch (IOException) when (isSent && request.Repeatable.IsSaved && Volatile.Read(ref KeepsAnswers(request)))
            {
                var answer = await AskAgainAsync(request.Envelope(isRepeated: true), start).ConfigureAwait(false);
                if (answer is null)
                {
                    throw;
                }

                if (Robust.IsNotUnderstood(answer))
                {
                    // Another server than before, or its option was turned off.
                    Volatile.Write(ref KeepsAnswers(request), false);
                    throw;
                }

                // Not used again: with the next request on it, the server would forget this one, and then run the lost
                // original if that still arrives.
                await CloseAsync().ConfigureAwait(false);
                return answer;
            }
        }
        catch (OperationCanceledException) when (_disposal.IsCancellationRequested)
        {
            throw new ObjectDisposedException(nameof(WinRmTransport));
        }
        finally
        {
            await LeaveAsync(connection).ConfigureAwait(false);
        }

        async Task<string> SendOnceAsync(string text)
        {
            while (await TakeIdleAsync().ConfigureAwait(false) is { } idle)
            {
                connection = idle;
                try
                {
                    return await SendOverAsync(text).ConfigureAwait(false);
                }
                catch (NotSentException)
                {
                    // The server closed it at that moment. Others may be closed too: try them all, then a new one.
                    await CloseAsync().ConfigureAwait(false);
                }
            }

            for (var i = 1; ; i++)
            {
                connection = await OpenAsync(linked.Token).ConfigureAwait(false);
                try
                {
                    return await SendOverAsync(text).ConfigureAwait(false);
                }
                catch (NotSentException) when (IsDigestRetried(i))
                {
                    await CloseAsync().ConfigureAwait(false);
                }
            }
        }

        async Task<string> SendOverAsync(string text)
        {
            isSent = true;
            try
            {
                return await SendAsync(connection!, text, timeout, linked.Token).ConfigureAwait(false);
            }
            catch (NotSentException)
            {
                isSent = false;
                throw;
            }
        }

        async ValueTask CloseAsync()
        {
            if (connection is { } closed)
            {
                connection = null;
                await closed.DisposeAsync().ConfigureAwait(false);
            }
        }

        // Asks for the answer over new connections, for as long as the server has it; null when there is none to be had.
        async Task<string?> AskAgainAsync(string text, long start)
        {
            for (var pause = TimeSpan.FromMilliseconds(250); ; pause = Min(pause * 2, TimeSpan.FromSeconds(10)))
            {
                // Closed first: Windows does not give the answer before the end of the connection that had the request.
                await CloseAsync().ConfigureAwait(false);
                if (Left(start) <= TimeSpan.Zero)
                {
                    return null;
                }

                using (var deadline = new CancellationTokenSource(Left(start), Options.TimeProvider))
                using (var opening = CancellationTokenSource.CreateLinkedTokenSource(linked.Token, deadline.Token))
                {
                    try
                    {
                        connection = await OpenAsync(opening.Token).ConfigureAwait(false);
                    }
                    catch (Exception e) when (e is IOException or SocketException or TimeoutException)
                    {
                        // The network may come back.
                    }
                    catch (Exception) when (!linked.IsCancellationRequested)
                    {
                        return null;
                    }
                }

                if (connection is not null)
                {
                    try
                    {
                        return Robust.Answer(await SendOverAsync(text).ConfigureAwait(false));
                    }
                    catch (IOException)
                    {
                        // Lost again.
                    }
                }

                if (Left(start) <= pause)
                {
                    return null;
                }

                await Task.Delay(pause, Options.TimeProvider, linked.Token).ConfigureAwait(false);
            }
        }
    }

    private static TimeSpan Min(TimeSpan a, TimeSpan b) => a < b ? a : b;

    /// <summary>The time left to ask for the answer of a request that was sent at <paramref name="start"/>.</summary>
    private TimeSpan Left(long start) => Robust.Retry - Options.TimeProvider.GetElapsedTime(start);

    /// <summary>Whether the server said that it keeps the answers of such requests.</summary>
    private ref bool KeepsAnswers(RobustRequest request) =>
        ref request.Repeatable.Kind == ResourceKind.Shell ? ref _keepsShellAnswers : ref _keepsAnswers;

    /// <summary>A request that the server may be asked about again.</summary>
    private sealed record RobustRequest(string Text, string Id, Repeatable Repeatable)
    {
        /// <summary>Null when there is nothing to put the number in, or when it has one.</summary>
        public static RobustRequest? Of(string envelope) =>
            Robust.RepeatableOf(envelope) is { } repeatable
            && new RobustRequest(envelope, Guid.NewGuid().ToString("D").ToUpperInvariant(), repeatable) is var request
            && Robust.PutOperation(envelope, new(request.Id, false)) is not null
                ? request
                : null;

        public string Envelope(bool isRepeated) => Robust.PutOperation(Text, new(Id, isRepeated))!;

        /// <summary>Whether a server that knows of operations gave <paramref name="answer"/>.</summary>
        public bool IsNamedBy(string answer)
        {
            try
            {
                return Robust.TakeOperation(answer, out _)?.Id == Id;
            }
            catch (WsManException)
            {
                return false;
            }
        }
    }

    private async Task<Connection> OpenAsync(CancellationToken cancellationToken)
    {
        for (var i = 1; ; i++)
        {
            try
            {
                var connection = await Connection.OpenAsync(Options, _user, _digest, cancellationToken).ConfigureAwait(false);
                connection.LastUsed = Options.TimeProvider.GetTimestamp();
                return connection;
            }
            catch (NotSentException) when (IsDigestRetried(i))
            {
            }
        }
    }

    /// <summary>A server may close the connection on which it gives a challenge: the answer goes on the next one.</summary>
    private bool IsDigestRetried(int attempt) => Options.Authentication == WinRmAuthentication.Digest && attempt < 3;

    private async Task<string> SendAsync(
        Connection connection,
        string envelope,
        TimeSpan? timeout,
        CancellationToken cancellationToken)
    {
        using var timer = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timer.CancelAfter(timeout ?? Options.RequestTimeout);
        try
        {
            var response = await connection.SendAsync(envelope, timer.Token).ConfigureAwait(false);
            connection.LastUsed = Options.TimeProvider.GetTimestamp();
            return response;
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"{Endpoint} did not answer in time", e);
        }
    }

    /// <summary>Waits for a slot; the result cancels when the caller does, or when the transport is disposed.</summary>
    private async Task<CancellationTokenSource> EnterAsync(CancellationToken cancellationToken)
    {
        CancellationTokenSource linked;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposal.Token);
        }

        try
        {
            await _slots.EnterAsync(linked.Token).ConfigureAwait(false);
            return linked;
        }
        catch (OperationCanceledException)
        {
            linked.Dispose();
            ObjectDisposedException.ThrowIf(_disposal.IsCancellationRequested, this);
            throw;
        }
    }

    /// <summary>An idle connection that is still open, and that the server is not about to close.</summary>
    private async ValueTask<Connection?> TakeIdleAsync()
    {
        while (true)
        {
            Connection? connection;
            lock (_gate)
            {
                // A request that waited for its turn meanwhile must not open a connection.
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (!_idle.TryPop(out connection))
                {
                    return null;
                }
            }

            if (!connection.IsClosed
                && !(Options.TimeProvider.GetElapsedTime(connection.LastUsed) >= Options.IdleTimeout))
            {
                return connection;
            }

            await connection.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async ValueTask LeaveAsync(Connection? connection)
    {
        try
        {
            if (connection is not null)
            {
                lock (_gate)
                {
                    if (connection.IsUsable && !_disposed)
                    {
                        connection.Watch();
                        _idle.Push(connection);
                        return;
                    }
                }

                await connection.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            _slots.Leave();
        }
    }

    /// <summary>Closes the connections. Requests under way fail with <see cref="ObjectDisposedException"/>.</summary>
    public async ValueTask DisposeAsync()
    {
        foreach (var connection in Close())
        {
            await connection.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>The same, without waiting for anything.</summary>
    public void Dispose()
    {
        foreach (var connection in Close())
        {
            // Not awaited: a stream may write to the network when it closes.
            _ = connection.DisposeAsync().AsTask().ContinueWith(
                static t => _ = t.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted,
                TaskScheduler.Default);
        }
    }

    private Connection[] Close()
    {
        Connection[] idle;
        lock (_gate)
        {
            if (_disposed)
            {
                return [];
            }

            _disposed = true;
            idle = [.. _idle];
            _idle.Clear();
        }

        _disposal.Cancel();
        _user?.Dispose();
        return idle;
    }
}
