using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.WinRm.Server;

/// <summary>
/// The requests that outlive their connection ([MS-WSMV] 3.1.4.1.39): when it is lost, the request goes on, and its answer is
/// kept for the client, which asks for it over another connection. Only the same <see cref="ClientIdentity"/> gets it.
/// </summary>
internal sealed class RobustOperations(TimeProvider clock)
{
    /// <summary>
    /// The most requests of one client that are kept without a connection. The one that lost its connection first goes first.
    /// </summary>
    private const int MaxLost = 64;

    /// <summary>The most numbers of requests that are over to know, of all clients. The oldest goes first.</summary>
    private const int MaxEnded = 16 * 1024;

    private readonly object _gate = new();
    private readonly Dictionary<(ClientIdentity Client, string Id), RobustRequest> _requests = [];

    /// <summary>
    /// The requests that are over, for as long as an answer would be kept: a request that was on its way when its connection was
    /// lost may come after its repetition, and even after the client has the answer. It must not run again.
    /// </summary>
    private readonly Dictionary<(ClientIdentity Client, string Id), long> _ended = [];
    private readonly Queue<((ClientIdentity Client, string Id) Key, long Time)> _endings = [];
    private long _losses;

    /// <summary>
    /// Gives a connection the request that <paramref name="operation"/> names, new or taken over from another connection. Null
    /// for a new request with the number of another one.
    /// </summary>
    public RobustLink? Begin(ClientIdentity client, RobustOperation operation)
    {
        lock (_gate)
        {
            var key = (client, operation.Id);
            var isKnown = _requests.TryGetValue(key, out var request);
            ForgetEnded();
            if (!operation.IsRepeated && (isKnown || _ended.ContainsKey(key)))
            {
                return null;
            }

            if (!isKnown)
            {
                request = new RobustRequest(client, operation.Id);
                _requests.Add(key, request);
            }

            request!.Expiry?.Dispose();
            request.Expiry = null;
            request.Link?.Displace();
            return request.Link = new RobustLink(request, isKnown);
        }
    }

    /// <summary>Ends a request when the server stops, with a connection or without.</summary>
    public void EndWith(RobustRequest request, CancellationToken stop)
    {
        var stopping = stop.Register(() => End(request));
        lock (_gate)
        {
            request.Stopping = stopping;
        }
    }

    /// <summary>The client has the answer: it sent another request over the same connection.</summary>
    public void Forget(RobustLink link)
    {
        lock (_gate)
        {
            if (link.Request.Link != link)
            {
                return;
            }
        }

        End(link.Request);
    }

    /// <summary>The connection is lost: its request is kept for a while.</summary>
    public void Lose(RobustLink link)
    {
        var request = link.Request;
        RobustRequest? first = null;
        lock (_gate)
        {
            if (request.Link != link)
            {
                return;
            }

            request.Link = null;
            var loss = request.Loss = ++_losses;
            if (!_requests.ContainsValue(request))
            {
                return;
            }

            request.Expiry = clock.CreateTimer(_ => Expire(request, loss), null, Robust.Retention, Timeout.InfiniteTimeSpan);
            var lost = _requests.Values.Where(r => r.Link is null && r.Client == request.Client).ToList();
            if (lost.Count > MaxLost)
            {
                first = lost.MinBy(r => r.Loss);
            }
        }

        if (first is not null)
        {
            End(first);
        }
    }

    /// <summary>Forgets a request, and cancels it if it is still under way.</summary>
    public void End(RobustRequest request)
    {
        lock (_gate)
        {
            var key = (request.Client, request.Id);
            if (_requests.TryGetValue(key, out var known) && known == request)
            {
                _requests.Remove(key);
                var now = clock.GetTimestamp();
                _ended[key] = now;
                _endings.Enqueue((key, now));
                ForgetEnded();
            }

            request.Expiry?.Dispose();
            request.Expiry = null;

            // Without waiting for it: this may be what it runs.
            request.Stopping.Unregister();
        }

        request.Cancel();
    }

    private void ForgetEnded()
    {
        while (_endings.TryPeek(out var first)
            && (_endings.Count > MaxEnded || clock.GetElapsedTime(first.Time) > Robust.Retention))
        {
            _endings.Dequeue();

            // A repetition that came too late ran, and ended again.
            if (_ended.TryGetValue(first.Key, out var last) && last == first.Time)
            {
                _ended.Remove(first.Key);
            }
        }
    }

    private void Expire(RobustRequest request, long loss)
    {
        lock (_gate)
        {
            // Not one that a client came back for, even if it is lost again.
            if (request.Link is not null || request.Loss != loss)
            {
                return;
            }
        }

        End(request);
    }
}

/// <summary>A request that outlives its connection.</summary>
internal sealed class RobustRequest(ClientIdentity client, string id)
{
    private readonly object _gate = new();
    private readonly CancellationTokenSource _cancellation = new();
    private readonly TaskCompletionSource<string?> _answer = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _isOver;
    private bool _ownsSession;

    public ClientIdentity Client { get; } = client;

    public string Id { get; } = id;

    /// <summary>The connection that has it now; null once that is lost. Of <see cref="RobustOperations"/>, as the next three.</summary>
    public RobustLink? Link { get; set; }

    /// <summary>The number of its last loss.</summary>
    public long Loss { get; set; }

    public ITimer? Expiry { get; set; }

    public CancellationTokenRegistration Stopping { get; set; }

    /// <summary>The answer; null when it ended without one.</summary>
    public Task<string?> Answer => _answer.Task;

    /// <summary>
    /// Has <paramref name="session"/> answer, whatever happens to the connection. Does not fail.
    /// </summary>
    /// <param name="session">The session, which stays the caller's until <see cref="GiveSession"/>.</param>
    /// <param name="respond">Asks it.</param>
    public async Task RunAsync(IWinRmSession session, Func<CancellationToken, ValueTask<string>> respond)
    {
        string? answer = null;
        try
        {
            answer = await respond(_cancellation.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Canceled: nobody waits for it.
        }

        bool ownsSession;
        lock (_gate)
        {
            _isOver = true;
            ownsSession = _ownsSession;
        }

        if (ownsSession)
        {
            try
            {
                await session.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Nobody to tell.
            }
        }

        _answer.TrySetResult(answer);
    }

    /// <summary>
    /// Leaves the session to the request, which disposes of it at its end; false when it has ended, and the session is still the
    /// caller's.
    /// </summary>
    public bool GiveSession()
    {
        lock (_gate)
        {
            _ownsSession = !_isOver;
            return _ownsSession;
        }
    }

    public void Cancel() => _cancellation.Cancel();
}

/// <summary>What a connection has of its last request.</summary>
internal sealed class RobustLink(RobustRequest request, bool isKnown)
{
    private readonly TaskCompletionSource _displaced = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public RobustRequest Request { get; } = request;

    /// <summary>Whether the request came before, over another connection.</summary>
    public bool IsKnown { get; } = isKnown;

    /// <summary>Ends when another connection has the request.</summary>
    public Task Displaced => _displaced.Task;

    public void Displace() => _displaced.TrySetResult();
}
