namespace Devolutions.IronSmb;

/// <summary>
/// An asynchronous reader-writer lock, first come first served. Requests take it shared until they are written; a
/// reauthentication takes it exclusively, so that no request is sent while it runs ([MS-SMB2] 3.2.4.2.3.1).
/// </summary>
internal sealed class SessionGate
{
    private readonly object _lock = new();
    private readonly LinkedList<Waiter> _waiters = new();

    /// <summary>The number of shared holders; -1 for an exclusive one.</summary>
    private int _holders;

    public Task<IDisposable> EnterSharedAsync(CancellationToken cancellationToken) =>
        EnterAsync(exclusive: false, cancellationToken);

    public Task<IDisposable> EnterExclusiveAsync(CancellationToken cancellationToken) =>
        EnterAsync(exclusive: true, cancellationToken);

    private async Task<IDisposable> EnterAsync(bool exclusive, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var waiter = new Waiter(exclusive);
        lock (_lock)
        {
            _waiters.AddLast(waiter);
            Admit();
        }

        await using var registration = cancellationToken.UnsafeRegister(
            static (state, token) =>
            {
                var (gate, waiter) = ((SessionGate, Waiter))state!;
                gate.Leave(waiter, token);
            },
            (this, waiter)).ConfigureAwait(false);
        await waiter.Admitted.Task.ConfigureAwait(false);
        return new Holder(this);
    }

    /// <summary>Stops waiting, unless the waiter was admitted already.</summary>
    private void Leave(Waiter waiter, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            if (!_waiters.Remove(waiter))
            {
                return;
            }

            // Those behind an exclusive waiter may enter now.
            Admit();
        }

        waiter.Admitted.TrySetCanceled(cancellationToken);
    }

    private void Exit()
    {
        lock (_lock)
        {
            _holders = _holders < 0 ? 0 : _holders - 1;
            Admit();
        }
    }

    private void Admit()
    {
        while (_waiters.First is { Value: var next } && (next.Exclusive ? _holders == 0 : _holders >= 0))
        {
            _waiters.RemoveFirst();
            _holders = next.Exclusive ? -1 : _holders + 1;
            next.Admitted.TrySetResult();
        }
    }

    private sealed class Waiter(bool exclusive)
    {
        public bool Exclusive { get; } = exclusive;

        public TaskCompletionSource Admitted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class Holder(SessionGate gate) : IDisposable
    {
        private SessionGate? _gate = gate;

        public void Dispose() => Interlocked.Exchange(ref _gate, null)?.Exit();
    }
}
