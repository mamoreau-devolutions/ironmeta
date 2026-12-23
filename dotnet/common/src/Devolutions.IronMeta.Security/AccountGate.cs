using System.Runtime.Versioning;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// Keeps the acquisition of an account's credentials away from the first steps of its contexts. When Windows acquires
/// credentials of a user during the first step of another context of that user, the second step of that context may fail with
/// <c>SEC_E_INVALID_TOKEN</c>, also when the package or the password is another one.
/// </summary>
/// <remarks>
/// First steps go together, an acquisition goes alone, and they take turns in the order in which they came. The current user
/// needs no turn: in a process with an account for the network (<c>runas /netonly</c>), its logins and those with the name and
/// password of that account were tried together, and neither made the other fail.
/// </remarks>
[SupportedOSPlatform("windows")]
internal sealed class AccountGate
{
    /// <summary>The gates that somebody holds or waits for, which this also locks.</summary>
    private static readonly Dictionary<AccountName, AccountGate> s_gates = new(new NameComparer());

    private readonly AccountName _name;
    private readonly LinkedList<Waiter> _waiters = [];
    private int _steps;
    private bool _isAcquiring;

    private AccountGate(AccountName name) => _name = name;

    /// <summary>How many wait for their turn with an account.</summary>
    internal static int CountWaiters(AccountName name)
    {
        lock (s_gates)
        {
            return s_gates.TryGetValue(name, out var gate) ? gate._waiters.Count : 0;
        }
    }

    /// <summary>Whether somebody holds the gate of an account or waits for it.</summary>
    internal static bool IsInUse(AccountName name)
    {
        lock (s_gates)
        {
            return s_gates.ContainsKey(name);
        }
    }

    /// <summary>Waits for the turn of a first step, or of an acquisition. Disposing the result ends it.</summary>
    internal static ValueTask<IDisposable> EnterAsync(
        AccountName name, bool acquires, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        AccountGate? gate;
        LinkedListNode<Waiter> waiter;
        lock (s_gates)
        {
            if (!s_gates.TryGetValue(name, out gate))
            {
                gate = new AccountGate(name);
                s_gates.Add(name, gate);
            }

            if (gate._waiters.Count == 0 && gate.IsOpen(acquires))
            {
                return ValueTask.FromResult<IDisposable>(gate.Enter(acquires));
            }

            waiter = gate._waiters.AddLast(new Waiter(acquires));
        }

        return new ValueTask<IDisposable>(gate.WaitAsync(waiter, cancellationToken));
    }

    private async Task<IDisposable> WaitAsync(LinkedListNode<Waiter> waiter, CancellationToken cancellationToken)
    {
        using var registration = cancellationToken.UnsafeRegister(
            (_, token) =>
            {
                lock (s_gates)
                {
                    if (waiter.List is null)
                    {
                        // Its turn has come.
                        return;
                    }

                    _waiters.Remove(waiter);
                    LetIn();
                }

                waiter.Value.Turn.SetCanceled(token);
            },
            null);
        return await waiter.Value.Turn.Task.ConfigureAwait(false);
    }

    private bool IsOpen(bool acquires) => !_isAcquiring && (!acquires || _steps == 0);

    private Turn Enter(bool acquires)
    {
        if (acquires)
        {
            _isAcquiring = true;
        }
        else
        {
            _steps++;
        }

        return new Turn(this, acquires);
    }

    /// <summary>Gives their turn to those who no longer have to wait, and forgets a gate that nobody uses.</summary>
    private void LetIn()
    {
        while (_waiters.First is { } first && IsOpen(first.Value.Acquires))
        {
            _waiters.RemoveFirst();
            first.Value.Turn.SetResult(Enter(first.Value.Acquires));
        }

        if (_waiters.Count == 0 && _steps == 0 && !_isAcquiring)
        {
            s_gates.Remove(_name);
        }
    }

    private void Leave(bool acquires)
    {
        lock (s_gates)
        {
            if (acquires)
            {
                _isAcquiring = false;
            }
            else
            {
                _steps--;
            }

            LetIn();
        }
    }

    private sealed class Waiter(bool acquires)
    {
        internal bool Acquires => acquires;

        /// <summary>Its continuations run elsewhere, as it ends under the lock.</summary>
        internal TaskCompletionSource<IDisposable> Turn { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class Turn(AccountGate gate, bool acquires) : IDisposable
    {
        private AccountGate? _gate = gate;

        public void Dispose() => Interlocked.Exchange(ref _gate, null)?.Leave(acquires);
    }

    /// <summary>Names have no case.</summary>
    private sealed class NameComparer : IEqualityComparer<AccountName>
    {
        public bool Equals(AccountName x, AccountName y) =>
            StringComparer.OrdinalIgnoreCase.Equals(x.User, y.User)
            && StringComparer.OrdinalIgnoreCase.Equals(x.Domain, y.Domain);

        public int GetHashCode(AccountName name) => HashCode.Combine(
            StringComparer.OrdinalIgnoreCase.GetHashCode(name.User),
            StringComparer.OrdinalIgnoreCase.GetHashCode(name.Domain));
    }
}
