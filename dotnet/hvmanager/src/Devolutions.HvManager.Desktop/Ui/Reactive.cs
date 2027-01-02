namespace Devolutions.HvManager.Desktop.Ui;

// The signals, effects and memos of Rustolonia, on the UI thread: an effect runs again when a signal that it read with
// Get() changes. Windows draw themselves in effects, so a port of a Rust window keeps its shape.

/// <summary>Something that runs again when what it read changes.</summary>
public abstract class Computation : IDisposable
{
    [ThreadStatic]
    private static Computation? _current;

    private readonly HashSet<ISource> _sources = [];

    /// <summary>Those created while this one ran, which end when it runs again.</summary>
    private readonly List<Computation> _children = [];
    private bool _isRunning;

    protected Computation()
    {
        _current?._children.Add(this);
    }
    private bool _isDirty;

    public bool IsDisposed { get; private set; }

    internal static Computation? Current => _current;

    internal void Track(ISource source) => _sources.Add(source);

    internal void Invalidate()
    {
        if (IsDisposed)
        {
            return;
        }

        if (_isRunning)
        {
            _isDirty = true;
            return;
        }

        Run();
    }

    protected void Run()
    {
        do
        {
            _isDirty = false;
            DisposeChildren();
            foreach (var source in _sources)
            {
                source.Forget(this);
            }

            _sources.Clear();
            var outer = _current;
            _current = this;
            _isRunning = true;
            try
            {
                Execute();
            }
            finally
            {
                _isRunning = false;
                _current = outer;
            }
        }
        while (_isDirty && !IsDisposed);
    }

    protected abstract void Execute();

    public void Dispose()
    {
        if (IsDisposed)
        {
            return;
        }

        IsDisposed = true;
        DisposeChildren();
        foreach (var source in _sources)
        {
            source.Forget(this);
        }

        _sources.Clear();
        GC.SuppressFinalize(this);
    }

    private void DisposeChildren()
    {
        var children = _children.ToArray();
        _children.Clear();
        foreach (var child in children)
        {
            child.Dispose();
        }
    }

    /// <summary>Run <paramref name="action"/> without tracking what it reads.</summary>
    public static void Untracked(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        var outer = _current;
        _current = null;
        try
        {
            action();
        }
        finally
        {
            _current = outer;
        }
    }

    public static T Untracked<T>(Func<T> read)
    {
        ArgumentNullException.ThrowIfNull(read);
        var outer = _current;
        _current = null;
        try
        {
            return read();
        }
        finally
        {
            _current = outer;
        }
    }
}

internal interface ISource
{
    void Forget(Computation computation);
}

/// <summary>A value that effects depend on.</summary>
public sealed class Signal<T> : ISource
{
    private readonly IEqualityComparer<T> _comparer;
    private readonly List<Computation> _subscribers = [];
    private T _value;

    public Signal(T value, IEqualityComparer<T>? comparer = null)
    {
        _value = value;
        _comparer = comparer ?? EqualityComparer<T>.Default;
    }

    /// <summary>The value, which makes the running effect depend on it.</summary>
    public T Get()
    {
        if (Computation.Current is { } current && !_subscribers.Contains(current))
        {
            _subscribers.Add(current);
            current.Track(this);
        }

        return _value;
    }

    public T GetUntracked() => _value;

    /// <summary>Change the value: the effects that read it run again, even when it is the same.</summary>
    public void Set(T value)
    {
        _value = value;
        Notify();
    }

    /// <summary>Change the value only when it is another one: what did not change is not drawn again.</summary>
    public void SetChanged(T value)
    {
        if (!_comparer.Equals(_value, value))
        {
            Set(value);
        }
    }

    public void Update(Func<T, T> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        Set(change(_value));
    }

    void ISource.Forget(Computation computation) => _subscribers.Remove(computation);

    private void Notify()
    {
        foreach (var subscriber in _subscribers.ToArray())
        {
            subscriber.Invalidate();
        }
    }
}

/// <summary>Runs an action now, and again each time that a signal that it read changes, until it is disposed.</summary>
public sealed class Effect : Computation
{
    private readonly Action _action;

    public Effect(Action action)
    {
        _action = action ?? throw new ArgumentNullException(nameof(action));
        Run();
    }

    protected override void Execute() => _action();
}

/// <summary>A value computed from signals, which tells those who read it only when it changes.</summary>
public sealed class Memo<T> : Computation
{
    private readonly Func<T> _compute;
    private readonly Signal<T> _value;
    private bool _isStarted;

    public Memo(Func<T> compute, IEqualityComparer<T>? comparer = null)
    {
        _compute = compute ?? throw new ArgumentNullException(nameof(compute));
        _value = new Signal<T>(default!, comparer);
        Run();
    }

    public T Get() => _value.Get();

    public T GetUntracked() => _value.GetUntracked();

    protected override void Execute()
    {
        var value = _compute();
        if (_isStarted)
        {
            Untracked(() => _value.SetChanged(value));
        }
        else
        {
            _isStarted = true;
            _value.Set(value);
        }
    }
}

/// <summary>The effects and memos of a window, disposed with it: the Rust <c>Scope</c>.</summary>
public sealed class Scope : IDisposable
{
    private readonly List<IDisposable> _owned = [];

    public bool IsDisposed { get; private set; }

    public Signal<T> Signal<T>(T value, IEqualityComparer<T>? comparer = null) => new(value, comparer);

    /// <summary>An effect, which the running effect owns instead when there is one: it ends when that one runs again.</summary>
    public Effect Effect(Action action)
    {
        var isNested = Computation.Current is not null;
        var effect = new Effect(action);
        if (!isNested)
        {
            Own(effect);
        }

        return effect;
    }

    public Memo<T> Memo<T>(Func<T> compute, IEqualityComparer<T>? comparer = null)
    {
        var isNested = Computation.Current is not null;
        var memo = new Memo<T>(compute, comparer);
        if (!isNested)
        {
            Own(memo);
        }

        return memo;
    }

    public void Own(IDisposable disposable)
    {
        if (IsDisposed)
        {
            disposable?.Dispose();
            return;
        }

        _owned.Add(disposable);
    }

    public void Dispose()
    {
        IsDisposed = true;
        foreach (var owned in _owned)
        {
            owned.Dispose();
        }

        _owned.Clear();
    }
}

/// <summary>Lists that are equal when their items are.</summary>
public sealed class SequenceComparer<T> : IEqualityComparer<IReadOnlyList<T>>
{
    public static SequenceComparer<T> Instance { get; } = new();

    public bool Equals(IReadOnlyList<T>? x, IReadOnlyList<T>? y) =>
        ReferenceEquals(x, y) || (x is not null && y is not null && x.SequenceEqual(y));

    public int GetHashCode(IReadOnlyList<T> obj) => obj?.Count ?? 0;
}
