namespace Devolutions.IronSsh.Connector;

/// <summary>
/// How many connections may be between their start and their login at once, as OpenSSH's <c>MaxStartups</c>. The connectors
/// that share it, through <see cref="ServerConfig.LoginSlots"/>, are counted together.
/// </summary>
public sealed class LoginSlots(int max = LoginSlots.DefaultMax)
{
    internal const int DefaultMax = 100;

    private int _used;

    public int Max => max;

    /// <summary>The connections that did not log in yet.</summary>
    public int Used => Volatile.Read(ref _used);

    internal bool TryTake()
    {
        if (Interlocked.Increment(ref _used) <= max)
        {
            return true;
        }

        Interlocked.Decrement(ref _used);
        return false;
    }

    internal void Release() => Interlocked.Decrement(ref _used);
}
