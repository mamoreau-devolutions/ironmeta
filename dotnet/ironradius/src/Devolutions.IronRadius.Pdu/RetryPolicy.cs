namespace Devolutions.IronRadius.Pdu;

/// <summary>When to send a request again over UDP, as RFC 5080 section 2.2.1 says.</summary>
public sealed record RetryPolicy
{
    /// <summary>The wait before the first retransmission. Each one after it waits twice as long.</summary>
    public TimeSpan Initial { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>The longest wait between two.</summary>
    public TimeSpan MaxInterval { get; init; } = TimeSpan.FromSeconds(16);

    /// <summary>How often the request goes out at most, with the first time.</summary>
    public int MaxTransmissions { get; init; } = 5;

    /// <summary>
    /// When to give the server up. Over TCP and TLS it is the only limit: nothing is sent again there. Where the server waits
    /// for the user to confirm on a phone, it needs a minute or so.
    /// </summary>
    public TimeSpan MaxDuration { get; init; } = TimeSpan.FromSeconds(30);
}

/// <summary>The waits of one request, which was just sent for the first time.</summary>
public sealed class Retransmitter(RetryPolicy policy)
{
    private TimeSpan? _previous;
    private int _sent = 1;

    /// <summary>
    /// How long to wait before the request goes out again; null when it was sent often enough. <paramref name="random"/>
    /// spreads the waits by up to a tenth, so that clients that start together do not stay together.
    /// </summary>
    public TimeSpan? NextWait(byte random)
    {
        if (_sent >= policy.MaxTransmissions)
        {
            return null;
        }

        _sent++;
        var wait = policy.Initial;
        if (_previous is { } previous)
        {
            wait = previous < policy.MaxInterval / 2 ? previous * 2 : policy.MaxInterval;
        }

        // From 0.9 to 1.1.
        wait = wait * (900 + (random * 200 / 255)) / 1000;
        _previous = wait;
        return wait;
    }
}
