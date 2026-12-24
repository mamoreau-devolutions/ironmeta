namespace Devolutions.IronWmi.Events;

/// <summary>How a subscription reads and connects again.</summary>
public sealed record EventSubscriptionOptions
{
    /// <summary>The events that are read at a time from an event log, and kept in memory: 100.</summary>
    public int BatchSize { get; init; } = 100;

    /// <summary>How long the server waits for an event of a log before it answers that there is none: 20 seconds.</summary>
    public TimeSpan Wait { get; init; } = TimeSpan.FromSeconds(20);

    /// <summary>The wait before the first attempt to connect again: a second. Each attempt doubles it.</summary>
    public TimeSpan FirstDelay { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>The longest wait between two attempts: 5 minutes.</summary>
    public TimeSpan LongestDelay { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Called when the subscription is connected, at first or again.</summary>
    public Action? OnConnected { get; init; }

    /// <summary>Called when the subscription waits to connect again, with the reason and the time.</summary>
    public Action<Exception, TimeSpan>? OnWaiting { get; init; }

    internal TimeProvider Time { get; init; } = TimeProvider.System;
}
