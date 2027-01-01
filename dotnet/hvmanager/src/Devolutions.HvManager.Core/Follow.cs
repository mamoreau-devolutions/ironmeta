namespace Devolutions.HvManager.Core;

/// <summary>
/// Following an operation that takes time: how far it is, and a way to stop it. Shared by the operation and by who waits for
/// it: pass the same instance to both (the Rust one is cloned, with the same shared state).
/// </summary>
/// <param name="report">Gets a sentence each time the operation advances.</param>
public sealed class Follower(Action<string>? report = null)
{
    private volatile bool _isCancelled;

    /// <summary>One that reports nothing and that nobody cancels, for callers that do not follow.</summary>
    public static Follower None => new();

    public bool IsCancelled => _isCancelled;

    public void Report(string text) => report?.Invoke(text);

    /// <summary>Ask the operation to stop. It ends with an error, after it has undone what it can.</summary>
    public void Cancel() => _isCancelled = true;

    public override string ToString() => $"Follower {{ IsCancelled = {IsCancelled} }}";
}
