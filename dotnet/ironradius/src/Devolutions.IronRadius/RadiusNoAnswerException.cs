namespace Devolutions.IronRadius;

/// <summary>No server answered.</summary>
public sealed class RadiusNoAnswerException : IOException
{
    internal RadiusNoAnswerException(IReadOnlyList<(string Server, string Reason)> attempts)
        : base("no RADIUS server answered: " + string.Join("; ", attempts.Select(a => $"{a.Server}: {a.Reason}"))) =>
        Attempts = attempts;

    /// <summary>For each server that was tried, its name and what is known of the reason.</summary>
    public IReadOnlyList<(string Server, string Reason)> Attempts { get; }
}
