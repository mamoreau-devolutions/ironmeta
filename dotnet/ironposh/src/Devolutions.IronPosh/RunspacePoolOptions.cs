using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>How to open a <see cref="RunspacePool"/>.</summary>
public sealed record RunspacePoolOptions
{
    /// <summary>The runspaces that the server keeps open.</summary>
    public int MinRunspaces { get; init; } = 1;

    /// <summary>
    /// The pipelines that run at the same time; more wait on the server. With one, pipelines share variables, functions and
    /// the current location.
    /// </summary>
    public int MaxRunspaces { get; init; } = 1;

    /// <summary>The user interface; null for none, so that nothing can ask the user.</summary>
    public PsHost? Host { get; init; }

    /// <summary>
    /// Whether what a pipeline tells and asks the host keeps its place among the records, as a console needs it: whoever
    /// reads the pipeline calls the host, between two records, and nobody does when nobody reads. By default the host is
    /// called at once, which may be before earlier records are read.
    /// </summary>
    public bool CallHostInOrder { get; init; }

    /// <summary>
    /// What scripts find in <c>$PSSenderInfo.ApplicationArguments</c>; see <see cref="PsDictionary.PrimitiveDictionary"/>.
    /// </summary>
    public PsDictionary? ApplicationArguments { get; init; }

    public PsApartmentState ApartmentState { get; init; } = PsApartmentState.Unknown;

    public PsThreadOptions ThreadOptions { get; init; }

    /// <summary>
    /// How long the server may take to open the runspaces, once the transport is connected: profiles and session
    /// configurations run meanwhile. The transport has its own limits for connecting.
    /// </summary>
    public TimeSpan OpenTimeout { get; init; } = TimeSpan.FromMinutes(3);

    /// <summary>
    /// How long the server may take to accept a pipeline or to stop it, to exchange the session key or to close the session.
    /// Pipelines themselves may run, and be silent, for as long as they like.
    /// </summary>
    public TimeSpan OperationTimeout { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>The largest message to accept.</summary>
    public int MaxMessageSize { get; init; } = 256 << 20;

    /// <summary>
    /// Called for the events that the session forwards, from the thread that receives: do not block it. An exception ends the
    /// session.
    /// </summary>
    public Action<PsUserEvent>? UserEvent { get; init; }
}
