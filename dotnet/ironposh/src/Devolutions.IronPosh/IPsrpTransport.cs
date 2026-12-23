using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>Fragments that a transport received.</summary>
/// <param name="PipelineId">The pipeline whose stream they came on; empty for that of the session.</param>
/// <param name="Data">Whole fragments.</param>
public readonly record struct PsrpBlock(Guid PipelineId, ReadOnlyMemory<byte> Data)
{
    /// <summary>
    /// Why nothing more comes for the pipeline, when the transport knows and the session goes on. It does not matter for a
    /// pipeline whose messages said that it ended.
    /// </summary>
    public PowerShellException? Failure { get; init; }
}

/// <summary>
/// Carries the fragments of one runspace pool: over WinRM, or the standard streams of a process. It knows nothing of the
/// messages in them, so PowerShell's own engine can use one as well.
/// </summary>
/// <remarks>
/// <para>The methods may run at the same time, for different pipelines and for the two streams of one. The caller sends the
/// blocks of one stream one after the other. A pipeline may be signaled or closed while the call that creates it is in
/// progress, or was canceled: it must not run on.</para>
/// <para>A canceled call may leave the session unusable: whoever gives up on a pipeline signals it.</para>
/// <para>An <see cref="IOException"/> means that the session is lost, a <see cref="PowerShellException"/> that only this
/// request failed.</para>
/// </remarks>
public interface IPsrpTransport : IAsyncDisposable
{
    /// <summary>The largest block, in bytes.</summary>
    int MaxFragmentSize { get; }

    /// <summary>
    /// Whether the server is expected to send something on the stream of the session, besides what it sends unasked. A
    /// transport that must ask for data, and can do only one thing at a time, goes by it.
    /// </summary>
    bool ExpectsSessionData { get; set; }

    /// <summary>Connects and opens the session. Called once.</summary>
    /// <param name="poolId">The number of the pool, which the session gets as well.</param>
    /// <param name="block">The first fragments: a transport may send them along with its own request.</param>
    /// <param name="cancellationToken">Gives up.</param>
    Task OpenAsync(Guid poolId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken);

    /// <summary>Sends fragments to the session, when the number is empty, or to a pipeline.</summary>
    Task SendAsync(Guid pipelineId, PsrpStream stream, ReadOnlyMemory<byte> block, CancellationToken cancellationToken);

    /// <summary>Creates a pipeline, with the first fragments for it.</summary>
    Task CreatePipelineAsync(Guid pipelineId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken);

    /// <summary>Asks the server to stop a pipeline. That it has stopped is a message.</summary>
    Task SignalAsync(Guid pipelineId, CancellationToken cancellationToken);

    /// <summary>Releases what the server keeps of a pipeline; it ends the pipeline if it still runs.</summary>
    Task ClosePipelineAsync(Guid pipelineId, CancellationToken cancellationToken);

    /// <summary>Ends the session in an orderly way. <see cref="IAsyncDisposable.DisposeAsync"/> does not.</summary>
    Task CloseAsync(CancellationToken cancellationToken);

    /// <summary>
    /// The next fragments; null once the server has ended the session. One caller at a time, from the moment
    /// <see cref="OpenAsync"/> is called.
    /// </summary>
    /// <exception cref="IOException">The connection is lost. Any other exception ends the session, too.</exception>
    ValueTask<PsrpBlock?> ReceiveAsync(CancellationToken cancellationToken);
}
