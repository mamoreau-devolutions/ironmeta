using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>
/// What all errors of a remote session have in common. Transports derive from it for requests that the server refused
/// without ending the session.
/// </summary>
public abstract class PowerShellException : Exception
{
    protected PowerShellException(string message, Exception? innerException)
        : base(message, innerException)
    {
    }

    /// <summary>What the server told about the error, if anything.</summary>
    public PsErrorRecord? ErrorRecord { get; protected init; }
}

/// <summary>A pipeline ended with an error: an exception that nothing caught, such as from <c>throw</c>.</summary>
public sealed class PipelineFailedException : PowerShellException
{
    public PipelineFailedException(PsErrorRecord? errorRecord)
        : base(errorRecord?.Message ?? "the pipeline failed", null) => ErrorRecord = errorRecord;
}

/// <summary>A pipeline was stopped, by <see cref="RunningPipeline.StopAsync"/> or by the server.</summary>
public sealed class PipelineStoppedException : PowerShellException
{
    public PipelineStoppedException(PsErrorRecord? errorRecord)
        : base(errorRecord?.Message ?? "the pipeline has been stopped", null) => ErrorRecord = errorRecord;
}

/// <summary>
/// The session could not be opened, was lost, or is closed. <see cref="Exception.InnerException"/> tells why: an
/// <see cref="IOException"/> for a lost connection, a <see cref="PsrpException"/> for an unexpected message.
/// </summary>
public sealed class RunspacePoolException : PowerShellException
{
    public RunspacePoolException(string message, Exception? innerException = null, PsErrorRecord? errorRecord = null)
        : base(message, innerException) => ErrorRecord = errorRecord;
}
