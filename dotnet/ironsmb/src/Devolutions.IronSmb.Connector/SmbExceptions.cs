using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Connector;

/// <summary>
/// The server sent something that does not follow the protocol, or that could be a downgrade attack.
/// </summary>
public sealed class SmbProtocolException : WireFormatException
{
    public SmbProtocolException(string message)
        : base(message)
    {
    }

    public SmbProtocolException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The server answered a request with an error status.</summary>
public sealed class SmbStatusException : IOException
{
    public SmbStatusException(Command command, NtStatus status)
        : base($"{command} failed: {status.Describe()}")
    {
        Command = command;
        Status = status;
    }

    /// <summary>The request that failed.</summary>
    public Command Command { get; }

    public NtStatus Status { get; }

    /// <summary>Whether the file or directory does not exist.</summary>
    public bool IsNotFound =>
        Status is NtStatus.ObjectNameNotFound or NtStatus.ObjectPathNotFound or NtStatus.NoSuchFile;

    /// <summary>Whether the user may not do this.</summary>
    public bool IsAccessDenied => Status is NtStatus.AccessDenied or NtStatus.NetworkAccessDenied;

    /// <summary>Whether the server refused the user: a wrong name or password, or an account it does not let
    /// in.</summary>
    public bool IsLogonFailure => Command == Command.SessionSetup && Status.IsError();
}
