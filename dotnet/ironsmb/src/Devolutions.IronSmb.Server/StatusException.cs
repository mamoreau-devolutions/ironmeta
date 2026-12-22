using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>A command fails with a status.</summary>
internal sealed class StatusException(NtStatus status) : Exception(status.Describe())
{
    public NtStatus Status { get; } = status;
}

/// <summary>The client broke the protocol so that its connection has to end.</summary>
public sealed class SmbDisconnectException : IOException
{
    internal SmbDisconnectException(string reason)
        : base($"connection closed: {reason}")
    {
    }
}
