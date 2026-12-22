using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Connector;

/// <summary>What failed.</summary>
public enum RpcError
{
    /// <summary>The server refused the association (bind_nak): see <see cref="RpcException.RejectReason"/>.</summary>
    BindRejected,

    /// <summary>The interface is not bound, or the server does not have it.</summary>
    InterfaceNotBound,

    /// <summary>The server answered with a fault: <see cref="RpcException.Status"/> is its status.</summary>
    Fault,

    /// <summary>
    /// The call went through and returned a failure: <see cref="RpcException.Status"/> is its Win32 error, NTSTATUS or
    /// HRESULT.
    /// </summary>
    Status,

    /// <summary>The server closed the connection, or asked to.</summary>
    ConnectionClosed,

    /// <summary>The endpoint mapper knows no endpoint for the interface.</summary>
    EndpointNotFound,
}

/// <summary>
/// A bind or a call failed as the protocol provides for. A server that breaks the protocol fails with
/// <see cref="IronMeta.Core.WireFormatException"/> instead, and authentication or packet protection with
/// <see cref="IronMeta.Security.SecurityContextException"/>.
/// </summary>
public class RpcException : Exception
{
    public RpcException(RpcError error, string message, uint status = 0, Exception? innerException = null)
        : base(message, innerException)
    {
        Error = error;
        Status = status;
    }

    public RpcError Error { get; }

    /// <summary>The status of a <see cref="RpcError.Fault"/> or <see cref="RpcError.Status"/>; 0 otherwise.</summary>
    public uint Status { get; }

    /// <summary>Why the server refused the association.</summary>
    public RejectReason? RejectReason { get; init; }

    /// <summary>The fault that answered a call of <paramref name="operation"/>.</summary>
    public static RpcException Fault(string operation, uint status) => new(
        RpcError.Fault,
        RpcStatus.Name(status) is { } name
            ? $"{operation} failed: {name} (0x{status:X8})"
            : $"{operation} failed with fault 0x{status:X8}",
        status);

    /// <summary>Throws unless <paramref name="status"/> is 0: the return value of <paramref name="operation"/>.</summary>
    public static void ThrowIfFailed(string operation, uint status)
    {
        if (status != 0)
        {
            throw new RpcException(RpcError.Status, $"{operation} failed with status 0x{status:X8}", status);
        }
    }
}
