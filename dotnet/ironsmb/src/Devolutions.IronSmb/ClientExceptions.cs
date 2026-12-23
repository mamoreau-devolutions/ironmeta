namespace Devolutions.IronSmb;

/// <summary>The connection is closed: the message tells why. Every request of the connection fails with it.</summary>
public sealed class SmbConnectionClosedException : IOException
{
    public SmbConnectionClosedException(string reason, Exception? innerException = null)
        : base($"connection closed: {reason}", innerException) => Reason = reason;

    public string Reason { get; }
}

/// <summary>The server lets the client hold fewer credits than a request costs (one per 64 KiB).</summary>
public sealed class SmbCreditsException : IOException
{
    public SmbCreditsException(uint granted, ushort needed)
        : base($"the server granted {granted} credits, a {needed}-credit request cannot be sent") =>
        (Granted, Needed) = (granted, needed);

    /// <summary>The credits the client holds.</summary>
    public uint Granted { get; }

    /// <summary>What the request costs.</summary>
    public ushort Needed { get; }
}

/// <summary>A remote procedure call over a named pipe failed: an RPC fault or a non-zero Win32 result.</summary>
public sealed class SmbRpcException : IOException
{
    private const uint AccessDenied = 5; // ERROR_ACCESS_DENIED, also the status of a fault.

    public SmbRpcException(string operation, uint code)
        : base(code == AccessDenied ? $"{operation} failed: access denied" : $"{operation} failed: 0x{code:X8}")
    {
        Operation = operation;
        Code = code;
    }

    public string Operation { get; }

    public uint Code { get; }

    /// <summary>Whether the user may not do this.</summary>
    public bool IsAccessDenied => Code == AccessDenied;
}
