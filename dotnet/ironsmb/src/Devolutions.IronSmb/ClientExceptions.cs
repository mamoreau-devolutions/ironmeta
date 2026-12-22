namespace Devolutions.IronSmb;

/// <summary>The connection is closed: the message tells why. Every request of the connection fails with it.</summary>
public sealed class SmbConnectionClosedException : IOException
{
    public SmbConnectionClosedException(string reason, Exception? innerException = null)
        : base($"connection closed: {reason}", innerException) => Reason = reason;

    public string Reason { get; }
}

/// <summary>A remote procedure call over a named pipe failed: an RPC fault or a non-zero Win32 result.</summary>
public sealed class SmbRpcException : IOException
{
    public SmbRpcException(string operation, uint code)
        : base($"{operation} failed: 0x{code:X8}")
    {
        Operation = operation;
        Code = code;
    }

    public string Operation { get; }

    public uint Code { get; }
}
