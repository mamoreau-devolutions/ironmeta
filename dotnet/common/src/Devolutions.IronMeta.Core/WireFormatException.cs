namespace Devolutions.IronMeta.Core;

/// <summary>Bytes received from the peer do not follow the protocol. Never thrown for a caller's mistake.</summary>
public class WireFormatException : Exception
{
    public WireFormatException(string message)
        : base(message)
    {
    }

    public WireFormatException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
