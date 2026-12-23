using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi.Connector;

/// <summary>The server refused or failed a WMI operation: <see cref="Status"/> says why.</summary>
public sealed class WmiException : Exception
{
    public WmiException(string operation, WbemStatus status)
        : base($"{operation} failed: {status}")
    {
        Operation = operation;
        Status = status;
        HResult = unchecked((int)status.Value);
    }

    /// <summary>The operation, such as <c>IWbemServices::ExecQuery</c>.</summary>
    public string Operation { get; }

    /// <summary>The WBEM code, with its name.</summary>
    public WbemStatus Status { get; }

    /// <summary>Throws if <paramref name="status"/> is a failure.</summary>
    public static void ThrowIfFailed(string operation, WbemStatus status)
    {
        if (status.IsError)
        {
            throw new WmiException(operation, status);
        }
    }
}
