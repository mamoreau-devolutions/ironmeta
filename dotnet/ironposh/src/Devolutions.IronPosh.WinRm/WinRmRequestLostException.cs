namespace Devolutions.IronPosh.WinRm;

/// <summary>
/// The connection was lost during a request that may not be sent twice, and nobody knows whether the server ran it. The session
/// goes on.
/// </summary>
public sealed class WinRmRequestLostException(string message, Exception innerException)
    : PowerShellException(message, innerException);
