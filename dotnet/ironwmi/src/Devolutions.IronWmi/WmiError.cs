using System.Net.Sockets;
using System.Security.Authentication;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi;

/// <summary>Windows error codes for the failures of the clients.</summary>
public static class WmiError
{
    /// <summary>
    /// <c>RPC_S_SERVER_UNAVAILABLE</c> as an <c>HRESULT</c>: the server cannot be reached, or refuses the connection.
    /// </summary>
    public const int ServerUnavailable = unchecked((int)0x8007_06BA);

    /// <summary><c>RPC_S_CALL_FAILED</c>: the connection was lost.</summary>
    public const int CallFailed = unchecked((int)0x8007_06BE);

    /// <summary><c>E_ACCESSDENIED</c>: also for a wrong user name or password, as in Windows.</summary>
    public const int AccessDenied = unchecked((int)0x8007_0005);

    /// <summary><c>ERROR_TIMEOUT</c>: the server did not answer a request in time.</summary>
    public const int Timeout = unchecked((int)0x8007_05B4);

    // ERROR_WSMAN_DESTINATION_UNREACHABLE (no such resource) and ERROR_WSMAN_ALREADY_EXISTS.
    private const uint DestinationUnreachable = 0x8033_8000;
    private const uint AlreadyExists = 0x8033_8033;

    private const int InvalidData = unchecked((int)0x8007_000D);
    private const int ProtocolError = unchecked((int)0x8007_06C0);
    private const int CertificateRefused = unchecked((int)0x8009_0327);
    private const int Canceled = unchecked((int)0x8007_04C7);
    private const int Fail = unchecked((int)0x8000_4005);

    /// <summary>
    /// The <c>HRESULT</c> of a failure of <see cref="WmiClient"/> or <see cref="WinRmClient"/>: the server's own when it gave
    /// one, otherwise the one that Windows' client gives, such as <see cref="ServerUnavailable"/>.
    /// <see cref="Exception.HResult"/> alone does not tell, since most exceptions of .NET have one of their own.
    /// </summary>
    public static int HResultOf(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        return exception switch
        {
            RpcException e => OfRpc(e),
            WsManFaultException e => OfFault(e.Fault),
            WinRmException e => OfWinRm(e),
            SecurityContextException e => OfSecurity(e),
            AuthenticationException => CertificateRefused,
            SocketException e => OfSocket(e.SocketErrorCode),
            WebSocketTunnelException => ServerUnavailable,
            IOException { InnerException: SocketException e } => OfSocket(e.SocketErrorCode),
            IOException => CallFailed,

            // A connection that takes too long is one to a server that cannot be reached.
            TimeoutException => exception.HResult == ServerUnavailable ? ServerUnavailable : Timeout,
            OperationCanceledException => Canceled,
            WireFormatException => InvalidData,
            AggregateException { InnerExceptions: [var inner] } => HResultOf(inner),
            _ => exception.HResult,
        };
    }

    /// <summary>
    /// The CIM status of a failure (<c>StatusCode</c> of Windows' <c>CimException</c>), such as
    /// <see cref="CimStatus.InvalidClass"/>: the server's own when it gave one, otherwise the one that Windows' client gives for the
    /// <c>HRESULT</c>.
    /// </summary>
    /// <remarks>
    /// Over WinRM Windows' server gives none for an instance that does not exist, or exists already, and its client 0: here they
    /// have the status that they have over DCOM.
    /// </remarks>
    public static CimStatus StatusOf(Exception exception) => FaultOf(exception) switch
    {
        { CimError: { Status: not 0 } error } => (CimStatus)error.Status,
        { WsManCode: DestinationUnreachable } => CimStatus.NotFound,
        { WsManCode: AlreadyExists } => CimStatus.AlreadyExists,
        _ => CimStatuses.OfHResult(HResultOf(exception)),
    };

    /// <summary>
    /// The <c>MessageId</c> of Windows' <c>CimException</c>, such as <c>HRESULT 0x80041010</c>. Over WinRM the codes are others than
    /// over DCOM: <see cref="StatusOf"/> is the same for both.
    /// </summary>
    public static string MessageIdOf(Exception exception) =>
        FaultOf(exception)?.CimError is { MessageId.Length: > 0 } error
            ? error.MessageId
            : CimStatuses.MessageIdOf(HResultOf(exception));

    private static Fault? FaultOf(Exception exception) => exception switch
    {
        WsManFaultException e => e.Fault,
        AggregateException { InnerExceptions: [var inner] } => FaultOf(inner),
        _ => null,
    };

    private static int OfRpc(RpcException e) => e.Error switch
    {
        RpcError.InterfaceNotBound => FromWin32(1717),
        RpcError.Fault => FromRpcStatus(e.Status),
        RpcError.Status => FromWin32(e.Status),
        RpcError.ConnectionClosed => CallFailed,
        RpcError.EndpointNotFound => FromWin32(1753),
        _ => ProtocolError,
    };

    private static int OfFault(Fault fault) => (fault.WsManCode, fault.Subcode?[(fault.Subcode.LastIndexOf(':') + 1)..]) switch
    {
        ({ } code and not 0, _) => FromWin32(code),
        (_, "AccessDenied") => AccessDenied,
        (_, "TimedOut") => Timeout,
        _ => Fail,
    };

    private static int OfWinRm(WinRmException e) => (e.Error, e.StatusCode) switch
    {
        // HTTP_E_STATUS_PROXY_AUTH_REQ: not the server's own refusal.
        (_, 407) => unchecked((int)0x8019_0197),
        (WinRmError.AuthenticationFailed, _) or (_, 401 or 403) => AccessDenied,

        // SEC_E_UNSUPPORTED_FUNCTION.
        (WinRmError.AuthenticationNotOffered, _) => unchecked((int)0x8009_0302),

        // HTTP_E_STATUS_...
        (_, { } status and >= 300 and <= 599) => unchecked((int)0x8019_0000) | status,
        _ => InvalidData,
    };

    private static int OfSecurity(SecurityContextException e) => e.Error switch
    {
        SecurityError.LogonDenied => AccessDenied,
        _ when e.Status != 0 => unchecked((int)e.Status),
        SecurityError.InvalidToken => unchecked((int)0x8009_0308),
        SecurityError.MessageAltered => unchecked((int)0x8009_030F),
        SecurityError.BadChannelBinding => unchecked((int)0x8009_0346),
        SecurityError.NoAuthority => unchecked((int)0x8009_0311),
        SecurityError.UnknownTarget => unchecked((int)0x8009_0303),
        SecurityError.TimeSkew => unchecked((int)0x8009_0324),
        _ => Fail,
    };

    private static int OfSocket(SocketError error) => error switch
    {
        SocketError.ConnectionReset or SocketError.ConnectionAborted or SocketError.Shutdown or SocketError.NotConnected
            or SocketError.OperationAborted or SocketError.Interrupted => CallFailed,
        _ => ServerUnavailable,
    };

    /// <summary>A Win32 error as an <c>HRESULT</c>, and an <c>HRESULT</c> as it is.</summary>
    private static int FromWin32(uint code) => unchecked((int)(code is 0 or > 0xFFFF ? code : 0x8007_0000 | code));

    /// <summary>
    /// The status of a fault: an <c>HRESULT</c>, a Win32 error, or an <c>nca_s_*</c> code, which Windows gives its callers as
    /// the matching Win32 error.
    /// </summary>
    private static int FromRpcStatus(uint status) => FromWin32(status switch
    {
        0x1C01_0002 => 1745, // RPC_S_PROCNUM_OUT_OF_RANGE
        0x1C01_0003 => 1717, // RPC_S_UNKNOWN_IF
        0x1C01_0014 => 1723, // RPC_S_SERVER_TOO_BUSY
        0x1C01_000B or 0x1C00_001C => 1728, // RPC_S_PROTOCOL_ERROR
        0x1C01_0017 => 1732, // RPC_S_UNSUPPORTED_TYPE
        0x1C00_0001 => 1767, // RPC_S_ZERO_DIVIDE
        0x1C00_0002 => 1768, // RPC_S_ADDRESS_ERROR
        0x1C00_0006 => 1733, // RPC_S_INVALID_TAG
        0x1C00_0007 => 1734, // RPC_S_INVALID_BOUND
        0x1C00_000D => 1818, // RPC_S_CALL_CANCELLED
        0x1C00_001A => 6, // ERROR_INVALID_HANDLE
        0x1C00_001B => 14, // ERROR_OUTOFMEMORY
        0x1C00_001D => 1821, // RPC_S_UNSUPPORTED_AUTHN_LEVEL
        0x1C00_001F => 1825, // RPC_S_SEC_PKG_ERROR
        >= 0x1C00_0000 and <= 0x1C01_FFFF => 1726, // RPC_S_CALL_FAILED
        _ => status,
    });
}
