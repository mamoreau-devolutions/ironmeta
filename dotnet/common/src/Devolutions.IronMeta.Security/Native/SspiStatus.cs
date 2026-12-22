namespace Devolutions.IronMeta.Security.Native;

/// <summary>SSPI status codes, and what they mean to our callers.</summary>
internal static class SspiStatus
{
    internal const uint Ok = 0;
    internal const uint ContinueNeeded = 0x00090312;
    internal const uint CompleteNeeded = 0x00090313;
    internal const uint CompleteAndContinue = 0x00090314;

    internal const uint UnsupportedFunction = 0x80090302;
    private const uint TargetUnknown = 0x80090303;
    internal const uint InvalidToken = 0x80090308;
    private const uint OperationNotSupported = 0x8009030A;
    private const uint LogonDenied = 0x8009030C;
    private const uint UnknownCredentials = 0x8009030D;
    internal const uint NoCredentials = 0x8009030E;
    private const uint MessageAltered = 0x8009030F;
    private const uint OutOfSequence = 0x80090310;
    private const uint NoAuthenticatingAuthority = 0x80090311;
    private const uint WrongPrincipal = 0x80090322;
    private const uint TimeSkew = 0x80090324;
    private const uint CertificateUnknown = 0x80090327;
    private const uint DecryptFailure = 0x80090330;
    private const uint NoIpAddress = 0x80090335;
    private const uint KdcInvalidRequest = 0x80090340;
    private const uint BadBindings = 0x80090346;
    private const uint DowngradeDetected = 0x80090350;
    private const uint MutualAuthFailed = 0x80090363;

    /// <summary>The exception for a failed authentication step.</summary>
    internal static SecurityContextException StepFailed(uint status) => status switch
    {
        LogonDenied or NoCredentials =>
            Failure(SecurityError.LogonDenied, "the user name or the password was refused", status),
        InvalidToken or OutOfSequence =>
            Failure(SecurityError.InvalidToken, "the peer's token is malformed or unexpected", status),
        DowngradeDetected => Failure(
            SecurityError.InvalidToken, "the server changed the mechanism without protecting the negotiation", status),
        MessageAltered or DecryptFailure =>
            Failure(SecurityError.MessageAltered, "the peer's token was altered", status),
        BadBindings => Failure(SecurityError.BadChannelBinding, "the client is bound to another channel", status),
        NoAuthenticatingAuthority or NoIpAddress or CertificateUnknown =>
            Failure(SecurityError.NoAuthority, "the KDC could not be reached, or refused the request", status),
        TargetUnknown or WrongPrincipal =>
            Failure(SecurityError.UnknownTarget, "the KDC does not know the service principal name", status),

        // The library does not tell KDC_ERR_C_PRINCIPAL_UNKNOWN from KDC_ERR_S_PRINCIPAL_UNKNOWN.
        UnknownCredentials => Failure(
            SecurityError.UnknownTarget, "the KDC does not know the service principal name, or the account", status),

        // KDC_ERR_PREAUTH_FAILED, along with rarer refusals.
        KdcInvalidRequest => Failure(
            SecurityError.LogonDenied, "the KDC refused the request, most likely for a wrong password", status),
        TimeSkew => Failure(SecurityError.TimeSkew, "the clocks of the two sides are too far apart", status),
        MutualAuthFailed => Failure(SecurityError.Other, "the server failed to authenticate itself", status),
        _ => Failure(SecurityError.Other, "authentication failed", status),
    };

    /// <summary>The exception for a failed call that no peer can cause.</summary>
    internal static Exception CallFailed(string call, uint status) => status switch
    {
        UnsupportedFunction or OperationNotSupported =>
            new NotSupportedException($"the security package does not support {call} (0x{status:X8})"),
        _ => Failure(SecurityError.Other, $"{call} failed", status),
    };

    private static SecurityContextException Failure(SecurityError error, string message, uint status) =>
        new(error, $"{message} (0x{status:X8})", status);
}
