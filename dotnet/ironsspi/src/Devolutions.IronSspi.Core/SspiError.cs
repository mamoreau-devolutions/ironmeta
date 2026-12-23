using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi;

/// <summary>The failures that a peer can cause, with the status that SSPI has for them.</summary>
internal static class SspiError
{
    private const uint InvalidTokenStatus = 0x80090308;
    private const uint LogonDeniedStatus = 0x8009030C;
    private const uint MessageAlteredStatus = 0x8009030F;
    private const uint BadBindingsStatus = 0x80090346;
    private const uint DowngradeDetectedStatus = 0x80090350;

    internal static SecurityContextException InvalidToken(string message, Exception? innerException = null) =>
        new(SecurityError.InvalidToken, message, InvalidTokenStatus, innerException);

    internal static SecurityContextException LogonDenied(string message) =>
        new(SecurityError.LogonDenied, message, LogonDeniedStatus);

    internal static SecurityContextException MessageAltered(string message) =>
        new(SecurityError.MessageAltered, message, MessageAlteredStatus);

    internal static SecurityContextException BadBindings(string message) =>
        new(SecurityError.BadChannelBinding, message, BadBindingsStatus);

    internal static SecurityContextException DowngradeDetected() => new(
        SecurityError.InvalidToken,
        "the server changed the mechanism without protecting the negotiation",
        DowngradeDetectedStatus);
}
