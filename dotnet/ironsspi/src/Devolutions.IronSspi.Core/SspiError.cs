using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;

namespace Devolutions.IronSspi;

/// <summary>The failures that a peer can cause, with the status that SSPI has for them.</summary>
internal static class SspiError
{
    internal const uint UnsupportedStatus = 0x80090302;

    private const uint InvalidTokenStatus = 0x80090308;
    private const uint LogonDeniedStatus = 0x8009030C;
    private const uint MessageAlteredStatus = 0x8009030F;
    private const uint InternalErrorStatus = 0x80090304;
    private const uint UnknownCredentialsStatus = 0x8009030D;
    private const uint NoAuthorityStatus = 0x80090311;
    private const uint TimeSkewStatus = 0x80090324;
    private const uint NoCommonEncryptionStatus = 0x80090331;
    private const uint KdcInvalidRequestStatus = 0x80090340;
    private const uint MutualAuthenticationFailedStatus = 0x80090363;
    private const uint BadBindingsStatus = 0x80090346;
    private const uint CertificateRefusedStatus = 0x80090354;
    private const uint CertificateRevokedStatus = 0x80090351;
    private const uint CertificateNameMismatchStatus = 0x8009033D;
    private const uint UntrustedKdcStatus = 0x80090359;
    private const uint DowngradeDetectedStatus = 0x80090350;
    private const uint NtlmOnlyStatus = 0x8009035F;

    internal static SecurityContextException InvalidToken(string message, Exception? innerException = null) =>
        new(SecurityError.InvalidToken, message, InvalidTokenStatus, innerException);

    internal static SecurityContextException LogonDenied(string message, Exception? innerException = null) =>
        new(SecurityError.LogonDenied, message, LogonDeniedStatus, innerException);

    /// <summary>Whoever answered did not prove that it is the KDC.</summary>
    internal static SecurityContextException UntrustedKdc(string message, Exception? innerException = null) =>
        new(SecurityError.Other, message, UntrustedKdcStatus, innerException);

    internal static SecurityContextException MessageAltered(string message) =>
        new(SecurityError.MessageAltered, message, MessageAlteredStatus);

    internal static SecurityContextException BadBindings(string message) =>
        new(SecurityError.BadChannelBinding, message, BadBindingsStatus);

    internal static SecurityContextException Unsupported(string message) =>
        new(SecurityError.Other, message, UnsupportedStatus);

    internal static SecurityContextException DowngradeDetected() => new(
        SecurityError.InvalidToken,
        "the server changed the mechanism without protecting the negotiation",
        DowngradeDetectedStatus);

    /// <summary>What Windows says when its policy keeps credentials from a server that Kerberos did not prove.</summary>
    internal static SecurityContextException NoDelegationOverNtlm() => new(
        SecurityError.Other,
        "the server gets no credentials, as Kerberos did not prove that it is the one of the target name",
        NtlmOnlyStatus);

    internal static SecurityContextException NoAuthority(string message, Exception? innerException = null) =>
        new(SecurityError.NoAuthority, message, NoAuthorityStatus, innerException);

    internal static SecurityContextException NoCommonEncryption(string message) =>
        new(SecurityError.Other, message, NoCommonEncryptionStatus);

    internal static SecurityContextException WrongServiceKey() => new(
        SecurityError.Other,
        "the ticket cannot be decrypted: the password, the realm, or the name of the service's account is wrong",
        MessageAlteredStatus);

    internal static SecurityContextException MutualAuthenticationFailed() =>
        new(SecurityError.Other, "the server failed to authenticate itself", MutualAuthenticationFailedStatus);

    /// <summary>What the status of a peer means.</summary>
    internal static SecurityError OfStatus(uint status) => status switch
    {
        InvalidTokenStatus => SecurityError.InvalidToken,
        LogonDeniedStatus or UnknownCredentialsStatus => SecurityError.LogonDenied,
        MessageAlteredStatus => SecurityError.MessageAltered,
        BadBindingsStatus => SecurityError.BadChannelBinding,
        NoAuthorityStatus => SecurityError.NoAuthority,
        TimeSkewStatus => SecurityError.TimeSkew,
        _ => SecurityError.Other,
    };

    /// <summary>
    /// Whether SPNEGO goes on without Kerberos after this failure of it: there is no KDC, its clock is too far, or it
    /// does not know the account or the service. A wrong password is not one of those: the account could be locked out
    /// for the next try.
    /// </summary>
    internal static bool AllowsAnotherMechanism(SecurityContextException exception) =>
        exception.Status is NoAuthorityStatus or TimeSkewStatus or UnknownCredentialsStatus;

    /// <summary>What a KDC or a server refused (RFC 4120 7.5.9).</summary>
    internal static SecurityContextException OfKerberos(int code)
    {
        var (error, message, status) = Describe(code);
        return new SecurityContextException(error, $"{message} (Kerberos error {code})", status);
    }

    /// <summary>The same, when there was a certificate and no password.</summary>
    internal static SecurityContextException OfCertificateLogOn(int code) => code switch
    {
        KerberosErrorCode.PreAuthenticationFailed or KerberosErrorCode.PreAuthenticationRequired => new(
            SecurityError.LogonDenied,
            $"the KDC does not accept the certificate (Kerberos error {code})",
            CertificateRefusedStatus),
        _ => OfKerberos(code),
    };

    private static (SecurityError Error, string Message, uint Status) Describe(int code) => code switch
    {
        KerberosErrorCode.ClientExpired => Refuse(SecurityError.LogonDenied, "the account has expired"),
        KerberosErrorCode.ClientUnknown =>
            Refuse(SecurityError.LogonDenied, "the KDC does not know the account", UnknownCredentialsStatus),
        KerberosErrorCode.ServiceUnknown =>
            Refuse(SecurityError.UnknownTarget, "the KDC does not know the service principal name", UnknownCredentialsStatus),
        KerberosErrorCode.Policy => Refuse(SecurityError.LogonDenied, "the policy of the KDC does not allow the logon"),
        KerberosErrorCode.EncryptionTypeUnsupported =>
            Refuse(SecurityError.Other, "the KDC has no key of a type that is supported", NoCommonEncryptionStatus),
        KerberosErrorCode.ClientRevoked =>
            Refuse(SecurityError.LogonDenied, "the account is disabled or locked out", UnknownCredentialsStatus),
        KerberosErrorCode.ServiceRevoked =>
            Refuse(SecurityError.UnknownTarget, "the account of the service is disabled", UnknownCredentialsStatus),
        KerberosErrorCode.KeyExpired => Refuse(SecurityError.LogonDenied, "the password has expired"),
        KerberosErrorCode.PreAuthenticationFailed => Refuse(SecurityError.LogonDenied, "the password is wrong"),
        KerberosErrorCode.PreAuthenticationRequired =>
            Refuse(SecurityError.LogonDenied, "the KDC asks for more than the password"),
        KerberosErrorCode.BadIntegrity or KerberosErrorCode.Modified => Refuse(
            SecurityError.Other, "the server or the KDC could not decrypt the ticket or the authenticator", MessageAlteredStatus),
        KerberosErrorCode.NotForServer or KerberosErrorCode.NoKey =>
            Refuse(SecurityError.UnknownTarget, "the server does not have the key of the service"),
        KerberosErrorCode.TimeSkew =>
            Refuse(SecurityError.TimeSkew, "the clocks of the two sides are too far apart", TimeSkewStatus),
        KerberosErrorCode.PreAuthenticationTypeUnsupported =>
            Refuse(SecurityError.Other, "the KDC has no way to log on with a certificate", UnsupportedStatus),
        KerberosErrorCode.ClientNotTrusted or KerberosErrorCode.CertificateNotVerified => Refuse(
            SecurityError.LogonDenied, "the KDC does not trust who issued the certificate", CertificateRefusedStatus),
        KerberosErrorCode.CertificateRevoked =>
            Refuse(SecurityError.LogonDenied, "the certificate was revoked", CertificateRevokedStatus),
        KerberosErrorCode.RevocationUnknown or KerberosErrorCode.RevocationUnavailable => Refuse(
            SecurityError.LogonDenied, "the KDC cannot tell whether the certificate was revoked", CertificateRefusedStatus),
        KerberosErrorCode.ClientNameMismatch =>
            Refuse(SecurityError.LogonDenied, "the certificate is not one of the account", CertificateNameMismatchStatus),
        KerberosErrorCode.WrongKeyPurpose =>
            Refuse(SecurityError.LogonDenied, "the certificate is not for logging on", CertificateRefusedStatus),
        KerberosErrorCode.KeyParametersNotAccepted => Refuse(
            SecurityError.Other, "the KDC accepts no key agreement on an elliptic curve", NoCommonEncryptionStatus),
        KerberosErrorCode.CertificateInvalid or KerberosErrorCode.InvalidSignature
            or KerberosErrorCode.CertificateDigestNotAccepted or KerberosErrorCode.SignedDigestNotAccepted
            or KerberosErrorCode.ChecksumMissing =>
            Refuse(SecurityError.LogonDenied, "the KDC does not accept the certificate or its signature", CertificateRefusedStatus),
        KerberosErrorCode.WrongRealm =>
            Refuse(SecurityError.NoAuthority, "the KDC is not one of the realm of the account", NoAuthorityStatus),
        _ => Refuse(SecurityError.Other, "the KDC or the server refused the request", InternalErrorStatus),
    };

    private static (SecurityError Error, string Message, uint Status) Refuse(
        SecurityError error, string message, uint status = KdcInvalidRequestStatus) => (error, message, status);
}
