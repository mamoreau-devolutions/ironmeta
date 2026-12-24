using System.Globalization;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.CredSsp;

/// <summary>The <c>NTSTATUS</c> codes (MS-ERREF 2.3) with which servers refuse a logon, by their names there.</summary>
internal enum LogonStatus : uint
{
    NoLogonServers = 0xC000005E,
    NoSuchLogonSession = 0xC000005F,
    PrivilegeNotHeld = 0xC0000061,
    InvalidAccountName = 0xC0000062,
    NoSuchUser = 0xC0000064,
    WrongPassword = 0xC000006A,
    IllFormedPassword = 0xC000006B,
    PasswordRestriction = 0xC000006C,
    LogonFailure = 0xC000006D,
    AccountRestriction = 0xC000006E,
    InvalidLogonHours = 0xC000006F,
    InvalidWorkstation = 0xC0000070,
    PasswordExpired = 0xC0000071,
    AccountDisabled = 0xC0000072,
    NotSupported = 0xC00000BB,
    TimeDifferenceAtDc = 0xC0000133,
    LogonNotGranted = 0xC0000155,
    LogonTypeNotGranted = 0xC000015B,
    AccountExpired = 0xC0000193,
    PasswordMustChange = 0xC0000224,
    AccountLockedOut = 0xC0000234,
    InsufficientLogonInfo = 0xC0000250,
    SmartcardLogonRequired = 0xC00002FA,
    AuthenticationFirewallFailed = 0xC0000413,
    CtxLogonDisabled = 0xC00A0037,
}

internal static class LogonStatuses
{
    /// <summary>
    /// What to tell the client. It learns no more than that the logon failed, unless it can do something about it.
    /// </summary>
    internal static uint Of(SecurityContextException exception) => (uint)(exception.Error switch
    {
        SecurityError.NoAuthority => LogonStatus.NoLogonServers,
        SecurityError.TimeSkew => LogonStatus.TimeDifferenceAtDc,
        _ when exception.Status == SspiError.UnsupportedStatus => LogonStatus.NotSupported,
        _ => LogonStatus.LogonFailure,
    });

    /// <summary>The refusal of a server.</summary>
    internal static SecurityContextException ToException(uint code)
    {
        // The released versions of sspi-rs put the end of an SSPI status into an NTSTATUS.
        const uint sspi = 0x8009_0000;
        const uint sspiOfRust = 0xC007_0000;
        if ((code & 0xFFFF_0000) is sspi or sspiOfRust)
        {
            var status = sspi | (code & 0xFFFF);
            return Refuse(SspiError.OfStatus(status), null, code, status);
        }

        var name = Enum.GetName((LogonStatus)code);
        var error = (LogonStatus)code switch
        {
            LogonStatus.NoLogonServers => SecurityError.NoAuthority,
            LogonStatus.TimeDifferenceAtDc => SecurityError.TimeSkew,
            LogonStatus.NotSupported => SecurityError.Other,
            _ => name is null ? SecurityError.Other : SecurityError.LogonDenied,
        };
        return Refuse(error, name, code, code);
    }

    private static SecurityContextException Refuse(SecurityError error, string? name, uint code, uint status) => new(
        error,
        string.Create(
            CultureInfo.InvariantCulture,
            $"the server refused the logon: {(name is null ? "" : name + ", ")}0x{code:X8}"),
        status);
}
