using System.Globalization;

namespace Devolutions.IronLdap.Pdu;

/// <summary>The bits of <c>userAccountControl</c> (MS-ADTS 2.2.16) and of its computed companion.</summary>
[Flags]
public enum UserAccountControl
{
    None = 0,
    AccountDisabled = 0x2,
    HomeDirectoryRequired = 0x8,

    /// <summary>In <c>msDS-User-Account-Control-Computed</c> only: read <c>lockoutTime</c> elsewhere.</summary>
    Lockout = 0x10,
    PasswordNotRequired = 0x20,

    /// <summary>Reads as clear: a permission of the entry decides.</summary>
    PasswordCantChange = 0x40,
    EncryptedTextPasswordAllowed = 0x80,
    NormalAccount = 0x200,
    InterdomainTrustAccount = 0x800,
    WorkstationTrustAccount = 0x1000,
    ServerTrustAccount = 0x2000,
    DontExpirePassword = 0x1_0000,
    SmartcardRequired = 0x4_0000,
    TrustedForDelegation = 0x8_0000,
    NotDelegated = 0x10_0000,
    UseDesKeyOnly = 0x20_0000,
    DontRequirePreauthentication = 0x40_0000,

    /// <summary>In <c>msDS-User-Account-Control-Computed</c> only.</summary>
    PasswordExpired = 0x80_0000,
    TrustedToAuthenticateForDelegation = 0x100_0000,
    PartialSecretsAccount = 0x400_0000,
}

public static partial class ActiveDirectory
{
    /// <summary>The last date that .NET has, on the last day of the year 9999.</summary>
    private const long MaxFileTime = 2_650_467_743_999_999_999;

    private const string GeneralizedTimeFormat = "yyyyMMddHHmmss'.0Z'";

    /// <summary>
    /// The date of a large integer attribute, such as <c>pwdLastSet</c>, <c>accountExpires</c> or
    /// <c>msLAPS-PasswordExpirationTime</c>. Null for the values that stand for no date, 0 and the largest, and for
    /// text that is no such integer.
    /// </summary>
    public static DateTimeOffset? ParseFileTime(string? value) =>
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var ticks)
            ? FromFileTime(ticks)
            : null;

    /// <summary>The value of a large integer attribute for a date.</summary>
    public static string FormatFileTime(DateTimeOffset time) =>
        time.ToFileTime().ToString(CultureInfo.InvariantCulture);

    /// <summary>
    /// The date of an attribute such as <c>whenChanged</c>, a generalized time (RFC 4517 section 3.3.13): with a
    /// fraction or not, in UTC or with an offset. Null when the text is no such date.
    /// </summary>
    public static DateTimeOffset? ParseGeneralizedTime(string? value)
    {
        string[] formats =
        [
            "yyyyMMddHHmmss'Z'", "yyyyMMddHHmmss.FFFFFFF'Z'", "yyyyMMddHHmmsszzz", "yyyyMMddHHmmss.FFFFFFFzzz",
            "yyyyMMddHHmm'Z'", "yyyyMMddHH'Z'",
        ];
        return DateTimeOffset.TryParseExact(
            value,
            formats,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal,
            out var time)
            ? time.ToUniversalTime()
            : null;
    }

    /// <summary>
    /// A date as Active Directory writes it, <c>20261222174500.0Z</c>, for filters on <c>whenChanged</c>.
    /// </summary>
    public static string FormatGeneralizedTime(DateTimeOffset time) =>
        time.UtcDateTime.ToString(GeneralizedTimeFormat, CultureInfo.InvariantCulture);

    /// <summary>
    /// The Win32 error at the start of a diagnostic message of Active Directory: 0x52d (a password against the policy)
    /// in <c>0000052D: Constraint violation - check_password_restrictions…</c>. Null when there is none.
    /// </summary>
    public static uint? Win32Error(string diagnosticMessage)
    {
        ArgumentNullException.ThrowIfNull(diagnosticMessage);
        return diagnosticMessage.Length > 8
            && diagnosticMessage[8] == ':'
            && uint.TryParse(
                diagnosticMessage.AsSpan(0, 8),
                NumberStyles.AllowHexSpecifier,
                CultureInfo.InvariantCulture,
                out var error)
                ? error
                : null;
    }

    internal static DateTimeOffset? FromFileTime(long ticks) =>
        ticks > 0 && ticks <= MaxFileTime
            ? DateTimeOffset.FromFileTime(ticks).ToUniversalTime()
            : null;
}
