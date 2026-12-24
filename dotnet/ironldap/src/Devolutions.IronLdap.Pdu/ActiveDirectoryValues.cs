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
        ReadOnlySpan<char> rest = value;
        if (Digits(ref rest, 4) is not (>= 1 and var year)
            || Digits(ref rest, 2) is not (>= 1 and <= 12 and var month)
            || Digits(ref rest, 2) is not (>= 1 and var day)
            || day > DateTime.DaysInMonth(year, month)
            || Digits(ref rest, 2) is not (< 24 and var hour))
        {
            return null;
        }

        // The fraction is one of the smallest unit written.
        var ticks = new DateTime(year, month, day, hour, 0, 0, DateTimeKind.Utc).Ticks;
        var unit = TimeSpan.TicksPerHour;
        if (rest is [>= '0' and <= '9', ..])
        {
            if (Digits(ref rest, 2) is not (< 60 and var minute))
            {
                return null;
            }

            ticks += minute * TimeSpan.TicksPerMinute;
            unit = TimeSpan.TicksPerMinute;
            if (rest is [>= '0' and <= '9', ..])
            {
                // 60 is a leap second.
                if (Digits(ref rest, 2) is not (<= 60 and var second))
                {
                    return null;
                }

                ticks += second * TimeSpan.TicksPerSecond;
                unit = TimeSpan.TicksPerSecond;
            }
        }

        if (rest is ['.' or ',', ..])
        {
            rest = rest[1..];
            var length = rest.IndexOfAnyExceptInRange('0', '9');
            if (length <= 0)
            {
                return null;
            }

            // Further digits change nothing.
            var numerator = Int128.Zero;
            var denominator = Int128.One;
            foreach (var digit in rest[..Math.Min(length, 12)])
            {
                numerator = (numerator * 10) + (digit - '0');
                denominator *= 10;
            }

            ticks += (long)(numerator * unit / denominator);
            rest = rest[length..];
        }

        if (Offset(rest) is not { } offset)
        {
            return null;
        }

        ticks -= offset * TimeSpan.TicksPerMinute;
        return ticks >= 0 && ticks <= DateTime.MaxValue.Ticks ? new DateTimeOffset(ticks, TimeSpan.Zero) : null;

        // In minutes.
        static int? Offset(ReadOnlySpan<char> zone)
        {
            if (zone is "Z")
            {
                return 0;
            }

            if (zone is not ['+' or '-', _, _] and not ['+' or '-', _, _, _, _])
            {
                return null;
            }

            var sign = zone[0] == '-' ? -1 : 1;
            zone = zone[1..];
            var hours = Digits(ref zone, 2);
            var minutes = zone.IsEmpty ? 0 : Digits(ref zone, 2);
            return hours < 24 && minutes < 60 ? sign * ((hours * 60) + minutes) : null;
        }

        static int? Digits(ref ReadOnlySpan<char> text, int count)
        {
            if (text.Length < count || text[..count].ContainsAnyExceptInRange('0', '9'))
            {
                return null;
            }

            var number = int.Parse(text[..count], NumberStyles.None, CultureInfo.InvariantCulture);
            text = text[count..];
            return number;
        }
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

    /// <summary>
    /// Why Active Directory refused a bind, from its diagnostic message, <c>80090308: LdapErr: …, data 52e, …</c>: a Win32
    /// error. Null when it does not say.
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item>0x525: no such account, and 0x52e: a wrong password, or an unknown name too, as the server does not tell them
    /// apart for every bind. Show the user the same text for both.</item>
    /// <item>0x530 and 0x531: not at this hour, or not from this computer; 0x569: this kind of logon is not granted.</item>
    /// <item>0x532 and 0x773: the password is right and has expired, or must be changed before the first logon.</item>
    /// <item>0x533: the account is disabled; 0x701: it has expired; 0x775: it is locked, for some time or by too many
    /// attempts.</item>
    /// </list>
    /// </remarks>
    public static uint? LogonError(string diagnosticMessage)
    {
        ArgumentNullException.ThrowIfNull(diagnosticMessage);
        const string Data = ", data ";
        var start = diagnosticMessage.IndexOf(Data, StringComparison.Ordinal) + Data.Length;
        var end = start < Data.Length ? -1 : diagnosticMessage.IndexOf(',', start);
        return end >= 0
            && uint.TryParse(
                diagnosticMessage.AsSpan(start..end),
                NumberStyles.AllowHexSpecifier,
                CultureInfo.InvariantCulture,
                out var error)
            && error != 0
                ? error
                : null;
    }

    internal static DateTimeOffset? FromFileTime(long ticks) =>
        ticks > 0 && ticks <= MaxFileTime
            ? DateTimeOffset.FromFileTime(ticks).ToUniversalTime()
            : null;
}
