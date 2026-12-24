using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Accounts;

/// <summary>How a password was changed.</summary>
public enum PasswordChange
{
    /// <summary>With <c>SamrUnicodeChangePasswordUser4</c>.</summary>
    Aes,

    /// <summary>With <c>SamrUnicodeChangePasswordUser2</c>, which is for older servers.</summary>
    Rc4,
}

/// <summary>Why a password was not changed.</summary>
public enum PasswordChangeRefusal
{
    /// <summary>
    /// The old password is wrong, or there is no such user: the server does not tell which. It counts as a failed login.
    /// </summary>
    WrongPassword,

    /// <summary>The new password is shorter than the server allows.</summary>
    TooShort,

    /// <summary>The new password is one of the last ones.</summary>
    InHistory,

    /// <summary>The last change was too short a time ago.</summary>
    TooRecent,

    /// <summary>
    /// The new password is against the rules of the server, which does not tell more. Windows answers this for a password
    /// that is too simple, for one of the last ones and for a change too soon after the last one.
    /// </summary>
    Restricted,

    /// <summary>The new password has characters that it may not have.</summary>
    IllFormed,

    /// <summary>The account is locked out after too many wrong passwords.</summary>
    LockedOut,

    /// <summary>The account is disabled.</summary>
    Disabled,

    /// <summary>The user may not change the password.</summary>
    NotAllowed,

    /// <summary>The server does not have the call with AES, and the older one was not allowed.</summary>
    OlderServer,

    /// <summary>
    /// The server does not have the call with AES, and the connection is not encrypted. The older call was not sent.
    /// </summary>
    NotEncrypted,
}

/// <summary>A password was not changed.</summary>
public sealed class PasswordChangeException : RpcException
{
    internal PasswordChangeException(
        PasswordChangeRefusal refusal, RpcError error, uint status, int? minimumLength = null)
        : base(error, MessageOf(refusal, minimumLength), status)
    {
        Refusal = refusal;
        MinimumLength = minimumLength;
    }

    public PasswordChangeRefusal Refusal { get; }

    /// <summary>
    /// How many characters a password has at least, for <see cref="PasswordChangeRefusal.TooShort"/>, if the server told it.
    /// </summary>
    public int? MinimumLength { get; }

    /// <summary>Null when the status is of something else.</summary>
    internal static PasswordChangeRefusal? RefusalOf(uint status) => status switch
    {
        SamStatus.WrongPassword => PasswordChangeRefusal.WrongPassword,
        SamStatus.PasswordTooShort => PasswordChangeRefusal.TooShort,
        SamStatus.PasswordInHistory => PasswordChangeRefusal.InHistory,
        SamStatus.PasswordTooRecent => PasswordChangeRefusal.TooRecent,
        SamStatus.PasswordRestriction => PasswordChangeRefusal.Restricted,
        SamStatus.IllFormedPassword => PasswordChangeRefusal.IllFormed,
        SamStatus.AccountLockedOut => PasswordChangeRefusal.LockedOut,
        SamStatus.AccountDisabled => PasswordChangeRefusal.Disabled,
        SamStatus.AccountRestriction => PasswordChangeRefusal.NotAllowed,
        _ => null,
    };

    private static string MessageOf(PasswordChangeRefusal refusal, int? minimumLength) => refusal switch
    {
        PasswordChangeRefusal.WrongPassword => "the old password is wrong, or there is no such user",
        PasswordChangeRefusal.TooShort when minimumLength is { } minimum =>
            $"the new password has less than {minimum} characters",
        PasswordChangeRefusal.TooShort => "the new password is too short",
        PasswordChangeRefusal.InHistory => "the new password is one of the last ones",
        PasswordChangeRefusal.TooRecent => "the password was changed too short a time ago",
        PasswordChangeRefusal.Restricted =>
            "the server refuses the new password: too simple, one of the last ones, or too soon after the last change",
        PasswordChangeRefusal.IllFormed => "the new password has characters that it may not have",
        PasswordChangeRefusal.LockedOut => "the account is locked out",
        PasswordChangeRefusal.Disabled => "the account is disabled",
        PasswordChangeRefusal.NotAllowed => "the user may not change the password",
        PasswordChangeRefusal.OlderServer => "the server is too old to change a password with AES",
        _ => "the server is too old to change a password with AES, and the connection is not encrypted",
    };
}

/// <summary><c>USER_DOMAIN_PASSWORD_INFORMATION</c>: what a server asks of a password.</summary>
public sealed class PasswordRules
{
    internal static readonly NdrType<PasswordRules> Ndr = Struct<PasswordRules>()
        .Field(U16, r => r.MinimumLength, (r, v) => r.MinimumLength = v)
        .Field(U32, r => (uint)r.Properties, (r, v) => r.Properties = (PasswordProperties)v);

    /// <summary>In characters.</summary>
    public ushort MinimumLength { get; set; }

    public PasswordProperties Properties { get; set; }
}
