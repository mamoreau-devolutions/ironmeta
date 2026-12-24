namespace Devolutions.IronMsrpc.Interfaces.Accounts;

/// <summary>What a handle to the server allows (MS-SAMR 2.2.1.3).</summary>
[Flags]
public enum SamServerAccess : uint
{
    None = 0,
    Connect = 0x0001,
    EnumerateDomains = 0x0010,
    LookupDomain = 0x0020,
}

/// <summary>What a handle to a domain allows (MS-SAMR 2.2.1.4).</summary>
[Flags]
public enum DomainAccess : uint
{
    None = 0,
    ReadPasswordParameters = 0x0001,
    ReadOtherParameters = 0x0004,
    CreateUser = 0x0010,
    CreateGroup = 0x0020,
    CreateAlias = 0x0040,
    GetAliasMembership = 0x0080,
    ListAccounts = 0x0100,
    Lookup = 0x0200,
}

/// <summary>What a handle to a user allows (MS-SAMR 2.2.1.7).</summary>
[Flags]
public enum UserAccess : uint
{
    None = 0,
    ReadGeneral = 0x0001,
    ReadPreferences = 0x0002,
    WritePreferences = 0x0004,
    ReadLogon = 0x0008,
    ReadAccount = 0x0010,
    WriteAccount = 0x0020,
    ForcePasswordChange = 0x0080,
    ListGroups = 0x0100,
    Delete = 0x0001_0000,
}

/// <summary>What a handle to a group allows (MS-SAMR 2.2.1.5).</summary>
[Flags]
public enum GroupAccess : uint
{
    None = 0,
    ReadInformation = 0x0001,
    AddMember = 0x0004,
    RemoveMember = 0x0008,
    ListMembers = 0x0010,
    Delete = 0x0001_0000,
}

/// <summary>What a handle to an alias allows (MS-SAMR 2.2.1.6).</summary>
[Flags]
public enum AliasAccess : uint
{
    None = 0,
    AddMember = 0x0001,
    RemoveMember = 0x0002,
    ListMembers = 0x0004,
    ReadInformation = 0x0008,
    WriteAccount = 0x0010,
    Delete = 0x0001_0000,
}

/// <summary>The bits of a user account in SAM (MS-SAMR 2.2.1.12). LDAP has other values for them.</summary>
[Flags]
public enum UserAccountControl : uint
{
    None = 0,
    AccountDisabled = 0x0000_0001,
    HomeDirectoryRequired = 0x0000_0002,
    PasswordNotRequired = 0x0000_0004,
    TempDuplicateAccount = 0x0000_0008,

    /// <summary>The account of a user, not of a computer.</summary>
    NormalAccount = 0x0000_0010,
    MnsLogonAccount = 0x0000_0020,
    InterdomainTrustAccount = 0x0000_0040,

    /// <summary>The account of a member computer.</summary>
    WorkstationTrustAccount = 0x0000_0080,

    /// <summary>The account of a domain controller.</summary>
    ServerTrustAccount = 0x0000_0100,
    DoNotExpirePassword = 0x0000_0200,
    AccountAutoLocked = 0x0000_0400,
    EncryptedTextPasswordAllowed = 0x0000_0800,
    SmartcardRequired = 0x0000_1000,
    TrustedForDelegation = 0x0000_2000,
    NotDelegated = 0x0000_4000,
    UseDesKeyOnly = 0x0000_8000,
    DoNotRequirePreauthentication = 0x0001_0000,
    PasswordExpired = 0x0002_0000,
    TrustedToAuthenticateForDelegation = 0x0004_0000,
}

/// <summary>The attributes of a group membership (<c>SE_GROUP_*</c>).</summary>
[Flags]
public enum GroupAttributes : uint
{
    None = 0,
    Mandatory = 1,
    EnabledByDefault = 2,
    Enabled = 4,
}

/// <summary>The password policy of a domain (MS-SAMR 2.2.3.5).</summary>
[Flags]
public enum PasswordProperties : uint
{
    None = 0,
    Complex = 0x01,
    NoAnonymousChange = 0x02,
    NoClearChange = 0x04,
    LockoutAdministrators = 0x08,
    StoreClearText = 0x10,
    RefusePasswordChange = 0x20,
}

/// <summary><c>SID_NAME_USE</c>: what a name or a RID names.</summary>
public enum SidNameUse : uint
{
    User = 1,
    Group,
    Domain,
    Alias,
    WellKnownGroup,
    DeletedAccount,
    Invalid,

    /// <summary>Nothing: it was not found.</summary>
    Unknown,
    Computer,
    Label,
}

/// <summary>
/// Well-known RIDs: of accounts and groups of an account domain, then of aliases of the domain <c>Builtin</c>
/// (S-1-5-32).
/// </summary>
public static class WellKnownRid
{
    public const uint Administrator = 500;
    public const uint DomainAdministrators = 512;

    /// <summary>The primary group of every user.</summary>
    public const uint DomainUsers = 513;
    public const uint DomainComputers = 515;
    public const uint DomainControllers = 516;
    public const uint Administrators = 544;
    public const uint Users = 545;
    public const uint Guests = 546;
    public const uint RemoteDesktopUsers = 555;
    public const uint RemoteManagementUsers = 580;
}

/// <summary>The NTSTATUS values that the operations commonly return.</summary>
public static class SamStatus
{
    /// <summary>More entries follow from the enumeration context.</summary>
    public const uint MoreEntries = 0x0000_0105;

    /// <summary>Some names or RIDs were not found.</summary>
    public const uint SomeNotMapped = 0x0000_0107;

    /// <summary>Nothing follows the last account that was read.</summary>
    public const uint NoMoreEntries = 0x8000_001A;
    public const uint AccessDenied = 0xC000_0022;
    public const uint UserExists = 0xC000_0063;

    /// <summary>The old password is another one, or there is no such user.</summary>
    public const uint WrongPassword = 0xC000_006A;

    /// <summary>The new password has characters that it may not have.</summary>
    public const uint IllFormedPassword = 0xC000_006B;

    /// <summary>
    /// The policy refuses the new password: its length, its characters, one of the last ones, or too soon.
    /// </summary>
    public const uint PasswordRestriction = 0xC000_006C;

    /// <summary>The user may not change the password.</summary>
    public const uint AccountRestriction = 0xC000_006E;
    public const uint AccountDisabled = 0xC000_0072;

    /// <summary>None of the names or RIDs were found.</summary>
    public const uint NoneMapped = 0xC000_0073;
    public const uint NoSuchDomain = 0xC000_00DF;
    public const uint AccountLockedOut = 0xC000_0234;
    public const uint PasswordTooShort = 0xC000_025A;
    public const uint PasswordTooRecent = 0xC000_025B;
    public const uint PasswordInHistory = 0xC000_025C;
}
