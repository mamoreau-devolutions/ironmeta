using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Accounts;

/// <summary>An entry of an enumeration: <c>SAMPR_RID_ENUMERATION</c>.</summary>
public sealed record SamEntry
{
    internal static readonly NdrType<SamEntry> Ndr = Struct<SamEntry>()
        .Field(U32, e => e.Rid, (e, v) => e.Rid = v)
        .Field(UnicodeString, e => e.Name, (e, v) => e.Name = v ?? "");

    /// <summary>The RID of the account; 0 for a domain.</summary>
    public uint Rid { get; set; }

    public string Name { get; set; } = "";
}

/// <summary>What a lookup found for a name or a RID.</summary>
/// <param name="Rid">The RID; 0 if the name was not found.</param>
/// <param name="Name">The name; empty if the RID was not found.</param>
/// <param name="Use">What it is: <see cref="SidNameUse.Unknown"/> if it was not found.</param>
public sealed record SamLookup(uint Rid, string Name, SidNameUse Use);

/// <summary><c>GROUP_MEMBERSHIP</c>: a group of a user, or a member of a group, in the same domain.</summary>
public sealed record GroupMembership
{
    internal static readonly NdrType<GroupMembership> Ndr = Struct<GroupMembership>()
        .Field(U32, m => m.Rid, (m, v) => m.Rid = v)
        .Field(U32, m => (uint)m.Attributes, (m, v) => m.Attributes = (GroupAttributes)v);

    public uint Rid { get; set; }

    public GroupAttributes Attributes { get; set; }
}

/// <summary><c>SAMPR_GET_MEMBERS_BUFFER</c>: the RIDs of the members of a group, and their attributes.</summary>
public sealed record GroupMembers
{
    internal static readonly NdrType<GroupMembers> Ndr = Struct<GroupMembers>()
        .Field(U32, m => (uint)(m.Rids?.Length ?? 0), (_, _) => { })
        .Field(Unique(Conformant(U32)), m => m.Rids, (m, v) => m.Rids = v)
        .Field(Unique(Conformant(U32)), m => m.Attributes, (m, v) => m.Attributes = v);

    public uint[]? Rids { get; set; }

    public uint[]? Attributes { get; set; }
}

/// <summary><c>SAMPR_LOGON_HOURS</c>: when a user may log on.</summary>
public sealed record LogonHours
{
    /// <summary>The room that the structure gives to the bits, in bytes.</summary>
    private const int MaxLength = 1260;

    internal static readonly NdrType<LogonHours> Ndr = Struct<LogonHours>()
        .Field(U16, h => h.UnitsPerWeek, (h, v) => h.UnitsPerWeek = v)
        .Field(
            Unique(Map(
                ConformantVarying(U8), (byte[] v) => new ConformantVaryingArray<byte>(v, MaxLength), v => v.Items)),
            h => h.Hours,
            (h, v) => h.Hours = v);

    /// <summary>How many parts the week is divided in: 168 for hours.</summary>
    public ushort UnitsPerWeek { get; set; }

    /// <summary>
    /// A bit for each part from Sunday at 0:00 UTC, the lowest of a byte first; null without a limit.
    /// </summary>
    public byte[]? Hours { get; set; }
}

/// <summary>
/// <c>SAMPR_USER_ALL_INFORMATION</c>: a user account. What the caller may not read is empty; <see cref="WhichFields"/>
/// says what is set. The times are in UTC, and null for 0 and for "never".
/// </summary>
public sealed record UserInformation
{
    // An RPC_SHORT_BLOB is marshaled as an RPC_UNICODE_STRING. Servers never send the password hashes; they and the
    // private data are internal, to show up neither to callers nor in the text of the record.
    internal static readonly NdrType<UserInformation> Ndr = Struct<UserInformation>()
        .Field(SamNdr.OldFileTime, u => u.LastLogon, (u, v) => u.LastLogon = v)
        .Field(SamNdr.OldFileTime, u => u.LastLogoff, (u, v) => u.LastLogoff = v)
        .Field(SamNdr.OldFileTime, u => u.PasswordLastSet, (u, v) => u.PasswordLastSet = v)
        .Field(SamNdr.OldFileTime, u => u.AccountExpires, (u, v) => u.AccountExpires = v)
        .Field(SamNdr.OldFileTime, u => u.PasswordCanChange, (u, v) => u.PasswordCanChange = v)
        .Field(SamNdr.OldFileTime, u => u.PasswordMustChange, (u, v) => u.PasswordMustChange = v)
        .Field(UnicodeString, u => u.UserName, (u, v) => u.UserName = v)
        .Field(UnicodeString, u => u.FullName, (u, v) => u.FullName = v)
        .Field(UnicodeString, u => u.HomeDirectory, (u, v) => u.HomeDirectory = v)
        .Field(UnicodeString, u => u.HomeDirectoryDrive, (u, v) => u.HomeDirectoryDrive = v)
        .Field(UnicodeString, u => u.ScriptPath, (u, v) => u.ScriptPath = v)
        .Field(UnicodeString, u => u.ProfilePath, (u, v) => u.ProfilePath = v)
        .Field(UnicodeString, u => u.Description, (u, v) => u.Description = v)
        .Field(UnicodeString, u => u.Workstations, (u, v) => u.Workstations = v)
        .Field(UnicodeString, u => u.UserComment, (u, v) => u.UserComment = v)
        .Field(UnicodeString, u => u.Parameters, (u, v) => u.Parameters = v)
        .Field(UnicodeString, u => u.LmHash, (u, v) => u.LmHash = v)
        .Field(UnicodeString, u => u.NtHash, (u, v) => u.NtHash = v)
        .Field(UnicodeString, u => u.PrivateData, (u, v) => u.PrivateData = v)
        .Field(SamNdr.CountedOrNull(ConformantBytes), u => u.SecurityDescriptor, (u, v) => u.SecurityDescriptor = v)
        .Field(U32, u => u.Rid, (u, v) => u.Rid = v)
        .Field(U32, u => u.PrimaryGroupRid, (u, v) => u.PrimaryGroupRid = v)
        .Field(U32, u => (uint)u.AccountControl, (u, v) => u.AccountControl = (UserAccountControl)v)
        .Field(U32, u => u.WhichFields, (u, v) => u.WhichFields = v)
        .Field(LogonHours.Ndr, u => u.LogonHours, (u, v) => u.LogonHours = v)
        .Field(U16, u => u.BadPasswordCount, (u, v) => u.BadPasswordCount = v)
        .Field(U16, u => u.LogonCount, (u, v) => u.LogonCount = v)
        .Field(U16, u => u.CountryCode, (u, v) => u.CountryCode = v)
        .Field(U16, u => u.CodePage, (u, v) => u.CodePage = v)
        .Field(Bool, u => u.IsLmPasswordPresent, (u, v) => u.IsLmPasswordPresent = v)
        .Field(Bool, u => u.IsNtPasswordPresent, (u, v) => u.IsNtPasswordPresent = v)
        .Field(Bool, u => u.IsPasswordExpired, (u, v) => u.IsPasswordExpired = v)
        .Field(Bool, u => u.IsPrivateDataSensitive, (u, v) => u.IsPrivateDataSensitive = v);

    /// <summary>On this server only: domain controllers do not share it.</summary>
    public DateTime? LastLogon { get; set; }

    public DateTime? LastLogoff { get; set; }

    /// <summary>Null when the user must change the password at the next logon, too.</summary>
    public DateTime? PasswordLastSet { get; set; }

    public DateTime? AccountExpires { get; set; }

    public DateTime? PasswordCanChange { get; set; }

    public DateTime? PasswordMustChange { get; set; }

    public string? UserName { get; set; }

    public string? FullName { get; set; }

    public string? HomeDirectory { get; set; }

    public string? HomeDirectoryDrive { get; set; }

    public string? ScriptPath { get; set; }

    public string? ProfilePath { get; set; }

    /// <summary><c>AdminComment</c>.</summary>
    public string? Description { get; set; }

    /// <summary>The computers that the user may log on to, separated by commas; empty for all.</summary>
    public string? Workstations { get; set; }

    public string? UserComment { get; set; }

    /// <summary>
    /// <c>Parameters</c>: data of other services, such as Terminal Services, that is not always text.
    /// </summary>
    public string? Parameters { get; set; }

    public byte[]? SecurityDescriptor { get; set; }

    public uint Rid { get; set; }

    public uint PrimaryGroupRid { get; set; }

    public UserAccountControl AccountControl { get; set; }

    /// <summary>The <c>USER_ALL_*</c> bits (MS-SAMR 2.2.1.8) of what the server returned.</summary>
    public uint WhichFields { get; set; }

    public LogonHours LogonHours { get; set; } = new();

    public ushort BadPasswordCount { get; set; }

    public ushort LogonCount { get; set; }

    public ushort CountryCode { get; set; }

    public ushort CodePage { get; set; }

    /// <summary>A server does not return it, nor the next three (MS-SAMR 3.1.5.5.5).</summary>
    public bool IsLmPasswordPresent { get; set; }

    public bool IsNtPasswordPresent { get; set; }

    public bool IsPasswordExpired { get; set; }

    public bool IsPrivateDataSensitive { get; set; }

    internal string? LmHash { get; set; }

    internal string? NtHash { get; set; }

    internal string? PrivateData { get; set; }
}

/// <summary><c>DOMAIN_PASSWORD_INFORMATION</c>: the password policy of a domain.</summary>
public sealed record DomainPasswordPolicy
{
    internal static readonly NdrType<DomainPasswordPolicy> Ndr = Struct<DomainPasswordPolicy>()
        .Field(U16, p => p.MinimumLength, (p, v) => p.MinimumLength = v)
        .Field(U16, p => p.HistoryLength, (p, v) => p.HistoryLength = v)
        .Field(U32, p => (uint)p.Properties, (p, v) => p.Properties = (PasswordProperties)v)
        .Field(SamNdr.OldDuration, p => p.MaximumAge, (p, v) => p.MaximumAge = v)
        .Field(SamNdr.OldDuration, p => p.MinimumAge, (p, v) => p.MinimumAge = v);

    public ushort MinimumLength { get; set; }

    /// <summary>How many previous passwords may not be used again.</summary>
    public ushort HistoryLength { get; set; }

    public PasswordProperties Properties { get; set; }

    /// <summary>Null when passwords never expire.</summary>
    public TimeSpan? MaximumAge { get; set; }

    public TimeSpan? MinimumAge { get; set; }
}

/// <summary><c>SAMPR_DOMAIN_LOCKOUT_INFORMATION</c>: the lockout policy of a domain.</summary>
public sealed record DomainLockoutPolicy
{
    internal static readonly NdrType<DomainLockoutPolicy> Ndr = Struct<DomainLockoutPolicy>()
        .Field(SamNdr.Duration, p => p.Duration, (p, v) => p.Duration = v)
        .Field(SamNdr.Duration, p => p.ObservationWindow, (p, v) => p.ObservationWindow = v)
        .Field(U16, p => p.Threshold, (p, v) => p.Threshold = v);

    /// <summary>Null when an account stays locked until an administrator unlocks it.</summary>
    public TimeSpan? Duration { get; set; }

    /// <summary>After how long without one the count of bad passwords starts again.</summary>
    public TimeSpan? ObservationWindow { get; set; }

    /// <summary>The number of bad passwords that locks an account; 0 for none.</summary>
    public ushort Threshold { get; set; }
}

/// <summary><c>SAMPR_DOMAIN_GENERAL_INFORMATION</c>.</summary>
public sealed record DomainInformation
{
    internal static readonly NdrType<DomainInformation> Ndr = Struct<DomainInformation>()
        .Field(SamNdr.OldDuration, d => d.ForceLogoff, (d, v) => d.ForceLogoff = v)
        .Field(UnicodeString, d => d.OemInformation, (d, v) => d.OemInformation = v)
        .Field(UnicodeString, d => d.DomainName, (d, v) => d.DomainName = v)
        .Field(UnicodeString, d => d.ReplicaSourceNodeName, (d, v) => d.ReplicaSourceNodeName = v)
        .Field(SamNdr.OldLargeInteger, d => d.ModifiedCount, (d, v) => d.ModifiedCount = v)
        .Field(U32, d => d.ServerState, (d, v) => d.ServerState = v)
        .Field(U32, d => d.ServerRole, (d, v) => d.ServerRole = v)
        .Field(Bool, d => d.IsUasCompatibilityRequired, (d, v) => d.IsUasCompatibilityRequired = v)
        .Field(U32, d => d.UserCount, (d, v) => d.UserCount = v)
        .Field(U32, d => d.GroupCount, (d, v) => d.GroupCount = v)
        .Field(U32, d => d.AliasCount, (d, v) => d.AliasCount = v);

    /// <summary>How long after the allowed hours a user is logged off; null for never.</summary>
    public TimeSpan? ForceLogoff { get; set; }

    public string? OemInformation { get; set; }

    /// <summary>The NetBIOS name.</summary>
    public string? DomainName { get; set; }

    public string? ReplicaSourceNodeName { get; set; }

    public long ModifiedCount { get; set; }

    /// <summary>1 if the server is enabled, 2 if it is disabled.</summary>
    public uint ServerState { get; set; }

    /// <summary>2 for a backup domain controller, 3 for the primary one.</summary>
    public uint ServerRole { get; set; }

    public bool IsUasCompatibilityRequired { get; set; }

    public uint UserCount { get; set; }

    public uint GroupCount { get; set; }

    public uint AliasCount { get; set; }
}

/// <summary><c>SAMPR_GROUP_GENERAL_INFORMATION</c>.</summary>
public sealed record GroupInformation
{
    internal static readonly NdrType<GroupInformation> Ndr = Struct<GroupInformation>()
        .Field(UnicodeString, g => g.Name, (g, v) => g.Name = v)
        .Field(U32, g => (uint)g.Attributes, (g, v) => g.Attributes = (GroupAttributes)v)
        .Field(U32, g => g.MemberCount, (g, v) => g.MemberCount = v)
        .Field(UnicodeString, g => g.Description, (g, v) => g.Description = v);

    public string? Name { get; set; }

    public GroupAttributes Attributes { get; set; }

    public uint MemberCount { get; set; }

    /// <summary><c>AdminComment</c>.</summary>
    public string? Description { get; set; }
}

/// <summary><c>SAMPR_ALIAS_GENERAL_INFORMATION</c>.</summary>
public sealed record AliasInformation
{
    internal static readonly NdrType<AliasInformation> Ndr = Struct<AliasInformation>()
        .Field(UnicodeString, a => a.Name, (a, v) => a.Name = v)
        .Field(U32, a => a.MemberCount, (a, v) => a.MemberCount = v)
        .Field(UnicodeString, a => a.Description, (a, v) => a.Description = v);

    public string? Name { get; set; }

    public uint MemberCount { get; set; }

    /// <summary><c>AdminComment</c>.</summary>
    public string? Description { get; set; }
}

/// <summary><c>SAMPR_USER_INFO_BUFFER</c>: the arms that are read or written here.</summary>
public abstract record UserInfoBuffer
{
    internal static readonly NdrUnion<UserInfoBuffer> Ndr = Union<UserInfoBuffer>(NdrDiscriminant.Enum)
        .Arm<FullName, string?>(8, UnicodeString, i => i.Value, v => new FullName(v))
        .Arm<AdminComment, string?>(13, UnicodeString, i => i.Value, v => new AdminComment(v))
        .Arm<Control, uint>(16, U32, i => (uint)i.Value, v => new Control((UserAccountControl)v))
        .Arm<All, UserInformation>(AllClass, UserInformation.Ndr, i => i.Value, v => new All(v))
        .Arm<Password, UserPassword>(31, UserPassword.Ndr, i => i.Value, v => new Password(v));

    /// <summary><c>UserAllInformation</c>.</summary>
    internal const ushort AllClass = 21;

    private UserInfoBuffer()
    {
    }

    public sealed record FullName(string? Value) : UserInfoBuffer;

    public sealed record AdminComment(string? Value) : UserInfoBuffer;

    public sealed record Control(UserAccountControl Value) : UserInfoBuffer;

    public sealed record All(UserInformation Value) : UserInfoBuffer;

    /// <summary><c>UserInternal7Information</c>.</summary>
    public sealed record Password(UserPassword Value) : UserInfoBuffer;
}

/// <summary><c>SAMPR_DOMAIN_INFO_BUFFER</c>: the arms that are read here.</summary>
public abstract record DomainInfoBuffer
{
    internal const ushort PasswordClass = 1;
    internal const ushort GeneralClass = 2;
    internal const ushort LockoutClass = 12;

    internal static readonly NdrUnion<DomainInfoBuffer> Ndr = Union<DomainInfoBuffer>(NdrDiscriminant.Enum)
        .Arm<Password, DomainPasswordPolicy>(
            PasswordClass, DomainPasswordPolicy.Ndr, i => i.Value, v => new Password(v))
        .Arm<General, DomainInformation>(GeneralClass, DomainInformation.Ndr, i => i.Value, v => new General(v))
        .Arm<Lockout, DomainLockoutPolicy>(LockoutClass, DomainLockoutPolicy.Ndr, i => i.Value, v => new Lockout(v));

    private DomainInfoBuffer()
    {
    }

    public sealed record Password(DomainPasswordPolicy Value) : DomainInfoBuffer;

    public sealed record General(DomainInformation Value) : DomainInfoBuffer;

    public sealed record Lockout(DomainLockoutPolicy Value) : DomainInfoBuffer;
}

/// <summary><c>SAMPR_GROUP_INFO_BUFFER</c>: the arm that is read here.</summary>
public abstract record GroupInfoBuffer
{
    internal const ushort GeneralClass = 1;

    internal static readonly NdrUnion<GroupInfoBuffer> Ndr = Union<GroupInfoBuffer>(NdrDiscriminant.Enum)
        .Arm<General, GroupInformation>(GeneralClass, GroupInformation.Ndr, i => i.Value, v => new General(v));

    private GroupInfoBuffer()
    {
    }

    public sealed record General(GroupInformation Value) : GroupInfoBuffer;
}

/// <summary><c>SAMPR_ALIAS_INFO_BUFFER</c>.</summary>
public abstract record AliasInfoBuffer
{
    internal const ushort GeneralClass = 1;

    internal static readonly NdrUnion<AliasInfoBuffer> Ndr = Union<AliasInfoBuffer>(NdrDiscriminant.Enum)
        .Arm<General, AliasInformation>(GeneralClass, AliasInformation.Ndr, i => i.Value, v => new General(v))
        .Arm<AliasName, string?>(2, UnicodeString, i => i.Value, v => new AliasName(v))
        .Arm<AdminComment, string?>(3, UnicodeString, i => i.Value, v => new AdminComment(v));

    private AliasInfoBuffer()
    {
    }

    public sealed record General(AliasInformation Value) : AliasInfoBuffer;

    public sealed record AliasName(string? Value) : AliasInfoBuffer;

    public sealed record AdminComment(string? Value) : AliasInfoBuffer;
}

/// <summary>The building blocks of these types.</summary>
internal static class SamNdr
{
    /// <summary><c>OLD_LARGE_INTEGER</c>: a 64-bit integer in two halves, so aligned to 4 bytes.</summary>
    public static readonly NdrType<long> OldLargeInteger = Map(
        Fixed(U32, 2),
        (long v) => [(uint)v, (uint)(v >> 32)],
        v => (long)v[1] << 32 | v[0]);

    /// <summary>A <c>FILETIME</c> in an <c>OLD_LARGE_INTEGER</c>: null for 0 and what is no date ("never").</summary>
    public static readonly NdrType<DateTime?> OldFileTime = Map(
        OldLargeInteger, (DateTime? v) => v?.ToFileTimeUtc() ?? 0, WindowsTypes.ToFileTime);

    /// <summary>A delta time, a negative number of 100 ns: null for the lowest one, "never".</summary>
    public static readonly NdrType<TimeSpan?> OldDuration = Map<TimeSpan?, long>(OldLargeInteger, FromSpan, ToSpan);

    /// <summary>A delta time in a <c>LARGE_INTEGER</c>.</summary>
    public static readonly NdrType<TimeSpan?> Duration = Map<TimeSpan?, long>(I64, FromSpan, ToSpan);

    /// <summary>
    /// The structure <c>{ unsigned long Count; [size_is(Count)] T* Elements; }</c>. A null pointer decodes to an empty
    /// array.
    /// </summary>
    public static NdrType<T[]> Counted<T>(NdrType<T> element) =>
        Map(CountedOrNull(Conformant(element)), (T[] v) => v, v => v ?? []);

    /// <summary>The same around a conformant array, or a null pointer.</summary>
    public static NdrType<TArray?> CountedOrNull<TArray>(NdrType<TArray> array)
        where TArray : class => Map(
        Struct<Holder<TArray>>()
            .Field(U32, h => (uint)(h.Items is Array items ? items.Length : 0), (_, _) => { })
            .Field(Unique(array), h => h.Items, (h, v) => h.Items = v),
        (TArray? v) => new Holder<TArray> { Items = v },
        h => h.Items);

    private static long FromSpan(TimeSpan? value) => value is { } span ? -span.Ticks : long.MinValue;

    private static TimeSpan? ToSpan(long value) => value == long.MinValue ? null : new TimeSpan(-value);

    private sealed class Holder<TArray>
        where TArray : class
    {
        public TArray? Items { get; set; }
    }
}
