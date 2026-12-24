using System.Collections.Frozen;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Accounts;

/// <summary>
/// The operations of <c>samr</c>, the security account manager (MS-SAMR 3.1.5), on the named pipe <see cref="Pipe"/>
/// and, on a domain controller, over TCP. The statuses are NTSTATUS values.
/// </summary>
public static class SecurityAccountManager
{
    public const string Pipe = "samr";

    /// <summary>The most names or RIDs that one lookup takes.</summary>
    public const int MaxLookup = 1000;

    public static readonly SyntaxId Interface = new("12345778-1234-abcd-ef00-0123456789ac", 1, 0);

    /// <summary>
    /// The operations that only read, for the policy of a gateway: the connects, opens and <c>SamrCloseHandle</c>, the
    /// enumerations, lookups, queries and membership reads, the display information, the password policy reads,
    /// <c>SamrRidToSid</c>, <c>SamrValidateComputerAccountReuseAttempt</c> and
    /// <c>SamrAccountIsDelegatedManagedServiceAccount</c>. Without what writes, every password change, and
    /// <c>SamrValidatePassword</c>, which would let a client test passwords against the policy.
    /// </summary>
    public static readonly IReadOnlySet<ushort> ReadOnlyOpnums = new ushort[]
    {
        0, // SamrConnect
        1, // SamrCloseHandle
        3, // SamrQuerySecurityObject
        5, // SamrLookupDomainInSamServer
        6, // SamrEnumerateDomainsInSamServer
        7, // SamrOpenDomain
        8, // SamrQueryInformationDomain
        11, // SamrEnumerateGroupsInDomain
        13, // SamrEnumerateUsersInDomain
        15, // SamrEnumerateAliasesInDomain
        16, // SamrGetAliasMembership
        17, // SamrLookupNamesInDomain
        18, // SamrLookupIdsInDomain
        19, // SamrOpenGroup
        20, // SamrQueryInformationGroup
        25, // SamrGetMembersInGroup
        27, // SamrOpenAlias
        28, // SamrQueryInformationAlias
        33, // SamrGetMembersInAlias
        34, // SamrOpenUser
        36, // SamrQueryInformationUser
        39, // SamrGetGroupsForUser
        40, // SamrQueryDisplayInformation
        41, // SamrGetDisplayEnumerationIndex
        44, // SamrGetUserDomainPasswordInformation
        46, // SamrQueryInformationDomain2
        47, // SamrQueryInformationUser2
        48, // SamrQueryDisplayInformation2
        49, // SamrGetDisplayEnumerationIndex2
        51, // SamrQueryDisplayInformation3
        56, // SamrGetDomainPasswordInformation
        57, // SamrConnect2
        62, // SamrConnect4
        64, // SamrConnect5
        65, // SamrRidToSid
        74, // SamrValidateComputerAccountReuseAttempt
        77, // SamrAccountIsDelegatedManagedServiceAccount
    }.ToFrozenSet();

    /// <summary><c>SamrConnect</c>. The server name is a pointer to one character, which servers ignore.</summary>
    public static readonly RpcOperation<
        (ushort? ServerName, uint DesiredAccess), (ContextHandle Server, uint Status)> Connect =
        new(Interface, 0, "SamrConnect", Parameters(UniqueValue(U16), U32), HandleResponse);

    public static readonly RpcOperation<ContextHandle, (ContextHandle Handle, uint Status)> CloseHandle =
        new(Interface, 1, "SamrCloseHandle", HandleRequest, HandleResponse);

    public static readonly RpcOperation<
        (ContextHandle Server, string? Name), (RpcSid? Sid, uint Status)> LookupDomainInSamServer =
        new(
            Interface,
            5,
            "SamrLookupDomainInSamServer",
            Parameters(ContextHandle.Ndr, UnicodeString),
            Parameters(Unique(RpcSid.Ndr), U32));

    public static readonly RpcOperation<
        (ContextHandle Server, uint Context, uint PreferredLength),
        (uint Context, SamEntry[]? Entries, uint Count, uint Status)> EnumerateDomainsInSamServer =
        new(Interface, 6, "SamrEnumerateDomainsInSamServer", EnumerationRequest, EnumerationResponse);

    public static readonly RpcOperation<
        (ContextHandle Server, uint DesiredAccess, RpcSid Domain), (ContextHandle Domain, uint Status)> OpenDomain =
        new(Interface, 7, "SamrOpenDomain", Parameters(ContextHandle.Ndr, U32, RpcSid.Ndr), HandleResponse);

    public static readonly RpcOperation<
        (ContextHandle Domain, string? Name, uint DesiredAccess),
        (ContextHandle Group, uint Rid, uint Status)> CreateGroupInDomain =
        new(
            Interface,
            10,
            "SamrCreateGroupInDomain",
            Parameters(ContextHandle.Ndr, UnicodeString, U32),
            Parameters(ContextHandle.Ndr, U32, U32));

    public static readonly RpcOperation<
        (ContextHandle Domain, uint Context, uint PreferredLength),
        (uint Context, SamEntry[]? Entries, uint Count, uint Status)> EnumerateGroupsInDomain =
        new(Interface, 11, "SamrEnumerateGroupsInDomain", EnumerationRequest, EnumerationResponse);

    public static readonly RpcOperation<
        (ContextHandle Domain, uint Context, uint AccountControl, uint PreferredLength),
        (uint Context, SamEntry[]? Entries, uint Count, uint Status)> EnumerateUsersInDomain =
        new(
            Interface,
            13,
            "SamrEnumerateUsersInDomain",
            Parameters(ContextHandle.Ndr, U32, U32, U32),
            EnumerationResponse);

    public static readonly RpcOperation<
        (ContextHandle Domain, string? Name, uint DesiredAccess),
        (ContextHandle Alias, uint Rid, uint Status)> CreateAliasInDomain =
        new(
            Interface,
            14,
            "SamrCreateAliasInDomain",
            Parameters(ContextHandle.Ndr, UnicodeString, U32),
            Parameters(ContextHandle.Ndr, U32, U32));

    public static readonly RpcOperation<
        (ContextHandle Domain, uint Context, uint PreferredLength),
        (uint Context, SamEntry[]? Entries, uint Count, uint Status)> EnumerateAliasesInDomain =
        new(Interface, 15, "SamrEnumerateAliasesInDomain", EnumerationRequest, EnumerationResponse);

    public static readonly RpcOperation<
        (ContextHandle Domain, RpcSid?[] Sids), (uint[] Rids, uint Status)> GetAliasMembership =
        new(
            Interface,
            16,
            "SamrGetAliasMembership",
            Parameters(ContextHandle.Ndr, SamNdr.Counted(Unique(RpcSid.Ndr))),
            Parameters(SamNdr.Counted(U32), U32));

    /// <summary>
    /// <c>SamrLookupNamesInDomain</c>. The array has room for <see cref="MaxLookup"/> names, however many it holds.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Domain, uint Count, ConformantVaryingArray<string?> Names),
        (uint[] Rids, uint[] Uses, uint Status)> LookupNamesInDomain =
        new(
            Interface,
            17,
            "SamrLookupNamesInDomain",
            Parameters(ContextHandle.Ndr, U32, ConformantVarying(UnicodeString)),
            Parameters(SamNdr.Counted(U32), SamNdr.Counted(U32), U32));

    /// <summary>
    /// <c>SamrLookupIdsInDomain</c>. The array has room for <see cref="MaxLookup"/> RIDs, however many it holds.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Domain, uint Count, ConformantVaryingArray<uint> Rids),
        (string?[] Names, uint[] Uses, uint Status)> LookupIdsInDomain =
        new(
            Interface,
            18,
            "SamrLookupIdsInDomain",
            Parameters(ContextHandle.Ndr, U32, ConformantVarying(U32)),
            Parameters(SamNdr.Counted(UnicodeString), SamNdr.Counted(U32), U32));

    public static readonly RpcOperation<
        (ContextHandle Domain, uint DesiredAccess, uint Rid), (ContextHandle Group, uint Status)> OpenGroup =
        new(Interface, 19, "SamrOpenGroup", OpenRequest, HandleResponse);

    public static readonly RpcOperation<
        (ContextHandle Group, ushort Class), (GroupInfoBuffer? Buffer, uint Status)> QueryInformationGroup =
        new(Interface, 20, "SamrQueryInformationGroup", QueryRequest, Parameters(Unique(GroupInfoBuffer.Ndr), U32));

    public static readonly RpcOperation<(ContextHandle Group, uint Rid, uint Attributes), uint> AddMemberToGroup =
        new(Interface, 22, "SamrAddMemberToGroup", Parameters(ContextHandle.Ndr, U32, U32), Parameters(U32));

    public static readonly RpcOperation<ContextHandle, (ContextHandle Group, uint Status)> DeleteGroup =
        new(Interface, 23, "SamrDeleteGroup", HandleRequest, HandleResponse);

    public static readonly RpcOperation<(ContextHandle Group, uint Rid), uint> RemoveMemberFromGroup =
        new(Interface, 24, "SamrRemoveMemberFromGroup", Parameters(ContextHandle.Ndr, U32), Parameters(U32));

    public static readonly RpcOperation<ContextHandle, (GroupMembers? Members, uint Status)> GetMembersInGroup =
        new(Interface, 25, "SamrGetMembersInGroup", HandleRequest, Parameters(Unique(GroupMembers.Ndr), U32));

    public static readonly RpcOperation<
        (ContextHandle Domain, uint DesiredAccess, uint Rid), (ContextHandle Alias, uint Status)> OpenAlias =
        new(Interface, 27, "SamrOpenAlias", OpenRequest, HandleResponse);

    public static readonly RpcOperation<
        (ContextHandle Alias, ushort Class), (AliasInfoBuffer? Buffer, uint Status)> QueryInformationAlias =
        new(Interface, 28, "SamrQueryInformationAlias", QueryRequest, Parameters(Unique(AliasInfoBuffer.Ndr), U32));

    /// <summary><c>SamrSetInformationAlias</c>. The class is the discriminant of the buffer.</summary>
    public static readonly RpcOperation<
        (ContextHandle Alias, ushort Class, AliasInfoBuffer Buffer), uint> SetInformationAlias =
        new(
            Interface,
            29,
            "SamrSetInformationAlias",
            Parameters(ContextHandle.Ndr, Enum16, AliasInfoBuffer.Ndr),
            Parameters(U32));

    public static readonly RpcOperation<ContextHandle, (ContextHandle Alias, uint Status)> DeleteAlias =
        new(Interface, 30, "SamrDeleteAlias", HandleRequest, HandleResponse);

    public static readonly RpcOperation<(ContextHandle Alias, RpcSid Member), uint> AddMemberToAlias =
        new(Interface, 31, "SamrAddMemberToAlias", Parameters(ContextHandle.Ndr, RpcSid.Ndr), Parameters(U32));

    public static readonly RpcOperation<(ContextHandle Alias, RpcSid Member), uint> RemoveMemberFromAlias =
        new(Interface, 32, "SamrRemoveMemberFromAlias", Parameters(ContextHandle.Ndr, RpcSid.Ndr), Parameters(U32));

    public static readonly RpcOperation<ContextHandle, (RpcSid?[] Members, uint Status)> GetMembersInAlias =
        new(
            Interface,
            33,
            "SamrGetMembersInAlias",
            HandleRequest,
            Parameters(SamNdr.Counted(Unique(RpcSid.Ndr)), U32));

    public static readonly RpcOperation<
        (ContextHandle Domain, uint DesiredAccess, uint Rid), (ContextHandle User, uint Status)> OpenUser =
        new(Interface, 34, "SamrOpenUser", OpenRequest, HandleResponse);

    public static readonly RpcOperation<ContextHandle, (ContextHandle User, uint Status)> DeleteUser =
        new(Interface, 35, "SamrDeleteUser", HandleRequest, HandleResponse);

    public static readonly RpcOperation<ContextHandle, (GroupMembership[]? Groups, uint Status)> GetGroupsForUser =
        new(
            Interface,
            39,
            "SamrGetGroupsForUser",
            HandleRequest,
            Parameters(Unique(SamNdr.Counted(GroupMembership.Ndr)), U32));

    public static readonly RpcOperation<
        (ContextHandle Domain, ushort Class), (DomainInfoBuffer? Buffer, uint Status)> QueryInformationDomain2 =
        new(
            Interface, 46, "SamrQueryInformationDomain2", QueryRequest, Parameters(Unique(DomainInfoBuffer.Ndr), U32));

    public static readonly RpcOperation<
        (ContextHandle User, ushort Class), (UserInfoBuffer? Buffer, uint Status)> QueryInformationUser2 =
        new(Interface, 47, "SamrQueryInformationUser2", QueryRequest, Parameters(Unique(UserInfoBuffer.Ndr), U32));

    public static readonly RpcOperation<
        (ContextHandle Domain, string? Name, uint AccountType, uint DesiredAccess),
        (ContextHandle User, uint GrantedAccess, uint Rid, uint Status)> CreateUser2InDomain =
        new(
            Interface,
            50,
            "SamrCreateUser2InDomain",
            Parameters(ContextHandle.Ndr, UnicodeString, U32, U32),
            Parameters(ContextHandle.Ndr, U32, U32, U32));

    /// <summary>
    /// <c>SamrQueryDisplayInformation3</c>: accounts in the order of their names, after the one with that index. The
    /// server estimates both totals, which are in bytes. The status is <see cref="SamStatus.MoreEntries"/> when others
    /// follow.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Domain, ushort Class, uint Index, uint EntryCount, uint PreferredLength),
        (uint TotalAvailable, uint TotalReturned, DisplayInfoBuffer Buffer, uint Status)> QueryDisplayInformation3 =
        new(
            Interface,
            51,
            "SamrQueryDisplayInformation3",
            Parameters(ContextHandle.Ndr, Enum16, U32, U32, U32),
            Parameters(U32, U32, DisplayInfoBuffer.Ndr, U32));

    /// <summary><c>SamrSetInformationUser2</c>. The class is the discriminant of the buffer.</summary>
    public static readonly RpcOperation<
        (ContextHandle User, ushort Class, UserInfoBuffer Buffer), uint> SetInformationUser2 =
        new(
            Interface,
            58,
            "SamrSetInformationUser2",
            Parameters(ContextHandle.Ndr, Enum16, UserInfoBuffer.Ndr),
            Parameters(U32));

    /// <summary>
    /// <c>SamrUnicodeChangePasswordUser4</c>: a new password, encrypted under the old one. The server ignores the name of
    /// the server.
    /// </summary>
    public static readonly RpcOperation<
        (string? Server, string? User, EncryptedPassword Password), uint> ChangePasswordUser4 =
        new(
            Interface,
            73,
            "SamrUnicodeChangePasswordUser4",
            Parameters(LsaNdr.UnicodeStringPointer, UnicodeString, EncryptedPassword.Ndr),
            Parameters(U32));

    /// <summary>
    /// <c>SamrUnicodeChangePasswordUser2</c>: the same with RC4 and DES, for older servers. The passwords are those of a
    /// <see cref="LegacyEncryptedPassword"/>; the last three parameters are for a LAN Manager hash.
    /// </summary>
    public static readonly RpcOperation<
        (string? Server, string? User, byte[]? NewPassword, byte[]? OldHash, byte HasLm, byte[]? LmPassword,
        byte[]? LmHash), uint> ChangePasswordUser2 =
        new(
            Interface,
            55,
            "SamrUnicodeChangePasswordUser2",
            Parameters(
                LsaNdr.UnicodeStringPointer,
                UnicodeString,
                Unique(FixedBytes(LegacyEncryptedPassword.PasswordSize)),
                Unique(FixedBytes(LegacyEncryptedPassword.HashSize)),
                U8,
                Unique(FixedBytes(LegacyEncryptedPassword.PasswordSize)),
                Unique(FixedBytes(LegacyEncryptedPassword.HashSize))),
            Parameters(U32));

    /// <summary><c>SamrGetDomainPasswordInformation</c>, which needs no handle.</summary>
    public static readonly RpcOperation<string?, (PasswordRules Rules, uint Status)> GetPasswordRules =
        new(
            Interface,
            56,
            "SamrGetDomainPasswordInformation",
            Parameters(LsaNdr.UnicodeStringPointer),
            Parameters(PasswordRules.Ndr, U32));

    private static NdrParameters<ContextHandle> HandleRequest => Parameters(ContextHandle.Ndr);

    private static NdrParameters<(ContextHandle Handle, uint Status)> HandleResponse =>
        Parameters(ContextHandle.Ndr, U32);

    private static NdrParameters<(ContextHandle Domain, uint DesiredAccess, uint Rid)> OpenRequest =>
        Parameters(ContextHandle.Ndr, U32, U32);

    private static NdrParameters<(ContextHandle Handle, ushort Class)> QueryRequest =>
        Parameters(ContextHandle.Ndr, Enum16);

    private static NdrParameters<(ContextHandle Handle, uint Context, uint PreferredLength)> EnumerationRequest =>
        Parameters(ContextHandle.Ndr, U32, U32);

    private static NdrParameters<(uint Context, SamEntry[]? Entries, uint Count, uint Status)> EnumerationResponse =>
        Parameters(U32, Unique(SamNdr.Counted(SamEntry.Ndr)), U32, U32);
}
