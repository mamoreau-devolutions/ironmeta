using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.SecurityPolicy;

/// <summary>
/// The operations of <c>lsarpc</c>, the local security authority: names and SIDs (MS-LSAT 3.1.4), and the policy with
/// its rights and trusts (MS-LSAD 3.1.4). It is on the named pipe <see cref="Pipe"/>. The statuses are NTSTATUS values
/// (<see cref="LsaStatus"/>).
/// </summary>
public static class LocalSecurityAuthority
{
    public const string Pipe = "lsarpc";

    /// <summary>The most names that one lookup takes. One of SIDs takes 20480.</summary>
    public const int MaxLookup = 1000;

    /// <summary><c>LSA_CLIENT_REVISION_2</c>: the client knows DNS names and forests.</summary>
    public const uint ClientRevision = 2;

    public static readonly SyntaxId Interface = new("12345778-1234-abcd-ef00-0123456789ab", 0, 0);

    /// <summary><c>LsarClose</c>.</summary>
    public static readonly RpcOperation<ContextHandle, (ContextHandle Handle, uint Status)> Close =
        new(Interface, 0, "LsarClose", HandleRequest, HandleResponse);

    /// <summary><c>LsarQueryInformationPolicy</c>, for the classes of <see cref="PolicyInformation"/>.</summary>
    public static readonly RpcOperation<
        (ContextHandle Policy, ushort Class), (PolicyInformation? Information, uint Status)> QueryInformationPolicy =
        new(
            Interface,
            7,
            "LsarQueryInformationPolicy",
            Parameters(ContextHandle.Ndr, Enum16),
            Parameters(Unique(PolicyInformation.Ndr), U32));

    public static readonly RpcOperation<
        (ContextHandle Policy, RpcSid Sid, uint DesiredAccess), (ContextHandle Account, uint Status)> CreateAccount =
        new(Interface, 10, "LsarCreateAccount", AccountRequest, HandleResponse);

    public static readonly RpcOperation<
        (ContextHandle Policy, uint Context, uint PreferredLength),
        (uint Context, RpcSid?[] Entries, uint Status)> EnumerateAccounts =
        new(
            Interface,
            11,
            "LsarEnumerateAccounts",
            EnumerationRequest,
            Parameters(U32, SamNdr.Counted(Unique(RpcSid.Ndr)), U32));

    /// <summary><c>LsarLookupNames</c>, which gives RIDs.</summary>
    public static readonly RpcOperation<
        (ContextHandle Policy, uint Count, string?[] Names, TranslatedRid[]? Sids, ushort Level, uint MappedCount),
        (ReferencedDomains? Domains, TranslatedRid[]? Sids, uint MappedCount, uint Status)> LookupNames =
        new(
            Interface,
            14,
            "LsarLookupNames",
            Parameters(ContextHandle.Ndr, U32, Conformant(UnicodeString), Rids, Enum16, U32),
            Parameters(Unique(ReferencedDomains.Ndr), Rids, U32, U32));

    public static readonly RpcOperation<
        (ContextHandle Policy, RpcSid?[] Sids, TranslatedName[]? Names, ushort Level, uint MappedCount),
        (ReferencedDomains? Domains, TranslatedName[]? Names, uint MappedCount, uint Status)> LookupSids =
        new(
            Interface,
            15,
            "LsarLookupSids",
            Parameters(ContextHandle.Ndr, SamNdr.Counted(Unique(RpcSid.Ndr)), Names, Enum16, U32),
            Parameters(Unique(ReferencedDomains.Ndr), Names, U32, U32));

    public static readonly RpcOperation<
        (ContextHandle Policy, RpcSid Sid, uint DesiredAccess), (ContextHandle Account, uint Status)> OpenAccount =
        new(Interface, 17, "LsarOpenAccount", AccountRequest, HandleResponse);

    public static readonly RpcOperation<
        ContextHandle, (PrivilegeSet? Privileges, uint Status)> EnumeratePrivilegesAccount =
        new(
            Interface,
            18,
            "LsarEnumeratePrivilegesAccount",
            HandleRequest,
            Parameters(Unique(PrivilegeSet.Ndr), U32));

    public static readonly RpcOperation<ContextHandle, (uint SystemAccess, uint Status)> GetSystemAccessAccount =
        new(Interface, 23, "LsarGetSystemAccessAccount", HandleRequest, Parameters(U32, U32));

    public static readonly RpcOperation<(ContextHandle Account, uint SystemAccess), uint> SetSystemAccessAccount =
        new(Interface, 24, "LsarSetSystemAccessAccount", Parameters(ContextHandle.Ndr, U32), Parameters(U32));

    public static readonly RpcOperation<
        (ContextHandle Policy, string? Name), (Luid Value, uint Status)> LookupPrivilegeValue =
        new(
            Interface,
            31,
            "LsarLookupPrivilegeValue",
            Parameters(ContextHandle.Ndr, UnicodeString),
            Parameters(Luid.Ndr, U32));

    public static readonly RpcOperation<
        (ContextHandle Policy, Luid Value), (string? Name, uint Status)> LookupPrivilegeName =
        new(
            Interface,
            32,
            "LsarLookupPrivilegeName",
            Parameters(ContextHandle.Ndr, Luid.Ndr),
            Parameters(LsaNdr.UnicodeStringPointer, U32));

    /// <summary><c>LsarDeleteObject</c>, which also closes the handle.</summary>
    public static readonly RpcOperation<ContextHandle, (ContextHandle Handle, uint Status)> DeleteObject =
        new(Interface, 34, "LsarDeleteObject", HandleRequest, HandleResponse);

    public static readonly RpcOperation<
        (ContextHandle Policy, string? Right), (RpcSid?[] Accounts, uint Status)> EnumerateAccountsWithUserRight =
        new(
            Interface,
            35,
            "LsarEnumerateAccountsWithUserRight",
            Parameters(ContextHandle.Ndr, LsaNdr.UnicodeStringPointer),
            Parameters(SamNdr.Counted(Unique(RpcSid.Ndr)), U32));

    public static readonly RpcOperation<
        (ContextHandle Policy, RpcSid Sid), (string?[] Rights, uint Status)> EnumerateAccountRights =
        new(
            Interface,
            36,
            "LsarEnumerateAccountRights",
            Parameters(ContextHandle.Ndr, RpcSid.Ndr),
            Parameters(SamNdr.Counted(UnicodeString), U32));

    public static readonly RpcOperation<(ContextHandle Policy, RpcSid Sid, string?[] Rights), uint> AddAccountRights =
        new(
            Interface,
            37,
            "LsarAddAccountRights",
            Parameters(ContextHandle.Ndr, RpcSid.Ndr, SamNdr.Counted(UnicodeString)),
            Parameters(U32));

    /// <summary>
    /// <c>LsarRemoveAccountRights</c>. With <c>All</c>, the rights are ignored and the account object is deleted.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Policy, RpcSid Sid, bool All, string?[] Rights), uint> RemoveAccountRights =
        new(
            Interface,
            38,
            "LsarRemoveAccountRights",
            Parameters(ContextHandle.Ndr, RpcSid.Ndr, Bool, SamNdr.Counted(UnicodeString)),
            Parameters(U32));

    /// <summary><c>LsarOpenPolicy2</c>. Servers ignore the name and the attributes.</summary>
    public static readonly RpcOperation<
        (string? SystemName, ObjectAttributes Attributes, uint DesiredAccess),
        (ContextHandle Policy, uint Status)> OpenPolicy2 =
        new(
            Interface,
            44,
            "LsarOpenPolicy2",
            Parameters(Unique(WideString), ObjectAttributes.Ndr, U32),
            HandleResponse);

    /// <summary>
    /// <c>LsarGetUserName</c>. The names of the request are null. The domain is returned to those who give a pointer
    /// for it.
    /// </summary>
    public static readonly RpcOperation<
        (string? SystemName, string? UserName, NamePointer? DomainName),
        (string? UserName, NamePointer? DomainName, uint Status)> GetUserName =
        new(
            Interface,
            45,
            "LsarGetUserName",
            Parameters(Unique(WideString), LsaNdr.UnicodeStringPointer, Unique(NamePointer.Ndr)),
            Parameters(LsaNdr.UnicodeStringPointer, Unique(NamePointer.Ndr), U32));

    public static readonly RpcOperation<
        (ContextHandle Policy, uint Context, uint PreferredLength),
        (uint Context, TrustedDomain[] Entries, uint Status)> EnumerateTrustedDomainsEx =
        new(
            Interface,
            50,
            "LsarEnumerateTrustedDomainsEx",
            EnumerationRequest,
            Parameters(U32, SamNdr.Counted(TrustedDomain.Ndr), U32));

    public static readonly RpcOperation<
        (ContextHandle Policy, RpcSid?[] Sids, TranslatedName[]? Names, ushort Level, uint MappedCount, uint Options,
            uint ClientRevision),
        (ReferencedDomains? Domains, TranslatedName[]? Names, uint MappedCount, uint Status)> LookupSids2 =
        new(
            Interface,
            57,
            "LsarLookupSids2",
            Parameters(ContextHandle.Ndr, SamNdr.Counted(Unique(RpcSid.Ndr)), NamesEx, Enum16, U32, U32, U32),
            Parameters(Unique(ReferencedDomains.Ndr), NamesEx, U32, U32));

    /// <summary><c>LsarLookupNames3</c>, which gives whole SIDs.</summary>
    public static readonly RpcOperation<
        (ContextHandle Policy, uint Count, string?[] Names, TranslatedSid[]? Sids, ushort Level, uint MappedCount,
            uint Options, uint ClientRevision),
        (ReferencedDomains? Domains, TranslatedSid[]? Sids, uint MappedCount, uint Status)> LookupNames3 =
        new(
            Interface,
            68,
            "LsarLookupNames3",
            Parameters(ContextHandle.Ndr, U32, Conformant(UnicodeString), Sids, Enum16, U32, U32, U32),
            Parameters(Unique(ReferencedDomains.Ndr), Sids, U32, U32));

    private static NdrType<TranslatedRid[]?> Rids => SamNdr.CountedOrNull(Conformant(TranslatedRid.Ndr));

    private static NdrType<TranslatedSid[]?> Sids => SamNdr.CountedOrNull(Conformant(TranslatedSid.Ndr));

    private static NdrType<TranslatedName[]?> Names => SamNdr.CountedOrNull(Conformant(TranslatedName.Ndr));

    private static NdrType<TranslatedName[]?> NamesEx => SamNdr.CountedOrNull(Conformant(TranslatedName.NdrEx));

    private static NdrParameters<ContextHandle> HandleRequest => Parameters(ContextHandle.Ndr);

    private static NdrParameters<(ContextHandle Handle, uint Status)> HandleResponse =>
        Parameters(ContextHandle.Ndr, U32);

    private static NdrParameters<(ContextHandle Policy, RpcSid Sid, uint DesiredAccess)> AccountRequest =>
        Parameters(ContextHandle.Ndr, RpcSid.Ndr, U32);

    private static NdrParameters<(ContextHandle Policy, uint Context, uint PreferredLength)> EnumerationRequest =>
        Parameters(ContextHandle.Ndr, U32, U32);
}
