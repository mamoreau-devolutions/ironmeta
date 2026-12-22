using System.Buffers.Binary;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DirectoryReplication;

/// <summary>What a client or a server is capable of (<c>DRS_EXTENSIONS_INT.dwFlags</c>, MS-DRSR 5.39).</summary>
[Flags]
public enum DirectoryCapabilities : uint
{
    None = 0,
    Base = 0x0000_0001,
    AsyncReplication = 0x0000_0002,
    RemoveApi = 0x0000_0004,
    MoveRequestV2 = 0x0000_0008,
    DeflateChanges = 0x0000_0010,

    /// <summary><c>IDL_DRSDomainControllerInfo</c> at level 1.</summary>
    DomainControllerInfoV1 = 0x0000_0020,
    AddEntry = 0x0000_0080,

    /// <summary><c>IDL_DRSDomainControllerInfo</c> at level 2.</summary>
    DomainControllerInfoV2 = 0x0000_0800,
    GetReplicationInfo = 0x0000_4000,
    StrongEncryption = 0x0000_8000,

    /// <summary><c>IDL_DRSDomainControllerInfo</c> at level 0xFFFFFFFF.</summary>
    DomainControllerInfoVFFFFFFFF = 0x0001_0000,
}

/// <summary>The form of a name (<c>DS_NAME_FORMAT</c>, MS-DRSR 4.1.4.1.3).</summary>
public enum DirectoryNameFormat : uint
{
    /// <summary>The server tries the other ones.</summary>
    Unknown = 0,

    /// <summary><c>CN=Name,CN=Users,DC=example,DC=com</c>.</summary>
    DistinguishedName = 1,

    /// <summary><c>DOMAIN\user</c>.</summary>
    AccountName = 2,
    DisplayName = 3,

    /// <summary>The GUID of the object, in braces.</summary>
    UniqueId = 6,

    /// <summary><c>example.com/Users/Name</c>.</summary>
    CanonicalName = 7,

    /// <summary><c>user@example.com</c>.</summary>
    UserPrincipalName = 8,

    /// <summary>As <see cref="CanonicalName"/>, with a line feed for the last slash.</summary>
    CanonicalNameEx = 9,

    /// <summary><c>ldap/dc1.example.com</c>.</summary>
    ServicePrincipalName = 10,

    /// <summary><c>S-1-5-...</c>, of the object or of its SID history.</summary>
    SidOrSidHistory = 11,
}

/// <summary>What happened to a name to translate (<c>DS_NAME_ERROR</c>, MS-DRSR 4.1.4.1.8).</summary>
public enum DirectoryNameStatus : uint
{
    Success = 0,

    /// <summary>The server failed to look it up.</summary>
    Resolving = 1,
    NotFound = 2,

    /// <summary>Several objects have that name.</summary>
    NotUnique = 3,

    /// <summary>The object has no name of the format asked for.</summary>
    NoMapping = 4,

    /// <summary>Only the domain was found.</summary>
    DomainOnly = 5,
    NoSyntacticalMapping = 6,

    /// <summary>The name is one of a trusted forest, which <see cref="TranslatedName.DomainName"/> tells.</summary>
    TrustReferral = 7,
}

/// <summary>
/// <c>DRS_EXTENSIONS</c>: the capabilities of a client or a server. A server may leave out the last ones.
/// </summary>
public sealed class DirectoryExtensions
{
    private const int SiteOffset = 4;
    private const int EpochOffset = 24;

    /// <summary>The size of the capabilities up to the epoch.</summary>
    private const int Size = 28;

    internal static readonly NdrType<DirectoryExtensions> Ndr = Struct<DirectoryExtensions>()
        .Field(Ranged(U32, 1, DirectoryReplicationService.MaxItems), e => (uint)e.Data.Length, (_, _) => { })
        .Field(ConformantBytes, e => e.Data, (e, v) => e.Data = v);

    public DirectoryExtensions()
    {
    }

    /// <summary>The extensions of a client, or of a server that has a site and an epoch.</summary>
    public DirectoryExtensions(
        DirectoryCapabilities capabilities,
        Guid siteObjectGuid = default,
        uint processId = 0,
        uint replicationEpoch = 0)
    {
        Data = new byte[Size];
        BinaryPrimitives.WriteUInt32LittleEndian(Data, (uint)capabilities);
        siteObjectGuid.TryWriteBytes(Data.AsSpan(SiteOffset));
        BinaryPrimitives.WriteUInt32LittleEndian(Data.AsSpan(SiteOffset + 16), processId);
        BinaryPrimitives.WriteUInt32LittleEndian(Data.AsSpan(EpochOffset), replicationEpoch);
    }

    /// <summary>The bytes of <c>DRS_EXTENSIONS_INT</c> that follow its size.</summary>
    public byte[] Data { get; set; } = [];

    public DirectoryCapabilities Capabilities => (DirectoryCapabilities)(ReadUInt32(0) ?? 0);

    /// <summary><c>SiteObjGuid</c>: the site of the server; null if it did not tell.</summary>
    public Guid? SiteObjectGuid =>
        Data.Length >= SiteOffset + 16 ? new Guid(Data.AsSpan(SiteOffset, 16)) : null;

    /// <summary><c>dwReplEpoch</c>; null if the server did not tell.</summary>
    public uint? ReplicationEpoch => ReadUInt32(EpochOffset);

    private uint? ReadUInt32(int offset) =>
        Data.Length >= offset + 4 ? BinaryPrimitives.ReadUInt32LittleEndian(Data.AsSpan(offset)) : null;
}

/// <summary><c>DRS_MSG_CRACKREQ</c>, version 1.</summary>
public sealed class CrackNamesRequest
{
    internal static readonly NdrType<CrackNamesRequest> Ndr = Union<CrackNamesRequest>(NdrDiscriminant.UInt32)
        .Arm(
            1,
            Struct<CrackNamesRequest>()
                .Field(U32, r => r.CodePage, (r, v) => r.CodePage = v)
                .Field(U32, r => r.LocaleId, (r, v) => r.LocaleId = v)
                .Field(U32, r => r.Flags, (r, v) => r.Flags = v)
                .Field(U32, r => (uint)r.Offered, (r, v) => r.Offered = (DirectoryNameFormat)v)
                .Field(U32, r => (uint)r.Desired, (r, v) => r.Desired = (DirectoryNameFormat)v)
                .Field(
                    Ranged(U32, 1, DirectoryReplicationService.MaxItems),
                    r => (uint)(r.Names?.Length ?? 0),
                    (_, _) => { })
                .Field(Unique(Conformant(Unique(WideString))), r => r.Names, (r, v) => r.Names = v),
            (CrackNamesRequest r) => r,
            r => r);

    /// <summary>Servers ignore it.</summary>
    public uint CodePage { get; set; }

    /// <summary>Servers ignore it.</summary>
    public uint LocaleId { get; set; }

    /// <summary>The <c>DS_NAME_FLAG_*</c> bits (MS-DRSR 4.1.4.1.2).</summary>
    public uint Flags { get; set; }

    /// <summary>The format of <see cref="Names"/>.</summary>
    public DirectoryNameFormat Offered { get; set; }

    /// <summary>The format to translate them to.</summary>
    public DirectoryNameFormat Desired { get; set; }

    /// <summary>From 1 to <see cref="DirectoryReplicationService.MaxItems"/> names.</summary>
    public string?[]? Names { get; set; }
}

/// <summary><c>DS_NAME_RESULT_ITEMW</c>: what became of a name to translate.</summary>
public sealed record TranslatedName
{
    internal static readonly NdrType<TranslatedName> Ndr = Struct<TranslatedName>()
        .Field(U32, n => (uint)n.Status, (n, v) => n.Status = (DirectoryNameStatus)v)
        .Field(Unique(WideString), n => n.DomainName, (n, v) => n.DomainName = v)
        .Field(Unique(WideString), n => n.Name, (n, v) => n.Name = v);

    public DirectoryNameStatus Status { get; set; }

    /// <summary>The DNS name of the domain of the object.</summary>
    public string? DomainName { get; set; }

    /// <summary>The name in the format asked for; null if there is none.</summary>
    public string? Name { get; set; }
}

/// <summary><c>DS_NAME_RESULTW</c>.</summary>
public sealed class CrackNamesResult
{
    internal static readonly NdrType<CrackNamesResult> Ndr = Struct<CrackNamesResult>()
        .Field(U32, r => (uint)(r.Items?.Length ?? 0), (_, _) => { })
        .Field(Unique(Conformant(TranslatedName.Ndr)), r => r.Items, (r, v) => r.Items = v);

    /// <summary>One for each name of the request, in the same order.</summary>
    public TranslatedName[]? Items { get; set; }
}

/// <summary><c>DRS_MSG_CRACKREPLY</c>, version 1.</summary>
public sealed class CrackNamesReply
{
    internal static readonly NdrType<CrackNamesReply> Ndr = Union<CrackNamesReply>(NdrDiscriminant.UInt32)
        .Arm(
            1,
            Struct<CrackNamesReply>().Field(Unique(CrackNamesResult.Ndr), r => r.Result, (r, v) => r.Result = v),
            (CrackNamesReply r) => r,
            r => r);

    /// <summary>Null when the call failed.</summary>
    public CrackNamesResult? Result { get; set; }
}

/// <summary><c>DRS_MSG_DCINFOREQ</c>, version 1.</summary>
public sealed class DomainControllerInfoRequest
{
    internal static readonly NdrType<DomainControllerInfoRequest> Ndr =
        Union<DomainControllerInfoRequest>(NdrDiscriminant.UInt32).Arm(
            1,
            Struct<DomainControllerInfoRequest>()
                .Field(Unique(WideString), r => r.DomainName, (r, v) => r.DomainName = v)
                .Field(U32, r => r.Level, (r, v) => r.Level = v),
            (DomainControllerInfoRequest r) => r,
            r => r);

    /// <summary>The DNS or NetBIOS name of the domain.</summary>
    public string? DomainName { get; set; }

    /// <summary>1 or 2, for the reply of the same version.</summary>
    public uint Level { get; set; }
}

/// <summary>A domain controller, its site and its roles (<c>DS_DOMAIN_CONTROLLER_INFO_2W</c>).</summary>
public sealed record DomainController
{
    /// <summary><c>DS_DOMAIN_CONTROLLER_INFO_1W</c>.</summary>
    internal static readonly NdrType<DomainController> Level1 = Struct<DomainController>()
        .Field(Unique(WideString), d => d.NetBiosName, (d, v) => d.NetBiosName = v)
        .Field(Unique(WideString), d => d.DnsHostName, (d, v) => d.DnsHostName = v)
        .Field(Unique(WideString), d => d.SiteName, (d, v) => d.SiteName = v)
        .Field(Unique(WideString), d => d.ComputerObjectName, (d, v) => d.ComputerObjectName = v)
        .Field(Unique(WideString), d => d.ServerObjectName, (d, v) => d.ServerObjectName = v)
        .Field(Bool32, d => d.IsPrimary, (d, v) => d.IsPrimary = v)
        .Field(Bool32, d => d.IsDirectoryEnabled, (d, v) => d.IsDirectoryEnabled = v);

    /// <summary><c>DS_DOMAIN_CONTROLLER_INFO_2W</c>.</summary>
    internal static readonly NdrType<DomainController> Level2 = Struct<DomainController>()
        .Field(Unique(WideString), d => d.NetBiosName, (d, v) => d.NetBiosName = v)
        .Field(Unique(WideString), d => d.DnsHostName, (d, v) => d.DnsHostName = v)
        .Field(Unique(WideString), d => d.SiteName, (d, v) => d.SiteName = v)
        .Field(Unique(WideString), d => d.SiteObjectName, (d, v) => d.SiteObjectName = v)
        .Field(Unique(WideString), d => d.ComputerObjectName, (d, v) => d.ComputerObjectName = v)
        .Field(Unique(WideString), d => d.ServerObjectName, (d, v) => d.ServerObjectName = v)
        .Field(Unique(WideString), d => d.SettingsObjectName, (d, v) => d.SettingsObjectName = v)
        .Field(Bool32, d => d.IsPrimary, (d, v) => d.IsPrimary = v)
        .Field(Bool32, d => d.IsDirectoryEnabled, (d, v) => d.IsDirectoryEnabled = v)
        .Field(Bool32, d => d.IsGlobalCatalog, (d, v) => d.IsGlobalCatalog = v)
        .Field(Uuid, d => d.SiteObjectGuid, (d, v) => d.SiteObjectGuid = v)
        .Field(Uuid, d => d.ComputerObjectGuid, (d, v) => d.ComputerObjectGuid = v)
        .Field(Uuid, d => d.ServerObjectGuid, (d, v) => d.ServerObjectGuid = v)
        .Field(Uuid, d => d.SettingsObjectGuid, (d, v) => d.SettingsObjectGuid = v);

    public string? NetBiosName { get; set; }

    public string? DnsHostName { get; set; }

    public string? SiteName { get; set; }

    /// <summary>The distinguished name of its site. Not at level 1.</summary>
    public string? SiteObjectName { get; set; }

    /// <summary>The distinguished name of its computer object.</summary>
    public string? ComputerObjectName { get; set; }

    /// <summary>The distinguished name of its server object, in its site.</summary>
    public string? ServerObjectName { get; set; }

    /// <summary>The distinguished name of its <c>nTDSDSA</c> object. Not at level 1.</summary>
    public string? SettingsObjectName { get; set; }

    /// <summary>Whether it is the PDC emulator.</summary>
    public bool IsPrimary { get; set; }

    public bool IsDirectoryEnabled { get; set; }

    /// <summary>Not at level 1.</summary>
    public bool IsGlobalCatalog { get; set; }

    /// <summary>Not at level 1, nor are the next ones.</summary>
    public Guid SiteObjectGuid { get; set; }

    public Guid ComputerObjectGuid { get; set; }

    public Guid ServerObjectGuid { get; set; }

    /// <summary>The GUID of its <c>nTDSDSA</c> object.</summary>
    public Guid SettingsObjectGuid { get; set; }
}

/// <summary><c>DRS_MSG_DCINFOREPLY</c>, of version 1 or 2.</summary>
public abstract class DomainControllerInfoReply
{
    internal static readonly NdrType<DomainControllerInfoReply> Ndr =
        Union<DomainControllerInfoReply>(NdrDiscriminant.UInt32)
            .Arm(1, Reply<DomainControllerInfoReplyV1>(DomainController.Level1), r => r, r => r)
            .Arm(2, Reply<DomainControllerInfoReplyV2>(DomainController.Level2), r => r, r => r);

    private protected DomainControllerInfoReply()
    {
    }

    public DomainController[]? Items { get; set; }

    private static NdrStruct<T> Reply<T>(NdrType<DomainController> item)
        where T : DomainControllerInfoReply, new() => Struct<T>()
        .Field(
            Ranged(U32, 0, DirectoryReplicationService.MaxItems), r => (uint)(r.Items?.Length ?? 0), (_, _) => { })
        .Field(Unique(Conformant(item)), r => r.Items, (r, v) => r.Items = v);
}

/// <summary><c>DRS_MSG_DCINFOREPLY_V1</c>.</summary>
public sealed class DomainControllerInfoReplyV1 : DomainControllerInfoReply;

/// <summary><c>DRS_MSG_DCINFOREPLY_V2</c>.</summary>
public sealed class DomainControllerInfoReplyV2 : DomainControllerInfoReply;
