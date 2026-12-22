namespace Devolutions.IronMsrpc.Interfaces.SecurityPolicy;

/// <summary>What a handle to the policy allows (MS-LSAD 2.2.1.1.2).</summary>
[Flags]
public enum PolicyAccess : uint
{
    None = 0,
    ViewLocalInformation = 0x0001,
    CreateAccount = 0x0010,
    LookupNames = 0x0800,
}

/// <summary>What a handle to an account object allows (MS-LSAD 2.2.1.1.3).</summary>
[Flags]
public enum LsaAccountAccess : uint
{
    None = 0,
    View = 0x0001,
    AdjustPrivileges = 0x0002,
    AdjustSystemAccess = 0x0008,
    Delete = 0x0001_0000,
}

/// <summary>The logon rights of an account object, <c>POLICY_MODE_*</c> (MS-LSAD 2.2.1.2).</summary>
[Flags]
public enum SystemAccess : uint
{
    None = 0,
    Interactive = 0x0001,
    Network = 0x0002,
    Batch = 0x0004,
    Service = 0x0010,
    DenyInteractive = 0x0040,
    DenyNetwork = 0x0080,
    DenyBatch = 0x0100,
    DenyService = 0x0200,
    RemoteInteractive = 0x0400,
    DenyRemoteInteractive = 0x0800,
}

/// <summary><c>LSAP_LOOKUP_LEVEL</c>: where a server looks for names and SIDs (MS-LSAT 2.2.16).</summary>
public enum LookupLevel : ushort
{
    /// <summary>
    /// What any server knows: its own accounts, the built-in and well-known ones, and those of the domains it trusts.
    /// </summary>
    Workstation = 1,

    /// <summary>For a domain controller: also the forest, through the global catalog.</summary>
    GlobalCatalog = 4,
}

/// <summary>Who trusts whom (<c>TrustDirection</c>, MS-LSAD 2.2.7.9).</summary>
[Flags]
public enum TrustDirection : uint
{
    Disabled = 0,

    /// <summary>The other domain trusts this one.</summary>
    Inbound = 1,

    /// <summary>This domain trusts the other one.</summary>
    Outbound = 2,
    Bidirectional = Inbound | Outbound,
}

/// <summary>The NTSTATUS values that the operations commonly return.</summary>
public static class LsaStatus
{
    /// <summary>More entries follow from the enumeration context.</summary>
    public const uint MoreEntries = 0x0000_0105;

    /// <summary>Some names or SIDs were not translated.</summary>
    public const uint SomeNotMapped = 0x0000_0107;

    /// <summary>An enumeration is complete, or no account holds a right.</summary>
    public const uint NoMoreEntries = 0x8000_001A;
    public const uint InvalidHandle = 0xC000_0008;
    public const uint InvalidParameter = 0xC000_000D;
    public const uint AccessDenied = 0xC000_0022;

    /// <summary>There is no account object for the SID: it was given nothing.</summary>
    public const uint ObjectNameNotFound = 0xC000_0034;
    public const uint ObjectNameCollision = 0xC000_0035;

    /// <summary>The server does not know the privilege or the right.</summary>
    public const uint NoSuchPrivilege = 0xC000_0060;

    /// <summary>None of the names or SIDs were translated.</summary>
    public const uint NoneMapped = 0xC000_0073;
}
