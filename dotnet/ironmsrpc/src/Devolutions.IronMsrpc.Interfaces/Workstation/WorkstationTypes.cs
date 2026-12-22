using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Workstation;

/// <summary><c>NETSETUP_JOIN_STATUS</c>: what a machine is joined to.</summary>
public enum JoinStatus : ushort
{
    Unknown,
    Unjoined,
    Workgroup,
    Domain,
}

/// <summary><c>NET_COMPUTER_NAME_TYPE</c>: which names of a machine.</summary>
public enum ComputerNameType : ushort
{
    Primary,
    Alternate,
    All,
}

/// <summary>The Win32 errors that the operations commonly return.</summary>
public static class WorkstationStatus
{
    public const uint Success = 0;
    public const uint AccessDenied = 5;
    public const uint InvalidLevel = 124;

    /// <summary>More entries follow from the resume handle.</summary>
    public const uint MoreData = 234;
}

/// <summary><c>WKSTA_INFO_100</c>.</summary>
public sealed record WorkstationInformation
{
    internal static readonly NdrType<WorkstationInformation> Level100 = Struct<WorkstationInformation>()
        .Field(U32, i => i.PlatformId, (i, v) => i.PlatformId = v)
        .Field(Unique(WideString), i => i.ComputerName, (i, v) => i.ComputerName = v)
        .Field(Unique(WideString), i => i.DomainName, (i, v) => i.DomainName = v)
        .Field(U32, i => i.MajorVersion, (i, v) => i.MajorVersion = v)
        .Field(U32, i => i.MinorVersion, (i, v) => i.MinorVersion = v);

    /// <summary>500 for Windows NT and what came after.</summary>
    public uint PlatformId { get; set; }

    /// <summary>The NetBIOS name.</summary>
    public string? ComputerName { get; set; }

    /// <summary><c>wki100_langroup</c>: the NetBIOS name of its domain, or its workgroup.</summary>
    public string? DomainName { get; set; }

    public uint MajorVersion { get; set; }

    public uint MinorVersion { get; set; }
}

/// <summary>
/// <c>WKSTA_USER_INFO_1</c>: a user logged on to a machine, interactively, or as a service or a batch job. The account
/// of the machine itself is one.
/// </summary>
public sealed record LoggedOnUser
{
    internal static readonly NdrType<LoggedOnUser> Level1 = Struct<LoggedOnUser>()
        .Field(Unique(WideString), u => u.UserName, (u, v) => u.UserName = v ?? "")
        .Field(Unique(WideString), u => u.LogonDomain, (u, v) => u.LogonDomain = v ?? "")
        .Field(Unique(WideString), u => u.OtherDomains, (u, v) => u.OtherDomains = v ?? "")
        .Field(Unique(WideString), u => u.LogonServer, (u, v) => u.LogonServer = v ?? "");

    public string UserName { get; set; } = "";

    /// <summary>The NetBIOS name of the domain of the user.</summary>
    public string LogonDomain { get; set; } = "";

    public string OtherDomains { get; set; } = "";

    /// <summary>The NetBIOS name of the server that authenticated the user.</summary>
    public string LogonServer { get; set; } = "";
}

/// <summary><c>WKSTA_TRANSPORT_INFO_0</c>: a transport that the SMB client of a machine uses.</summary>
public sealed record WorkstationTransport
{
    internal static readonly NdrType<WorkstationTransport> Level0 = Struct<WorkstationTransport>()
        .Field(U32, t => t.QualityOfService, (t, v) => t.QualityOfService = v)
        .Field(U32, t => t.VirtualCircuits, (t, v) => t.VirtualCircuits = v)
        .Field(Unique(WideString), t => t.Name, (t, v) => t.Name = v)
        .Field(Unique(WideString), t => t.Address, (t, v) => t.Address = v)
        .Field(Bool32, t => t.IsRoutable, (t, v) => t.IsRoutable = v);

    public uint QualityOfService { get; set; }

    public uint VirtualCircuits { get; set; }

    /// <summary>Its device, as <c>\Device\NetBT_Tcpip_{...}</c>.</summary>
    public string? Name { get; set; }

    /// <summary>The MAC address of the adapter, in hexadecimal.</summary>
    public string? Address { get; set; }

    /// <summary><c>wkti0_wan_ish</c>.</summary>
    public bool IsRoutable { get; set; }
}

/// <summary>What a machine is joined to.</summary>
/// <param name="Name">The NetBIOS name of the domain, or the workgroup.</param>
/// <param name="Status">Which one it is.</param>
public sealed record JoinInformation(string? Name, JoinStatus Status);
