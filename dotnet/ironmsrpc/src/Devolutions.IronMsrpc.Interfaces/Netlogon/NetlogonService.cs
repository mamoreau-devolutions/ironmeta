using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Netlogon;

/// <summary>
/// The operations of <c>logon</c>, the Netlogon service (MS-NRPC 3.5.4), that need no secure channel. Domain members
/// and controllers serve them on the named pipe <see cref="Pipe"/>. The statuses are Win32 errors (<see
/// cref="NetlogonStatus"/>), and the name of the server is null in all of them.
/// </summary>
public static class NetlogonService
{
    public const string Pipe = "netlogon";

    /// <summary>The most characters of a name in a request, with its NUL.</summary>
    private const int MaxName = 256;

    public static readonly SyntaxId Interface = new("12345678-1234-abcd-ef00-01234567cffb", 1, 0);

    /// <summary><c>DsrGetSiteName</c>.</summary>
    public static readonly RpcOperation<string?, (string? SiteName, uint Status)> GetSiteName = new(
        Interface, 28, "DsrGetSiteName", Parameters(Unique(WideString)), Parameters(Unique(WideString), U32));

    /// <summary><c>DsrGetDcNameEx2</c>. The flags are <see cref="LocatorFlags"/>.</summary>
    public static readonly RpcOperation<
        (string? ServerName, string? AccountName, uint AccountControl, string? DomainName, Guid? DomainGuid,
            string? SiteName, uint Flags),
        (DomainControllerInformation? DomainController, uint Status)> GetDomainControllerName = new(
        Interface,
        34,
        "DsrGetDcNameEx2",
        Parameters(
            Unique(WideString),
            Unique(Ranged(WideString, 0, MaxName)),
            U32,
            Unique(Ranged(WideString, 0, MaxName)),
            UniqueValue(Uuid),
            Unique(Ranged(WideString, 0, MaxName)),
            U32),
        Parameters(Unique(DomainControllerInformation.Ndr), U32));

    /// <summary><c>DsrEnumerateDomainTrusts</c>. The flags are <see cref="DomainTrustFlags"/>.</summary>
    public static readonly RpcOperation<
        (string? ServerName, uint Flags), (DomainTrustArray Domains, uint Status)> EnumerateDomainTrusts = new(
        Interface,
        40,
        "DsrEnumerateDomainTrusts",
        Parameters(Unique(WideString), U32),
        Parameters(DomainTrustArray.Ndr, U32));
}
