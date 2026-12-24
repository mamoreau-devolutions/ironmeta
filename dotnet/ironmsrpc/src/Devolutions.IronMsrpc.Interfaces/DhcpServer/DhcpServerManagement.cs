using System.Collections.Frozen;
using System.Net;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Interfaces.DhcpServer.DhcpNdr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DhcpServer;

/// <summary>
/// <c>dhcpsrv</c> and <c>dhcpsrv2</c>, the management of a DHCP server (MS-DHCPM). A Windows server has both on one
/// port of TCP, which the endpoint mapper gives. A client needs both: neither has all.
/// </summary>
/// <remarks>
/// The methods that are not here are older versions of some that are, the ones for multicast scopes and for the
/// database, and those that change a failover relationship or an existing policy.
/// </remarks>
public static class DhcpServerManagement
{
    /// <summary>
    /// The well-known named pipe. Windows Server 2008 and 2008 R2 serve the interfaces over TCP only.
    /// </summary>
    public const string PipeName = "DHCPSERVER";

    /// <summary><c>dhcpsrv</c>.</summary>
    public static readonly SyntaxId Interface = new("6bffd098-a112-3610-9833-46c3f874532d", 1, 0);

    /// <summary><c>dhcpsrv2</c>.</summary>
    public static readonly SyntaxId Interface2 = new("5b821720-f63b-11d0-aad2-00c04fc324db", 1, 0);

    // The server.
    /// <summary><c>R_DhcpGetVersion</c>.</summary>
    public static readonly RpcOperation<DhcpRequest, DhcpResponse<DhcpServerVersion>> GetVersion =
        new(
            Interface,
            28,
            "R_DhcpGetVersion",
            DhcpRequest.Ndr,
            DhcpResponse<DhcpServerVersion>.Of(DhcpServerVersion.Ndr));

    /// <summary><c>R_DhcpServerGetConfigV4</c>.</summary>
    public static readonly RpcOperation<DhcpRequest, DhcpResponse<DhcpServerConfiguration?>> GetConfiguration =
        new(
            Interface,
            40,
            "R_DhcpServerGetConfigV4",
            DhcpRequest.Ndr,
            DhcpResponse<DhcpServerConfiguration?>.Of(Unique(DhcpServerConfiguration.Ndr)));

    /// <summary><c>R_DhcpServerSetConfigV4</c>.</summary>
    public static readonly RpcOperation<DhcpSetConfigurationRequest, uint> SetConfiguration =
        new(Interface, 39, "R_DhcpServerSetConfigV4", DhcpSetConfigurationRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpServerQueryAttributes</c>.</summary>
    public static readonly RpcOperation<DhcpAttributesRequest, DhcpResponse<DhcpAttribute[]?>> QueryAttributes =
        new(
            Interface2,
            35,
            "R_DhcpServerQueryAttributes",
            DhcpAttributesRequest.Ndr,
            DhcpResponse<DhcpAttribute[]?>.Of(Unique(Counted(DhcpAttribute.Ndr))));

    /// <summary><c>R_DhcpGetMibInfoV5</c>. Windows Server 2008 R2 and later.</summary>
    public static readonly RpcOperation<DhcpRequest, DhcpResponse<DhcpStatistics?>> GetStatistics =
        new(
            Interface2,
            81,
            "R_DhcpGetMibInfoV5",
            DhcpRequest.Ndr,
            DhcpResponse<DhcpStatistics?>.Of(Unique(DhcpStatistics.Ndr)));

    /// <summary><c>R_DhcpAuditLogGetParams</c>. The parameter is reserved.</summary>
    public static readonly RpcOperation<DhcpRequest<uint>, DhcpAuditLog> GetAuditLog =
        new(Interface2, 33, "R_DhcpAuditLogGetParams", DhcpRequest<uint>.Of(U32), DhcpAuditLog.Ndr);

    /// <summary><c>R_DhcpGetServerBindingInfo</c>. The parameter is reserved.</summary>
    public static readonly RpcOperation<DhcpRequest<uint>, DhcpResponse<DhcpBinding[]?>> GetBindings =
        new(
            Interface2,
            40,
            "R_DhcpGetServerBindingInfo",
            DhcpRequest<uint>.Of(U32),
            DhcpResponse<DhcpBinding[]?>.Of(Unique(Counted(DhcpBinding.Ndr))));

    // Scopes.
    /// <summary><c>R_DhcpEnumSubnets</c>. The size of a page is in scopes.</summary>
    public static readonly RpcOperation<DhcpEnumerationRequest, DhcpPage<IPAddress, uint>> EnumScopes =
        new(
            Interface,
            3,
            "R_DhcpEnumSubnets",
            DhcpEnumerationRequest.Ndr,
            DhcpPage<IPAddress, uint>.Of(Unique(Counted(Address)), U32));

    /// <summary><c>R_DhcpGetSubnetInfo</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<IPAddress>, DhcpResponse<DhcpScope?>> GetScope =
        new(
            Interface,
            2,
            "R_DhcpGetSubnetInfo",
            DhcpRequest<IPAddress>.Of(Address),
            DhcpResponse<DhcpScope?>.Of(Unique(DhcpScope.Ndr)));

    /// <summary><c>R_DhcpCreateSubnet</c>.</summary>
    public static readonly RpcOperation<DhcpScopeRequest, uint> CreateScope =
        new(Interface, 0, "R_DhcpCreateSubnet", DhcpScopeRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpSetSubnetInfo</c>.</summary>
    public static readonly RpcOperation<DhcpScopeRequest, uint> SetScope =
        new(Interface, 1, "R_DhcpSetSubnetInfo", DhcpScopeRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpDeleteSubnet</c>.</summary>
    public static readonly RpcOperation<DhcpDeleteScopeRequest, uint> DeleteScope =
        new(Interface, 7, "R_DhcpDeleteSubnet", DhcpDeleteScopeRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpAddSubnetElementV5</c>.</summary>
    public static readonly RpcOperation<DhcpElementRequest, uint> AddElement =
        new(Interface2, 37, "R_DhcpAddSubnetElementV5", DhcpElementRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpEnumSubnetElementsV5</c>.</summary>
    public static readonly RpcOperation<DhcpEnumElementsRequest, DhcpPage<DhcpSubnetElement, uint>> EnumElements =
        new(
            Interface2,
            38,
            "R_DhcpEnumSubnetElementsV5",
            DhcpEnumElementsRequest.Ndr,
            DhcpPage<DhcpSubnetElement, uint>.Of(Unique(Counted(DhcpSubnetElement.Ndr)), U32));

    /// <summary><c>R_DhcpRemoveSubnetElementV5</c>.</summary>
    public static readonly RpcOperation<DhcpElementRequest, uint> RemoveElement =
        new(Interface2, 39, "R_DhcpRemoveSubnetElementV5", DhcpElementRequest.NdrWithForce, Parameters(U32));

    /// <summary><c>R_DhcpSetSuperScopeV4</c>.</summary>
    public static readonly RpcOperation<DhcpSetSuperscopeRequest, uint> SetSuperscope =
        new(Interface, 36, "R_DhcpSetSuperScopeV4", DhcpSetSuperscopeRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpGetSuperScopeInfoV4</c>.</summary>
    public static readonly RpcOperation<DhcpRequest, DhcpResponse<DhcpSuperscopeEntry[]?>> GetSuperscopes =
        new(
            Interface,
            37,
            "R_DhcpGetSuperScopeInfoV4",
            DhcpRequest.Ndr,
            DhcpResponse<DhcpSuperscopeEntry[]?>.Of(Unique(Counted(DhcpSuperscopeEntry.Ndr))));

    /// <summary><c>R_DhcpDeleteSuperScopeV4</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<string>, uint> DeleteSuperscope =
        new(Interface, 38, "R_DhcpDeleteSuperScopeV4", DhcpRequest<string>.Of(WideString), Parameters(U32));

    /// <summary><c>R_DhcpSetSubnetDelayOffer</c>.</summary>
    public static readonly RpcOperation<DhcpSetDelayRequest, uint> SetDelay =
        new(Interface2, 79, "R_DhcpSetSubnetDelayOffer", DhcpSetDelayRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpGetSubnetDelayOffer</c>. In milliseconds.</summary>
    public static readonly RpcOperation<DhcpRequest<IPAddress>, DhcpResponse<ushort>> GetDelay =
        new(
            Interface2,
            80,
            "R_DhcpGetSubnetDelayOffer",
            DhcpRequest<IPAddress>.Of(Address),
            DhcpResponse<ushort>.Of(U16));

    /// <summary><c>R_DhcpV4GetFreeIPAddress</c>. Windows Server 2012 and later.</summary>
    public static readonly RpcOperation<DhcpFreeAddressesRequest, DhcpResponse<IPAddress[]?>> GetFreeAddresses =
        new(
            Interface2,
            120,
            "R_DhcpV4GetFreeIPAddress",
            DhcpFreeAddressesRequest.Ndr,
            DhcpResponse<IPAddress[]?>.Of(Unique(Counted(Address))));

    // Leases.
    /// <summary><c>R_DhcpV4EnumSubnetClients</c>. Windows Server 2012 and later.</summary>
    public static readonly RpcOperation<DhcpEnumLeasesRequest, DhcpPage<DhcpLease?, uint>> EnumLeases =
        new(
            Interface2,
            115,
            "R_DhcpV4EnumSubnetClients",
            DhcpEnumLeasesRequest.Ndr,
            DhcpPage<DhcpLease?, uint>.Of(Unique(Counted(Unique(DhcpLease.Ndr))), U32));

    /// <summary><c>R_DhcpEnumSubnetClientsV5</c>.</summary>
    public static readonly RpcOperation<DhcpEnumLeasesRequest, DhcpPage<DhcpLease?, uint>> EnumLeasesV5 =
        new(
            Interface2,
            0,
            "R_DhcpEnumSubnetClientsV5",
            DhcpEnumLeasesRequest.Ndr,
            DhcpPage<DhcpLease?, uint>.Of(Unique(Counted(Unique(DhcpLease.NdrV5))), U32));

    /// <summary><c>R_DhcpV4GetClientInfo</c>. Windows Server 2012 and later.</summary>
    public static readonly RpcOperation<DhcpRequest<DhcpSearch>, DhcpResponse<DhcpLease?>> GetLease =
        new(
            Interface2,
            123,
            "R_DhcpV4GetClientInfo",
            DhcpRequest<DhcpSearch>.Of(DhcpSearch.Ndr),
            DhcpResponse<DhcpLease?>.Of(Unique(DhcpLease.Ndr)));

    /// <summary><c>R_DhcpGetClientInfoV4</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<DhcpSearch>, DhcpResponse<DhcpLease?>> GetLeaseV4 =
        new(
            Interface,
            34,
            "R_DhcpGetClientInfoV4",
            DhcpRequest<DhcpSearch>.Of(DhcpSearch.Ndr),
            DhcpResponse<DhcpLease?>.Of(Unique(DhcpLease.NdrV4)));

    /// <summary><c>R_DhcpSetClientInfoV4</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<DhcpLease>, uint> SetLeaseV4 =
        new(Interface, 33, "R_DhcpSetClientInfoV4", DhcpRequest<DhcpLease>.Of(DhcpLease.NdrV4), Parameters(U32));

    /// <summary><c>R_DhcpDeleteClientInfo</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<DhcpSearch>, uint> DeleteLease =
        new(Interface, 19, "R_DhcpDeleteClientInfo", DhcpRequest<DhcpSearch>.Of(DhcpSearch.Ndr), Parameters(U32));

    // Options.
    /// <summary><c>R_DhcpCreateOptionV5</c>.</summary>
    public static readonly RpcOperation<DhcpDefineOptionRequest, uint> CreateOption =
        new(Interface2, 14, "R_DhcpCreateOptionV5", DhcpDefineOptionRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpSetOptionInfoV5</c>.</summary>
    public static readonly RpcOperation<DhcpDefineOptionRequest, uint> SetOption =
        new(Interface2, 15, "R_DhcpSetOptionInfoV5", DhcpDefineOptionRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpGetOptionInfoV5</c>.</summary>
    public static readonly RpcOperation<DhcpOptionRequest, DhcpResponse<DhcpOptionDefinition?>> GetOption =
        new(
            Interface2,
            16,
            "R_DhcpGetOptionInfoV5",
            DhcpOptionRequest.Ndr,
            DhcpResponse<DhcpOptionDefinition?>.Of(Unique(DhcpOptionDefinition.Ndr)));

    /// <summary><c>R_DhcpEnumOptionsV5</c>.</summary>
    public static readonly RpcOperation<DhcpEnumOptionsRequest, DhcpPage<DhcpOptionDefinition, uint>> EnumOptions =
        new(
            Interface2,
            17,
            "R_DhcpEnumOptionsV5",
            DhcpEnumOptionsRequest.Ndr,
            DhcpPage<DhcpOptionDefinition, uint>.Of(Unique(Counted(DhcpOptionDefinition.Ndr)), U32));

    /// <summary><c>R_DhcpRemoveOptionV5</c>.</summary>
    public static readonly RpcOperation<DhcpOptionRequest, uint> RemoveOption =
        new(Interface2, 18, "R_DhcpRemoveOptionV5", DhcpOptionRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpSetOptionValueV5</c>.</summary>
    public static readonly RpcOperation<DhcpOptionValueRequest, uint> SetOptionValue =
        new(Interface2, 19, "R_DhcpSetOptionValueV5", DhcpOptionValueRequest.NdrWithValue, Parameters(U32));

    /// <summary><c>R_DhcpGetOptionValueV5</c>.</summary>
    public static readonly RpcOperation<DhcpOptionValueRequest, DhcpResponse<DhcpOption?>> GetOptionValue =
        new(
            Interface2,
            21,
            "R_DhcpGetOptionValueV5",
            DhcpOptionValueRequest.Ndr,
            DhcpResponse<DhcpOption?>.Of(Unique(DhcpOption.Ndr)));

    /// <summary><c>R_DhcpEnumOptionValuesV5</c>.</summary>
    public static readonly RpcOperation<DhcpEnumOptionsRequest, DhcpPage<DhcpOption, uint>> EnumOptionValues =
        new(
            Interface2,
            22,
            "R_DhcpEnumOptionValuesV5",
            DhcpEnumOptionsRequest.NdrWithLevel,
            DhcpPage<DhcpOption, uint>.Of(Unique(Counted(DhcpOption.Ndr)), U32));

    /// <summary><c>R_DhcpRemoveOptionValueV5</c>.</summary>
    public static readonly RpcOperation<DhcpOptionValueRequest, uint> RemoveOptionValue =
        new(Interface2, 23, "R_DhcpRemoveOptionValueV5", DhcpOptionValueRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpEnumClasses</c>.</summary>
    public static readonly RpcOperation<DhcpEnumClassesRequest, DhcpPage<DhcpClass, uint>> EnumClasses =
        new(
            Interface2,
            28,
            "R_DhcpEnumClasses",
            DhcpEnumClassesRequest.Ndr,
            DhcpPage<DhcpClass, uint>.Of(Unique(Counted(DhcpClass.Ndr)), U32));

    /// <summary><c>R_DhcpGetAllOptionValues</c>.</summary>
    public static readonly RpcOperation<DhcpAllOptionsRequest, DhcpResponse<DhcpAllOptions?>> GetAllOptionValues =
        new(
            Interface2,
            30,
            "R_DhcpGetAllOptionValues",
            DhcpAllOptionsRequest.Ndr,
            DhcpResponse<DhcpAllOptions?>.Of(Unique(DhcpAllOptions.Ndr)));

    // Link-layer filters, on Windows Server 2008 R2 and later.
    /// <summary><c>R_DhcpAddFilterV4</c>.</summary>
    public static readonly RpcOperation<DhcpAddFilterRequest, uint> AddFilter =
        new(Interface2, 82, "R_DhcpAddFilterV4", DhcpAddFilterRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpDeleteFilterV4</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<DhcpHardwarePattern>, uint> DeleteFilter =
        new(
            Interface2,
            83,
            "R_DhcpDeleteFilterV4",
            DhcpRequest<DhcpHardwarePattern>.Of(DhcpHardwarePattern.Ndr),
            Parameters(U32));

    /// <summary><c>R_DhcpSetFilterV4</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<DhcpFilterSettings>, uint> SetFilterSettings =
        new(
            Interface2,
            84,
            "R_DhcpSetFilterV4",
            DhcpRequest<DhcpFilterSettings>.Of(DhcpFilterSettings.Ndr),
            Parameters(U32));

    /// <summary><c>R_DhcpGetFilterV4</c>.</summary>
    public static readonly RpcOperation<DhcpRequest, DhcpResponse<DhcpFilterSettings>> GetFilterSettings =
        new(
            Interface2,
            85,
            "R_DhcpGetFilterV4",
            DhcpRequest.Ndr,
            DhcpResponse<DhcpFilterSettings>.Of(DhcpFilterSettings.Ndr));

    /// <summary><c>R_DhcpEnumFilterV4</c>.</summary>
    public static readonly RpcOperation<DhcpEnumFiltersRequest, DhcpPage<DhcpFilter, DhcpHardwarePattern>> EnumFilters =
        new(
            Interface2,
            86,
            "R_DhcpEnumFilterV4",
            DhcpEnumFiltersRequest.Ndr,
            DhcpPage<DhcpFilter, DhcpHardwarePattern>.Of(Unique(Counted(DhcpFilter.Ndr)), DhcpHardwarePattern.Ndr));

    // Failover, on Windows Server 2012 and later.
    /// <summary><c>R_DhcpV4FailoverGetRelationship</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<string?>, DhcpResponse<DhcpFailoverRelationship?>>
        GetFailoverRelationship =
        new(
            Interface2,
            92,
            "R_DhcpV4FailoverGetRelationship",
            DhcpRequest<string?>.Of(Text),
            DhcpResponse<DhcpFailoverRelationship?>.Of(Unique(DhcpFailoverRelationship.Ndr)));

    /// <summary><c>R_DhcpV4FailoverEnumRelationship</c>.</summary>
    public static readonly RpcOperation<DhcpEnumerationRequest, DhcpPage<DhcpFailoverRelationship, uint>>
        EnumFailoverRelationships =
        new(
            Interface2,
            93,
            "R_DhcpV4FailoverEnumRelationship",
            DhcpEnumerationRequest.Ndr,
            DhcpPage<DhcpFailoverRelationship, uint>.Of(Unique(Counted(DhcpFailoverRelationship.Ndr)), U32));

    /// <summary><c>R_DhcpV4FailoverGetScopeRelationship</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<IPAddress>, DhcpResponse<DhcpFailoverRelationship?>>
        GetScopeFailoverRelationship =
        new(
            Interface2,
            96,
            "R_DhcpV4FailoverGetScopeRelationship",
            DhcpRequest<IPAddress>.Of(Address),
            DhcpResponse<DhcpFailoverRelationship?>.Of(Unique(DhcpFailoverRelationship.Ndr)));

    /// <summary><c>R_DhcpV4FailoverGetScopeStatistics</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<IPAddress>, DhcpResponse<DhcpFailoverStatistics?>>
        GetFailoverStatistics =
        new(
            Interface2,
            97,
            "R_DhcpV4FailoverGetScopeStatistics",
            DhcpRequest<IPAddress>.Of(Address),
            DhcpResponse<DhcpFailoverStatistics?>.Of(Unique(DhcpFailoverStatistics.Ndr)));

    // Policies, on Windows Server 2012 and later.
    /// <summary><c>R_DhcpV4QueryPolicyEnforcement</c>.</summary>
    public static readonly RpcOperation<DhcpPolicyScopeRequest, DhcpResponse<bool>> GetPolicyEnforcement =
        new(
            Interface2,
            106,
            "R_DhcpV4QueryPolicyEnforcement",
            DhcpPolicyScopeRequest.Ndr,
            DhcpResponse<bool>.Of(Bool32));

    /// <summary><c>R_DhcpV4SetPolicyEnforcement</c>.</summary>
    public static readonly RpcOperation<DhcpEnforcePoliciesRequest, uint> SetPolicyEnforcement =
        new(Interface2, 107, "R_DhcpV4SetPolicyEnforcement", DhcpEnforcePoliciesRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpV4CreatePolicy</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<DhcpPolicy>, uint> CreatePolicy =
        new(Interface2, 108, "R_DhcpV4CreatePolicy", DhcpRequest<DhcpPolicy>.Of(DhcpPolicy.Ndr), Parameters(U32));

    /// <summary><c>R_DhcpV4GetPolicy</c>.</summary>
    public static readonly RpcOperation<DhcpPolicyRequest, DhcpResponse<DhcpPolicy?>> GetPolicy =
        new(
            Interface2,
            109,
            "R_DhcpV4GetPolicy",
            DhcpPolicyRequest.Ndr,
            DhcpResponse<DhcpPolicy?>.Of(Unique(DhcpPolicy.Ndr)));

    /// <summary><c>R_DhcpV4DeletePolicy</c>.</summary>
    public static readonly RpcOperation<DhcpPolicyRequest, uint> DeletePolicy =
        new(Interface2, 111, "R_DhcpV4DeletePolicy", DhcpPolicyRequest.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpV4EnumPolicies</c>. The size of a page is in policies.</summary>
    public static readonly RpcOperation<DhcpEnumPoliciesRequest, DhcpPage<DhcpPolicy, uint>> EnumPolicies =
        new(
            Interface2,
            112,
            "R_DhcpV4EnumPolicies",
            DhcpEnumPoliciesRequest.Ndr,
            DhcpPage<DhcpPolicy, uint>.Of(Map(Counted(DhcpPolicy.Ndr), a => a ?? [], a => (DhcpPolicy[]?)a), U32));

    // DHCPv6, on Windows Server 2008 and later.
    /// <summary><c>R_DhcpCreateSubnetV6</c>.</summary>
    public static readonly RpcOperation<DhcpScope6Request, uint> CreateScope6 =
        new(Interface2, 57, "R_DhcpCreateSubnetV6", DhcpScope6Request.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpEnumSubnetsV6</c>. The size of a page is in scopes.</summary>
    public static readonly RpcOperation<DhcpEnumerationRequest, DhcpPage<IPAddress, uint>> EnumScopes6 =
        new(
            Interface2,
            58,
            "R_DhcpEnumSubnetsV6",
            DhcpEnumerationRequest.Ndr,
            DhcpPage<IPAddress, uint>.Of(Unique(Counted(Address6)), U32));

    /// <summary><c>R_DhcpAddSubnetElementV6</c>.</summary>
    public static readonly RpcOperation<DhcpElement6Request, uint> AddElement6 =
        new(Interface2, 59, "R_DhcpAddSubnetElementV6", DhcpElement6Request.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpEnumSubnetElementsV6</c>.</summary>
    public static readonly RpcOperation<DhcpEnumElementsRequest, DhcpPage<DhcpSubnetElement6, uint>> EnumElements6 =
        new(
            Interface2,
            60,
            "R_DhcpEnumSubnetElementsV6",
            DhcpEnumElementsRequest.Ndr6,
            DhcpPage<DhcpSubnetElement6, uint>.Of(Unique(Counted(DhcpSubnetElement6.Ndr)), U32));

    /// <summary><c>R_DhcpRemoveSubnetElementV6</c>.</summary>
    public static readonly RpcOperation<DhcpElement6Request, uint> RemoveElement6 =
        new(Interface2, 61, "R_DhcpRemoveSubnetElementV6", DhcpElement6Request.NdrWithForce, Parameters(U32));

    /// <summary><c>R_DhcpDeleteSubnetV6</c>.</summary>
    public static readonly RpcOperation<DhcpDeleteScopeRequest, uint> DeleteScope6 =
        new(Interface2, 62, "R_DhcpDeleteSubnetV6", DhcpDeleteScopeRequest.Ndr6, Parameters(U32));

    /// <summary><c>R_DhcpGetSubnetInfoV6</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<IPAddress>, DhcpResponse<DhcpScope6?>> GetScope6 =
        new(
            Interface2,
            63,
            "R_DhcpGetSubnetInfoV6",
            DhcpRequest<IPAddress>.Of(Address6),
            DhcpResponse<DhcpScope6?>.Of(Unique(DhcpScope6.Ndr)));

    /// <summary><c>R_DhcpSetSubnetInfoV6</c>.</summary>
    public static readonly RpcOperation<DhcpScope6Request, uint> SetScope6 =
        new(Interface2, 67, "R_DhcpSetSubnetInfoV6", DhcpScope6Request.Ndr, Parameters(U32));

    /// <summary><c>R_DhcpEnumSubnetClientsV6</c>.</summary>
    public static readonly RpcOperation<DhcpEnumLeases6Request, DhcpPage<DhcpLease6?, IPAddress>> EnumLeases6 =
        new(
            Interface2,
            64,
            "R_DhcpEnumSubnetClientsV6",
            DhcpEnumLeases6Request.Ndr,
            DhcpPage<DhcpLease6?, IPAddress>.Of(Unique(Counted(Unique(DhcpLease6.Ndr))), Address6));

    /// <summary><c>R_DhcpServerGetConfigV6</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<DhcpOptionLevel>, DhcpResponse<DhcpServerConfiguration6?>>
        GetConfiguration6 =
        new(
            Interface2,
            66,
            "R_DhcpServerGetConfigV6",
            DhcpRequest<DhcpOptionLevel>.Of(DhcpOptionLevel.Ndr6),
            DhcpResponse<DhcpServerConfiguration6?>.Of(Unique(DhcpServerConfiguration6.Ndr)));

    /// <summary><c>R_DhcpGetMibInfoV6</c>.</summary>
    public static readonly RpcOperation<DhcpRequest, DhcpResponse<DhcpStatistics6?>> GetStatistics6 =
        new(
            Interface2,
            68,
            "R_DhcpGetMibInfoV6",
            DhcpRequest.Ndr,
            DhcpResponse<DhcpStatistics6?>.Of(Unique(DhcpStatistics6.Ndr)));

    /// <summary><c>R_DhcpGetClientInfoV6</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<DhcpSearch>, DhcpResponse<DhcpLease6?>> GetLease6 =
        new(
            Interface2,
            72,
            "R_DhcpGetClientInfoV6",
            DhcpRequest<DhcpSearch>.Of(DhcpSearch.Ndr6),
            DhcpResponse<DhcpLease6?>.Of(Unique(DhcpLease6.Ndr)));

    /// <summary><c>R_DhcpDeleteClientInfoV6</c>.</summary>
    public static readonly RpcOperation<DhcpRequest<DhcpSearch>, uint> DeleteLease6 =
        new(Interface2, 73, "R_DhcpDeleteClientInfoV6", DhcpRequest<DhcpSearch>.Of(DhcpSearch.Ndr6), Parameters(U32));

    /// <summary><c>R_DhcpEnumOptionsV6</c>.</summary>
    public static readonly RpcOperation<DhcpEnumOptionsRequest, DhcpPage<DhcpOptionDefinition, uint>> EnumOptions6 =
        new(
            Interface2,
            50,
            "R_DhcpEnumOptionsV6",
            DhcpEnumOptionsRequest.Ndr,
            DhcpPage<DhcpOptionDefinition, uint>.Of(Unique(Counted(DhcpOptionDefinition.Ndr)), U32));

    /// <summary><c>R_DhcpSetOptionValueV6</c>.</summary>
    public static readonly RpcOperation<DhcpOptionValueRequest, uint> SetOptionValue6 =
        new(Interface2, 52, "R_DhcpSetOptionValueV6", DhcpOptionValueRequest.Ndr6WithValue, Parameters(U32));

    /// <summary><c>R_DhcpEnumOptionValuesV6</c>.</summary>
    public static readonly RpcOperation<DhcpEnumOptionsRequest, DhcpPage<DhcpOption, uint>> EnumOptionValues6 =
        new(
            Interface2,
            53,
            "R_DhcpEnumOptionValuesV6",
            DhcpEnumOptionsRequest.Ndr6WithLevel,
            DhcpPage<DhcpOption, uint>.Of(Unique(Counted(DhcpOption.Ndr)), U32));

    /// <summary><c>R_DhcpRemoveOptionValueV6</c>.</summary>
    public static readonly RpcOperation<DhcpOptionValueRequest, uint> RemoveOptionValue6 =
        new(Interface2, 54, "R_DhcpRemoveOptionValueV6", DhcpOptionValueRequest.Ndr6, Parameters(U32));

    /// <summary>
    /// What reads and what acts in <see cref="Interface"/>, for the rules of a proxy, with all the operations of the
    /// specification. <c>R_DhcpScanDatabase</c> (27) acts, since a flag makes it repair what it finds.
    /// </summary>
    public static InterfaceOperations Operations { get; } = new(
        Interface,
        reading:
        [
            2, 3, 5, 10, 13, 14, 18, 20, 21, 22, 23, 26, 28, 30, 34, 35, 37, 40, 42, 43, 46, 47, 49,
        ],
        acting:
        [
            0, 1, 4, 6, 7, 8, 9, 11, 12, 15, 16, 17, 19, 24, 25, 27, 29, 31, 32, 33, 36, 38, 39, 41, 44, 45, 48, 50,
        ]);

    /// <summary>
    /// The same for <see cref="Interface2"/>, but for <see cref="SecretOperations"/>, which are in neither set.
    /// <c>R_DhcpScanMDatabase</c> (8) acts, since a flag makes it repair what it finds.
    /// </summary>
    public static InterfaceOperations Operations2 { get; } = new(
        Interface2,
        reading:
        [
            0, 2, 3, 5, 11, 13, 16, 17, 21, 22, 27, 28, 29, 30, 31, 33, 34, 35, 38, 40, 42, 46, 49, 50, 53, 55, 56,
            58, 60, 63, 64, 66, 68, 69, 72, 77, 78, 80, 81, 85, 86, 88, 97, 98, 99, 103, 105, 106, 109, 112, 115,
            117, 118, 119, 120, 121, 123, 125, 127, 129, 130, 132,
        ],
        acting:
        [
            1, 4, 6, 7, 8, 9, 10, 12, 14, 15, 18, 19, 20, 23, 24, 25, 26, 32, 36, 37, 39, 41, 43, 44, 45, 47, 48,
            51, 52, 54, 57, 59, 61, 62, 65, 67, 70, 71, 73, 74, 75, 76, 79, 82, 83, 84, 87, 89, 90, 91, 94, 95, 100,
            101, 102, 104, 107, 108, 110, 111, 113, 114, 116, 122, 124, 126, 128, 131,
        ]);

    /// <summary>
    /// What only reads in <see cref="Interface2"/>, but gives an administrator the shared secrets of the failover
    /// relationships: <see cref="GetFailoverRelationship"/>, <see cref="EnumFailoverRelationships"/> and
    /// <see cref="GetScopeFailoverRelationship"/>.
    /// </summary>
    public static IReadOnlySet<ushort> SecretOperations { get; } = new HashSet<ushort> { 92, 93, 96 }.ToFrozenSet();
}
