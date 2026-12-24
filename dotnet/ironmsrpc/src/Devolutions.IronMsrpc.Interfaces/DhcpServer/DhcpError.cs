namespace Devolutions.IronMsrpc.Interfaces.DhcpServer;

/// <summary>
/// The statuses of the calls: Win32 errors, those of DHCP among them (MS-DHCPM 3.1.4 and 3.2.4). A call that the server
/// refuses throws an <see cref="Connector.RpcException"/> with one. The specification gives some codes two names: those
/// have none here.
/// </summary>
public static class DhcpError
{
    public const uint Success = 0;
    public const uint FileNotFound = 2;
    public const uint AccessDenied = 5;
    public const uint NotSupported = 50;
    public const uint InvalidParameter = 87;
    public const uint CallNotImplemented = 120;

    /// <summary>More elements follow.</summary>
    public const uint MoreData = 234;

    /// <summary>The enumeration is at its end.</summary>
    public const uint NoMoreItems = 259;

    public const uint SubnetNotPresent = 20005;
    public const uint ElementCantRemove = 20007;
    public const uint OptionExists = 20009;
    public const uint OptionNotPresent = 20010;

    /// <summary>The database, also when it does not have the lease.</summary>
    public const uint JetError = 20013;

    public const uint ClientExists = 20014;
    public const uint NotReservedClient = 20018;
    public const uint ReservedClient = 20019;
    public const uint RangeExists = 20021;
    public const uint ReservedIPExists = 20022;
    public const uint InvalidRange = 20023;
    public const uint ClassNotFound = 20044;
    public const uint ClassAlreadyExists = 20045;
    public const uint ScopeNameTooLong = 20046;
    public const uint RangeConversionIllegal = 20049;
    public const uint NetworkChanged = 20050;
    public const uint SubnetExists = 20052;
    public const uint InvalidParameterOption32 = 20057;
    public const uint DeleteBuiltinClass = 20089;
    public const uint InvalidSubnetPrefix = 20091;
    public const uint InvalidDelay = 20092;
    public const uint LinklayerAddressExists = 20094;
    public const uint LinklayerAddressDoesNotExist = 20095;
    public const uint HardwareAddressTypeAlreadyExempt = 20101;
    public const uint UndefinedHardwareAddressType = 20102;
    public const uint PolicyRangeExists = 20106;
    public const uint PolicyRangeBad = 20107;
    public const uint RangeInvalidInServerPolicy = 20108;
    public const uint InvalidPolicyExpression = 20109;
    public const uint InvalidProcessingOrder = 20110;
    public const uint PolicyNotFound = 20111;

    /// <summary>Fewer free addresses than were asked for.</summary>
    public const uint ReachedEndOfSelection = 0x0002_0126;

    /// <summary>The name of an error in the Windows headers, null for one that is not here.</summary>
    public static string? Name(uint status) => status switch
    {
        Success => "ERROR_SUCCESS",
        FileNotFound => "ERROR_FILE_NOT_FOUND",
        AccessDenied => "ERROR_ACCESS_DENIED",
        NotSupported => "ERROR_NOT_SUPPORTED",
        InvalidParameter => "ERROR_INVALID_PARAMETER",
        CallNotImplemented => "ERROR_CALL_NOT_IMPLEMENTED",
        MoreData => "ERROR_MORE_DATA",
        NoMoreItems => "ERROR_NO_MORE_ITEMS",
        SubnetNotPresent => "ERROR_DHCP_SUBNET_NOT_PRESENT",
        ElementCantRemove => "ERROR_DHCP_ELEMENT_CANT_REMOVE",
        OptionExists => "ERROR_DHCP_OPTION_EXITS",
        OptionNotPresent => "ERROR_DHCP_OPTION_NOT_PRESENT",
        JetError => "ERROR_DHCP_JET_ERROR",
        ClientExists => "ERROR_DHCP_CLIENT_EXISTS",
        NotReservedClient => "ERROR_DHCP_NOT_RESERVED_CLIENT",
        ReservedClient => "ERROR_DHCP_RESERVED_CLIENT",
        RangeExists => "ERROR_DHCP_IPRANGE_EXITS",
        ReservedIPExists => "ERROR_DHCP_RESERVEDIP_EXITS",
        InvalidRange => "ERROR_DHCP_INVALID_RANGE",
        ClassNotFound => "ERROR_DHCP_CLASS_NOT_FOUND",
        ClassAlreadyExists => "ERROR_DHCP_CLASS_ALREADY_EXISTS",
        ScopeNameTooLong => "ERROR_DHCP_SCOPE_NAME_TOO_LONG",
        RangeConversionIllegal => "ERROR_DHCP_IPRANGE_CONV_ILLEGAL",
        NetworkChanged => "ERROR_DHCP_NETWORK_CHANGED",
        SubnetExists => "ERROR_DHCP_SUBNET_EXISTS",
        InvalidParameterOption32 => "ERROR_DHCP_INVALID_PARAMETER_OPTION32",
        DeleteBuiltinClass => "ERROR_DHCP_DELETE_BUILTIN_CLASS",
        InvalidSubnetPrefix => "ERROR_DHCP_INVALID_SUBNET_PREFIX",
        InvalidDelay => "ERROR_DHCP_INVALID_DELAY",
        LinklayerAddressExists => "ERROR_DHCP_LINKLAYER_ADDRESS_EXISTS",
        LinklayerAddressDoesNotExist => "ERROR_DHCP_LINKLAYER_ADDRESS_DOES_NOT_EXIST",
        HardwareAddressTypeAlreadyExempt => "ERROR_DHCP_HARDWARE_ADDRESS_TYPE_ALREADY_EXEMPT",
        UndefinedHardwareAddressType => "ERROR_DHCP_UNDEFINED_HARDWARE_ADDRESS_TYPE",
        PolicyRangeExists => "ERROR_DHCP_POLICY_RANGE_EXISTS",
        PolicyRangeBad => "ERROR_DHCP_POLICY_RANGE_BAD",
        RangeInvalidInServerPolicy => "ERROR_DHCP_RANGE_INVALID_IN_SERVER_POLICY",
        InvalidPolicyExpression => "ERROR_DHCP_INVALID_POLICY_EXPRESSION",
        InvalidProcessingOrder => "ERROR_DHCP_INVALID_PROCESSING_ORDER",
        PolicyNotFound => "ERROR_DHCP_POLICY_NOT_FOUND",
        ReachedEndOfSelection => "ERROR_DHCP_REACHED_END_OF_SELECTION",
        _ => null,
    };
}
