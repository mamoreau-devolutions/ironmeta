namespace Devolutions.IronWmi.Pdu;

/// <summary>
/// An HRESULT that a WMI call returned, with the names of the <c>WBEMSTATUS</c> values ([MS-WMI] 2.2.11).
/// </summary>
public readonly record struct WbemStatus(uint Value)
{
    /// <summary><c>WBEM_S_NO_ERROR</c>.</summary>
    public static readonly WbemStatus NoError = new(0x0000_0000);

    /// <summary><c>WBEM_S_FALSE</c>.</summary>
    public static readonly WbemStatus False = new(0x0000_0001);

    /// <summary><c>WBEM_S_TIMEDOUT</c>.</summary>
    public static readonly WbemStatus TimedOut = new(0x0004_0004);

    /// <summary><c>WBEM_S_NEW_STYLE</c>.</summary>
    public static readonly WbemStatus NewStyle = new(0x0004_00FF);

    /// <summary><c>WBEM_S_PARTIAL_RESULTS</c>.</summary>
    public static readonly WbemStatus PartialResults = new(0x0004_0010);

    /// <summary><c>WBEM_E_FAILED</c>.</summary>
    public static readonly WbemStatus Failed = new(0x8004_1001);

    /// <summary><c>WBEM_E_NOT_FOUND</c>.</summary>
    public static readonly WbemStatus NotFound = new(0x8004_1002);

    /// <summary><c>WBEM_E_ACCESS_DENIED</c>.</summary>
    public static readonly WbemStatus AccessDenied = new(0x8004_1003);

    /// <summary><c>WBEM_E_PROVIDER_FAILURE</c>.</summary>
    public static readonly WbemStatus ProviderFailure = new(0x8004_1004);

    /// <summary><c>WBEM_E_TYPE_MISMATCH</c>.</summary>
    public static readonly WbemStatus TypeMismatch = new(0x8004_1005);

    /// <summary><c>WBEM_E_OUT_OF_MEMORY</c>.</summary>
    public static readonly WbemStatus OutOfMemory = new(0x8004_1006);

    /// <summary><c>WBEM_E_INVALID_CONTEXT</c>.</summary>
    public static readonly WbemStatus InvalidContext = new(0x8004_1007);

    /// <summary><c>WBEM_E_INVALID_PARAMETER</c>.</summary>
    public static readonly WbemStatus InvalidParameter = new(0x8004_1008);

    /// <summary><c>WBEM_E_NOT_AVAILABLE</c>.</summary>
    public static readonly WbemStatus NotAvailable = new(0x8004_1009);

    /// <summary><c>WBEM_E_CRITICAL_ERROR</c>.</summary>
    public static readonly WbemStatus CriticalError = new(0x8004_100A);

    /// <summary><c>WBEM_E_NOT_SUPPORTED</c>.</summary>
    public static readonly WbemStatus NotSupported = new(0x8004_100C);

    /// <summary><c>WBEM_E_PROVIDER_NOT_FOUND</c>.</summary>
    public static readonly WbemStatus ProviderNotFound = new(0x8004_1011);

    /// <summary><c>WBEM_E_INVALID_PROVIDER_REGISTRATION</c>.</summary>
    public static readonly WbemStatus InvalidProviderRegistration = new(0x8004_1012);

    /// <summary><c>WBEM_E_PROVIDER_LOAD_FAILURE</c>.</summary>
    public static readonly WbemStatus ProviderLoadFailure = new(0x8004_1013);

    /// <summary><c>WBEM_E_INITIALIZATION_FAILURE</c>.</summary>
    public static readonly WbemStatus InitializationFailure = new(0x8004_1014);

    /// <summary><c>WBEM_E_TRANSPORT_FAILURE</c>.</summary>
    public static readonly WbemStatus TransportFailure = new(0x8004_1015);

    /// <summary><c>WBEM_E_INVALID_OPERATION</c>.</summary>
    public static readonly WbemStatus InvalidOperation = new(0x8004_1016);

    /// <summary><c>WBEM_E_ALREADY_EXISTS</c>.</summary>
    public static readonly WbemStatus AlreadyExists = new(0x8004_1019);

    /// <summary><c>WBEM_E_UNEXPECTED</c>.</summary>
    public static readonly WbemStatus Unexpected = new(0x8004_101D);

    /// <summary><c>WBEM_E_INCOMPLETE_CLASS</c>.</summary>
    public static readonly WbemStatus IncompleteClass = new(0x8004_1020);

    /// <summary><c>WBEM_E_SHUTTING_DOWN</c>.</summary>
    public static readonly WbemStatus ShuttingDown = new(0x8004_1033);

    /// <summary><c>WBEM_E_INVALID_SUPERCLASS</c>.</summary>
    public static readonly WbemStatus InvalidSuperclass = new(0x8004_100D);

    /// <summary><c>WBEM_E_INVALID_NAMESPACE</c>.</summary>
    public static readonly WbemStatus InvalidNamespace = new(0x8004_100E);

    /// <summary><c>WBEM_E_INVALID_OBJECT</c>.</summary>
    public static readonly WbemStatus InvalidObject = new(0x8004_100F);

    /// <summary><c>WBEM_E_INVALID_CLASS</c>.</summary>
    public static readonly WbemStatus InvalidClass = new(0x8004_1010);

    /// <summary><c>WBEM_E_INVALID_QUERY</c>.</summary>
    public static readonly WbemStatus InvalidQuery = new(0x8004_1017);

    /// <summary><c>WBEM_E_INVALID_QUERY_TYPE</c>.</summary>
    public static readonly WbemStatus InvalidQueryType = new(0x8004_1018);

    /// <summary><c>WBEM_E_PROVIDER_NOT_CAPABLE</c>.</summary>
    public static readonly WbemStatus ProviderNotCapable = new(0x8004_1024);

    /// <summary><c>WBEM_E_CLASS_HAS_CHILDREN</c>.</summary>
    public static readonly WbemStatus ClassHasChildren = new(0x8004_1025);

    /// <summary><c>WBEM_E_CLASS_HAS_INSTANCES</c>.</summary>
    public static readonly WbemStatus ClassHasInstances = new(0x8004_1026);

    /// <summary><c>WBEM_E_ILLEGAL_NULL</c>.</summary>
    public static readonly WbemStatus IllegalNull = new(0x8004_1028);

    /// <summary><c>WBEM_E_INVALID_CIM_TYPE</c>.</summary>
    public static readonly WbemStatus InvalidCimType = new(0x8004_102D);

    /// <summary><c>WBEM_E_INVALID_METHOD</c>.</summary>
    public static readonly WbemStatus InvalidMethod = new(0x8004_102E);

    /// <summary><c>WBEM_E_INVALID_METHOD_PARAMETERS</c>.</summary>
    public static readonly WbemStatus InvalidMethodParameters = new(0x8004_102F);

    /// <summary><c>WBEM_E_INVALID_PROPERTY</c>.</summary>
    public static readonly WbemStatus InvalidProperty = new(0x8004_1031);

    /// <summary><c>WBEM_E_CALL_CANCELLED</c>.</summary>
    public static readonly WbemStatus CallCancelled = new(0x8004_1032);

    /// <summary><c>WBEM_E_INVALID_OBJECT_PATH</c>.</summary>
    public static readonly WbemStatus InvalidObjectPath = new(0x8004_103A);

    /// <summary><c>WBEM_E_OUT_OF_DISK_SPACE</c>.</summary>
    public static readonly WbemStatus OutOfDiskSpace = new(0x8004_103B);

    /// <summary><c>WBEM_E_UNSUPPORTED_PUT_EXTENSION</c>.</summary>
    public static readonly WbemStatus UnsupportedPutExtension = new(0x8004_103D);

    /// <summary><c>WBEM_E_QUOTA_VIOLATION</c>.</summary>
    public static readonly WbemStatus QuotaViolation = new(0x8004_106C);

    /// <summary><c>WBEM_E_SERVER_TOO_BUSY</c>.</summary>
    public static readonly WbemStatus ServerTooBusy = new(0x8004_1045);

    /// <summary><c>WBEM_E_METHOD_NOT_IMPLEMENTED</c>.</summary>
    public static readonly WbemStatus MethodNotImplemented = new(0x8004_1055);

    /// <summary><c>WBEM_E_METHOD_DISABLED</c>.</summary>
    public static readonly WbemStatus MethodDisabled = new(0x8004_1056);

    /// <summary><c>WBEM_E_UNPARSABLE_QUERY</c>.</summary>
    public static readonly WbemStatus UnparsableQuery = new(0x8004_1058);

    /// <summary><c>WBEM_E_NOT_EVENT_CLASS</c>.</summary>
    public static readonly WbemStatus NotEventClass = new(0x8004_1059);

    /// <summary><c>WBEM_E_MISSING_GROUP_WITHIN</c>.</summary>
    public static readonly WbemStatus MissingGroupWithin = new(0x8004_105A);

    /// <summary><c>WBEM_E_MISSING_AGGREGATION_LIST</c>.</summary>
    public static readonly WbemStatus MissingAggregationList = new(0x8004_105B);

    /// <summary><c>WBEM_E_PROPERTY_NOT_AN_OBJECT</c>.</summary>
    public static readonly WbemStatus PropertyNotAnObject = new(0x8004_105C);

    /// <summary><c>WBEM_E_AGGREGATING_BY_OBJECT</c>.</summary>
    public static readonly WbemStatus AggregatingByObject = new(0x8004_105D);

    /// <summary><c>WBEM_E_BACKUP_RESTORE_WINMGMT_RUNNING</c>.</summary>
    public static readonly WbemStatus BackupRestoreWinmgmtRunning = new(0x8004_1060);

    /// <summary><c>WBEM_E_QUEUE_OVERFLOW</c>.</summary>
    public static readonly WbemStatus QueueOverflow = new(0x8004_1061);

    /// <summary><c>WBEM_E_PRIVILEGE_NOT_HELD</c>.</summary>
    public static readonly WbemStatus PrivilegeNotHeld = new(0x8004_1062);

    /// <summary><c>WBEM_E_INVALID_OPERATOR</c>.</summary>
    public static readonly WbemStatus InvalidOperator = new(0x8004_1063);

    /// <summary><c>WBEM_E_CANNOT_BE_ABSTRACT</c>.</summary>
    public static readonly WbemStatus CannotBeAbstract = new(0x8004_1065);

    /// <summary><c>WBEM_E_AMENDED_OBJECT</c>.</summary>
    public static readonly WbemStatus AmendedObject = new(0x8004_1066);

    /// <summary><c>WBEM_E_VETO_PUT</c>.</summary>
    public static readonly WbemStatus VetoPut = new(0x8004_107A);

    /// <summary><c>WBEM_E_PROVIDER_SUSPENDED</c>.</summary>
    public static readonly WbemStatus ProviderSuspended = new(0x8004_1081);

    /// <summary><c>WBEM_E_ENCRYPTED_CONNECTION_REQUIRED</c>.</summary>
    public static readonly WbemStatus EncryptedConnectionRequired = new(0x8004_1087);

    /// <summary><c>WBEM_E_PROVIDER_TIMED_OUT</c>.</summary>
    public static readonly WbemStatus ProviderTimedOut = new(0x8004_1088);

    /// <summary><c>WBEM_E_NO_KEY</c>.</summary>
    public static readonly WbemStatus NoKey = new(0x8004_1089);

    /// <summary><c>WBEM_E_PROVIDER_DISABLED</c>.</summary>
    public static readonly WbemStatus ProviderDisabled = new(0x8004_108A);

    /// <summary><c>WBEM_E_REGISTRATION_TOO_BROAD</c>.</summary>
    public static readonly WbemStatus RegistrationTooBroad = new(0x8004_2001);

    /// <summary><c>WBEM_E_REGISTRATION_TOO_PRECISE</c>.</summary>
    public static readonly WbemStatus RegistrationTooPrecise = new(0x8004_2002);

    /// <summary><c>E_ACCESSDENIED</c>.</summary>
    public static readonly WbemStatus GeneralAccessDenied = new(0x8007_0005);

    /// <summary>Whether it is a failure: its severity bit is set.</summary>
    public bool IsError => (Value & 0x8000_0000) != 0;

    /// <summary>The <c>WBEMSTATUS</c> name of the value, if it has one.</summary>
    public string? Name => Value switch
    {
        0x0000_0000 => "WBEM_S_NO_ERROR",
        0x0000_0001 => "WBEM_S_FALSE",
        0x0004_0004 => "WBEM_S_TIMEDOUT",
        0x0004_00FF => "WBEM_S_NEW_STYLE",
        0x0004_0010 => "WBEM_S_PARTIAL_RESULTS",
        0x8004_1001 => "WBEM_E_FAILED",
        0x8004_1002 => "WBEM_E_NOT_FOUND",
        0x8004_1003 => "WBEM_E_ACCESS_DENIED",
        0x8004_1004 => "WBEM_E_PROVIDER_FAILURE",
        0x8004_1005 => "WBEM_E_TYPE_MISMATCH",
        0x8004_1006 => "WBEM_E_OUT_OF_MEMORY",
        0x8004_1007 => "WBEM_E_INVALID_CONTEXT",
        0x8004_1008 => "WBEM_E_INVALID_PARAMETER",
        0x8004_1009 => "WBEM_E_NOT_AVAILABLE",
        0x8004_100A => "WBEM_E_CRITICAL_ERROR",
        0x8004_100C => "WBEM_E_NOT_SUPPORTED",
        0x8004_1011 => "WBEM_E_PROVIDER_NOT_FOUND",
        0x8004_1012 => "WBEM_E_INVALID_PROVIDER_REGISTRATION",
        0x8004_1013 => "WBEM_E_PROVIDER_LOAD_FAILURE",
        0x8004_1014 => "WBEM_E_INITIALIZATION_FAILURE",
        0x8004_1015 => "WBEM_E_TRANSPORT_FAILURE",
        0x8004_1016 => "WBEM_E_INVALID_OPERATION",
        0x8004_1019 => "WBEM_E_ALREADY_EXISTS",
        0x8004_101D => "WBEM_E_UNEXPECTED",
        0x8004_1020 => "WBEM_E_INCOMPLETE_CLASS",
        0x8004_1033 => "WBEM_E_SHUTTING_DOWN",
        0x8004_100D => "WBEM_E_INVALID_SUPERCLASS",
        0x8004_100E => "WBEM_E_INVALID_NAMESPACE",
        0x8004_100F => "WBEM_E_INVALID_OBJECT",
        0x8004_1010 => "WBEM_E_INVALID_CLASS",
        0x8004_1017 => "WBEM_E_INVALID_QUERY",
        0x8004_1018 => "WBEM_E_INVALID_QUERY_TYPE",
        0x8004_1024 => "WBEM_E_PROVIDER_NOT_CAPABLE",
        0x8004_1025 => "WBEM_E_CLASS_HAS_CHILDREN",
        0x8004_1026 => "WBEM_E_CLASS_HAS_INSTANCES",
        0x8004_1028 => "WBEM_E_ILLEGAL_NULL",
        0x8004_102D => "WBEM_E_INVALID_CIM_TYPE",
        0x8004_102E => "WBEM_E_INVALID_METHOD",
        0x8004_102F => "WBEM_E_INVALID_METHOD_PARAMETERS",
        0x8004_1031 => "WBEM_E_INVALID_PROPERTY",
        0x8004_1032 => "WBEM_E_CALL_CANCELLED",
        0x8004_103A => "WBEM_E_INVALID_OBJECT_PATH",
        0x8004_103B => "WBEM_E_OUT_OF_DISK_SPACE",
        0x8004_103D => "WBEM_E_UNSUPPORTED_PUT_EXTENSION",
        0x8004_106C => "WBEM_E_QUOTA_VIOLATION",
        0x8004_1045 => "WBEM_E_SERVER_TOO_BUSY",
        0x8004_1055 => "WBEM_E_METHOD_NOT_IMPLEMENTED",
        0x8004_1056 => "WBEM_E_METHOD_DISABLED",
        0x8004_1058 => "WBEM_E_UNPARSABLE_QUERY",
        0x8004_1059 => "WBEM_E_NOT_EVENT_CLASS",
        0x8004_105A => "WBEM_E_MISSING_GROUP_WITHIN",
        0x8004_105B => "WBEM_E_MISSING_AGGREGATION_LIST",
        0x8004_105C => "WBEM_E_PROPERTY_NOT_AN_OBJECT",
        0x8004_105D => "WBEM_E_AGGREGATING_BY_OBJECT",
        0x8004_1060 => "WBEM_E_BACKUP_RESTORE_WINMGMT_RUNNING",
        0x8004_1061 => "WBEM_E_QUEUE_OVERFLOW",
        0x8004_1062 => "WBEM_E_PRIVILEGE_NOT_HELD",
        0x8004_1063 => "WBEM_E_INVALID_OPERATOR",
        0x8004_1065 => "WBEM_E_CANNOT_BE_ABSTRACT",
        0x8004_1066 => "WBEM_E_AMENDED_OBJECT",
        0x8004_107A => "WBEM_E_VETO_PUT",
        0x8004_1081 => "WBEM_E_PROVIDER_SUSPENDED",
        0x8004_1087 => "WBEM_E_ENCRYPTED_CONNECTION_REQUIRED",
        0x8004_1088 => "WBEM_E_PROVIDER_TIMED_OUT",
        0x8004_1089 => "WBEM_E_NO_KEY",
        0x8004_108A => "WBEM_E_PROVIDER_DISABLED",
        0x8004_2001 => "WBEM_E_REGISTRATION_TOO_BROAD",
        0x8004_2002 => "WBEM_E_REGISTRATION_TOO_PRECISE",
        0x8007_0005 => "E_ACCESSDENIED",
        _ => null,
    };

    /// <summary>Such as <c>WBEM_E_INVALID_QUERY (0x80041017)</c>.</summary>
    public override string ToString() => Name is { } name ? $"{name} (0x{Value:x8})" : $"0x{Value:x8}";
}
