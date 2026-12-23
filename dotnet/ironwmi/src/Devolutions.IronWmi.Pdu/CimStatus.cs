using System.Globalization;

namespace Devolutions.IronWmi.Pdu;

/// <summary>
/// The status of a CIM operation, as Windows' own client gives it: 1 to 20 are those of DSP0200, the later ones those of
/// WS-Management operations (<c>MI_Result</c>).
/// </summary>
public enum CimStatus
{
    /// <summary>No failure.</summary>
    Ok = 0,

    /// <summary>A failure without a status of its own, such as an account that is refused.</summary>
    Failed = 1,

    /// <summary>The account may not do it.</summary>
    AccessDenied = 2,

    /// <summary>No such namespace.</summary>
    InvalidNamespace = 3,

    /// <summary>An argument of the operation is not valid.</summary>
    InvalidParameter = 4,

    /// <summary>No such class.</summary>
    InvalidClass = 5,

    /// <summary>No such instance.</summary>
    NotFound = 6,

    /// <summary>The operation is not supported.</summary>
    NotSupported = 7,

    /// <summary>The class has subclasses.</summary>
    ClassHasChildren = 8,

    /// <summary>The class has instances.</summary>
    ClassHasInstances = 9,

    /// <summary>No such superclass.</summary>
    InvalidSuperclass = 10,

    /// <summary>The object exists already.</summary>
    AlreadyExists = 11,

    /// <summary>No such property.</summary>
    NoSuchProperty = 12,

    /// <summary>The value has another type than the property.</summary>
    TypeMismatch = 13,

    /// <summary>The query language is not known.</summary>
    QueryLanguageNotSupported = 14,

    /// <summary>The query is not valid.</summary>
    InvalidQuery = 15,

    /// <summary>The method is not implemented.</summary>
    MethodNotAvailable = 16,

    /// <summary>No such method.</summary>
    MethodNotFound = 17,

    /// <summary>The namespace is not empty.</summary>
    NamespaceNotEmpty = 20,

    /// <summary>The enumeration is over, or was never there.</summary>
    InvalidEnumerationContext = 21,

    /// <summary>The timeout is not valid.</summary>
    InvalidOperationTimeout = 22,

    /// <summary>The request for the next instances was abandoned.</summary>
    PullHasBeenAbandoned = 23,

    /// <summary>The request for the next instances cannot be abandoned.</summary>
    PullCannotBeAbandoned = 24,

    /// <summary>Enumerations with a filter are not supported.</summary>
    FilteredEnumerationNotSupported = 25,

    /// <summary>Going on after an error is not supported.</summary>
    ContinuationOnErrorNotSupported = 26,

    /// <summary>A limit of the server is reached.</summary>
    ServerLimitsExceeded = 27,

    /// <summary>The server shuts down.</summary>
    ServerIsShuttingDown = 28,
}

/// <summary>The CIM status and message id of an <c>HRESULT</c>.</summary>
public static class CimStatuses
{
    /// <summary>
    /// The status that Windows gives for an <c>HRESULT</c>: <see cref="CimStatus.Failed"/> for those without one of their own,
    /// such as <c>E_ACCESSDENIED</c>.
    /// </summary>
    public static CimStatus OfHResult(int hresult) => unchecked((uint)hresult) switch
    {
        < 0x8000_0000 => CimStatus.Ok,
        0x8004_1002 => CimStatus.NotFound,
        0x8004_1003 => CimStatus.AccessDenied,
        0x8004_1005 => CimStatus.TypeMismatch,
        0x8004_1006 => CimStatus.ServerLimitsExceeded,
        0x8004_1007 => CimStatus.InvalidEnumerationContext,
        0x8004_1008 => CimStatus.InvalidParameter,
        0x8004_100C => CimStatus.NotSupported,
        0x8004_100D => CimStatus.InvalidSuperclass,
        0x8004_100E => CimStatus.InvalidNamespace,
        0x8004_1010 => CimStatus.InvalidClass,
        0x8004_1017 => CimStatus.InvalidQuery,
        0x8004_1018 => CimStatus.QueryLanguageNotSupported,
        0x8004_1019 => CimStatus.AlreadyExists,
        0x8004_1025 => CimStatus.ClassHasChildren,
        0x8004_1026 => CimStatus.ClassHasInstances,
        0x8004_1027 => CimStatus.FilteredEnumerationNotSupported,
        0x8004_102E => CimStatus.MethodNotFound,
        0x8004_1031 => CimStatus.NoSuchProperty,
        0x8004_1033 => CimStatus.ServerIsShuttingDown,
        0x8004_1055 => CimStatus.MethodNotAvailable,
        _ => CimStatus.Failed,
    };

    /// <summary>An <c>HRESULT</c> as the <c>MessageId</c> of Windows' CIM errors: <c>HRESULT 0x80041010</c>.</summary>
    public static string MessageIdOf(int hresult) => string.Create(CultureInfo.InvariantCulture, $"HRESULT 0x{hresult:x8}");
}
