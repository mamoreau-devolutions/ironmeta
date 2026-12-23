using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Server;

/// <summary>The SOAP faults of the server, as WinRM answers them.</summary>
internal static class Faults
{
    private const uint NotFoundCode = 0x8004_1002;
    private const uint InvalidClassCode = 0x8004_1010;
    private const uint InvalidQueryCode = 0x8004_1017;
    private const uint InvalidMethodCode = 0x8004_1055;

    public static WsManFaultException Sender(string subcode, string reason, uint? code = null) =>
        Of("s:Sender", subcode, reason, code);

    public static WsManFaultException Receiver(string subcode, string reason, uint? code = null) =>
        Of("s:Receiver", subcode, reason, code);

    public static WsManFaultException Invalid(string reason) => Sender("w:SchemaValidationError", reason);

    public static WsManFaultException NotFound(string what) =>
        Sender("w:InvalidSelectors", $"{what} not found", NotFoundCode);

    public static WsManFaultException InvalidQuery(string subcode = "w:CannotProcessFilter", string reason = "invalid query") =>
        Sender(subcode, reason, InvalidQueryCode);

    /// <summary>A resource URI with a class that does not exist.</summary>
    public static WsManFaultException NoClass(string ns, string className) =>
        Unreachable(CimStatus.InvalidClass, ClassMissing(ns, className));

    /// <summary>A resource URI with a namespace that does not exist.</summary>
    public static WsManFaultException NoNamespace(string ns) =>
        Unreachable(CimStatus.InvalidNamespace, $"The CIM namespace {ns} is invalid.");

    /// <summary>A query for a class that does not exist.</summary>
    public static WsManFaultException NoQueriedClass() => Missing(
        "s:Sender",
        "n:CannotProcessFilter",
        "The data source could not process the filter. The filter might be missing or it might be invalid. Change the filter "
            + "and try the request again.",
        0x8033_801A,
        CimStatus.InvalidClass,
        "The specified class does not exist in the given namespace.");

    /// <summary>The definition of a class that has none.</summary>
    public static WsManFaultException NoDefinition(string ns, string className) => Missing(
        "s:Receiver", "w:InternalError", "", InvalidClassCode, CimStatus.InvalidClass, Request(ClassMissing(ns, className)));

    public static WsManFaultException NoMethod(string className, string method) =>
        Sender("w:ActionNotSupported", $"{className}.{method} is not implemented", InvalidMethodCode);

    public static WsManFaultException Quota() =>
        Sender("w:QuotaLimit", "too many open enumerations or subscriptions on this connection");

    private static string ClassMissing(string ns, string className) =>
        $"The class {className} does not exist in the {ns} namespace.";

    private static string Request(string what) => $"The WS-Management service cannot process the request. {what}";

    private static WsManFaultException Unreachable(CimStatus status, string what) => Missing(
        "s:Sender",
        "a:DestinationUnreachable",
        Request("The service cannot find the resource identified by the resource URI and selectors."),
        0x8033_8000,
        status,
        Request(what));

    private static WsManFaultException Missing(
        string code, string subcode, string reason, uint wsManCode, CimStatus status, string message) =>
        new(new Fault
        {
            Code = code,
            Subcode = subcode,
            Reason = reason,
            WsManCode = wsManCode,
            Message = message,
            CimError = new((uint)status, $"HRESULT 0x{wsManCode:x8}"),
        });

    private static WsManFaultException Of(string code, string subcode, string reason, uint? wsManCode) =>
        new(new Fault { Code = code, Subcode = subcode, Reason = reason, WsManCode = wsManCode });
}
