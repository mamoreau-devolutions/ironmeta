using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Server;

/// <summary>The SOAP faults of the server, as WinRM answers them.</summary>
internal static class Faults
{
    private const uint NotFoundCode = 0x8004_1002;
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

    public static WsManFaultException NoMethod(string className, string method) =>
        Sender("w:ActionNotSupported", $"{className}.{method} is not implemented", InvalidMethodCode);

    public static WsManFaultException Quota() =>
        Sender("w:QuotaLimit", "too many open enumerations or subscriptions on this connection");

    private static WsManFaultException Of(string code, string subcode, string reason, uint? wsManCode) =>
        new(new Fault { Code = code, Subcode = subcode, Reason = reason, WsManCode = wsManCode });
}
