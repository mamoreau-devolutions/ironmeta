using System.Globalization;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.WsMan;

/// <summary>A SOAP fault ([MS-WSMV] 2.2.4.43, DSP0226 14).</summary>
public sealed record Fault
{
    /// <summary><c>s:Code/s:Value</c>, such as <c>s:Sender</c>.</summary>
    public string Code { get; init; } = "";

    /// <summary><c>s:Subcode/s:Value</c>, such as <c>w:InvalidSelectors</c>.</summary>
    public string? Subcode { get; init; }

    /// <summary><c>s:Reason/s:Text</c>.</summary>
    public string Reason { get; init; } = "";

    /// <summary>
    /// The <c>Code</c> of the <c>WSManFault</c> detail, or the <c>error_Code</c> of the <c>MSFT_WmiError</c> instance: a
    /// Win32 error or an HRESULT such as <c>0x80041002</c>.
    /// </summary>
    public uint? WsManCode { get; init; }

    /// <summary>The <c>Message</c> of the <c>WSManFault</c> detail, or of the <c>MSFT_WmiError</c> instance.</summary>
    public string? Message { get; init; }

    /// <summary>What the <c>MSFT_WmiError</c> instance says, when the detail has one.</summary>
    public CimError? CimError { get; init; }

    /// <inheritdoc />
    public override string ToString()
    {
        var text = new StringBuilder(Code);
        if (Subcode is not null)
        {
            text.Append(" (").Append(Subcode).Append(')');
        }

        text.Append(": ").Append(Reason.Trim());
        if (WsManCode is { } code)
        {
            text.Append(" [0x").Append(code.ToString("X8", CultureInfo.InvariantCulture)).Append(']');
        }

        if (Message is not null && Message.Trim() != Reason.Trim())
        {
            text.Append(": ").Append(Message.Trim());
        }

        return text.ToString();
    }
}

/// <summary>The <c>CIM_Error</c> part of the <c>MSFT_WmiError</c> instance in a fault.</summary>
/// <param name="Status"><c>CIMStatusCode</c>, such as 5 for a class that does not exist.</param>
/// <param name="MessageId"><c>MessageID</c>, such as <c>HRESULT 0x80338000</c>.</param>
public sealed record CimError(uint Status, string MessageId);

/// <summary>What went wrong in a <see cref="WsManException"/>.</summary>
public enum WsManErrorKind
{
    /// <summary>The document is not well-formed XML.</summary>
    Xml,

    /// <summary>A required element is missing or malformed.</summary>
    Protocol,

    /// <summary>The server answered with a SOAP fault.</summary>
    Fault,
}

/// <summary>A WS-Management message received is malformed, or is a SOAP fault (<see cref="WsManFaultException"/>).</summary>
public class WsManException : WireFormatException
{
    /// <summary>An error of kind <paramref name="kind"/> with the detail <paramref name="detail"/>.</summary>
    public WsManException(WsManErrorKind kind, string detail)
        : base(Format(kind, detail))
    {
        Kind = kind;
        Detail = detail;
    }

    /// <summary>An error of kind <paramref name="kind"/>, caused by <paramref name="innerException"/>.</summary>
    public WsManException(WsManErrorKind kind, string detail, Exception innerException)
        : base(Format(kind, detail), innerException)
    {
        Kind = kind;
        Detail = detail;
    }

    /// <summary>The kind of error.</summary>
    public WsManErrorKind Kind { get; }

    /// <summary>The message without its prefix.</summary>
    public string Detail { get; }

    internal static WsManException Xml(string detail) => new(WsManErrorKind.Xml, detail);

    internal static WsManException Protocol(string detail) => new(WsManErrorKind.Protocol, detail);

    private static string Format(WsManErrorKind kind, string detail) => kind switch
    {
        WsManErrorKind.Xml => $"malformed XML: {detail}",
        WsManErrorKind.Protocol => $"WS-Management protocol error: {detail}",
        _ => $"WS-Management fault: {detail}",
    };
}

/// <summary>The server answered with a SOAP fault.</summary>
public sealed class WsManFaultException : WsManException
{
    /// <summary>The exception for <paramref name="fault"/>.</summary>
    public WsManFaultException(Fault fault)
        : base(WsManErrorKind.Fault, fault.ToString())
    {
        Fault = fault;
    }

    /// <summary>The fault.</summary>
    public Fault Fault { get; }
}
