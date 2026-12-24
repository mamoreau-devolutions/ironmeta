using System.Xml.Linq;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <summary>A SOAP 1.2 message with WS-Addressing: what this says of it, its other headers and its body.</summary>
public sealed class SoapMessage
{
    /// <summary>SOAP 1.2.</summary>
    public static readonly XNamespace Soap = "http://www.w3.org/2003/05/soap-envelope";

    /// <summary>WS-Addressing 1.0.</summary>
    public static readonly XNamespace Addressing = "http://www.w3.org/2005/08/addressing";

    /// <summary>The headers and elements that Active Directory Web Services add.</summary>
    public static readonly XNamespace ActiveDirectory = "http://schemas.microsoft.com/2008/1/ActiveDirectory";

    private const string Anonymous = "http://www.w3.org/2005/08/addressing/anonymous";

    public SoapMessage(string action, string to)
    {
        ArgumentNullException.ThrowIfNull(action);
        ArgumentNullException.ThrowIfNull(to);
        (Action, To) = (action, to);
    }

    public string Action { get; }

    public string To { get; }

    /// <summary>Of a request; the answer has it in <see cref="RelatesTo"/>.</summary>
    public string? MessageId { get; init; }

    public string? RelatesTo { get; init; }

    public IList<XElement> Headers { get; } = [];

    public IList<XElement> Body { get; } = [];

    /// <summary>The answer to the request <paramref name="messageId"/>.</summary>
    public static SoapMessage Response(string action, string? messageId) =>
        new(action, Anonymous) { RelatesTo = messageId };

    /// <exception cref="WireFormatException">It is not a SOAP 1.2 message.</exception>
    public static SoapMessage FromElement(XElement envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (envelope.Name != Soap + "Envelope")
        {
            throw new WireFormatException("the message is not a SOAP 1.2 envelope");
        }

        var body = envelope.Element(Soap + "Body") ?? throw new WireFormatException("the message has no body");
        var headers = envelope.Element(Soap + "Header");
        string? Value(string name) => headers?.Elements(Addressing + name).LastOrDefault()?.Value.Trim();
        var message = new SoapMessage(Value("Action") ?? "", Value("To") ?? "")
        {
            MessageId = Value("MessageID"),
            RelatesTo = Value("RelatesTo"),
        };
        foreach (var header in headers?.Elements().Where(h => h.Name.Namespace != Addressing) ?? [])
        {
            message.Headers.Add(header);
        }

        foreach (var element in body.Elements())
        {
            message.Body.Add(element);
        }

        return message;
    }

    public XElement ToElement()
    {
        XElement Required(string name, string value) =>
            new(Addressing + name, new XAttribute(Soap + "mustUnderstand", "1"), value);
        var header = new XElement(Soap + "Header", Required("Action", Action), Headers);
        if (MessageId is not null)
        {
            header.Add(
                new XElement(Addressing + "MessageID", MessageId),
                new XElement(Addressing + "ReplyTo", new XElement(Addressing + "Address", Anonymous)));
        }

        if (RelatesTo is not null)
        {
            header.Add(new XElement(Addressing + "RelatesTo", RelatesTo));
        }

        header.Add(Required("To", To));
        return new XElement(
            Soap + "Envelope",
            new XAttribute(XNamespace.Xmlns + "s", Soap),
            new XAttribute(XNamespace.Xmlns + "a", Addressing),
            header,
            new XElement(Soap + "Body", Body));
    }

    /// <summary>A header of Active Directory Web Services.</summary>
    public XElement? Header(string name) => Headers.FirstOrDefault(h => h.Name == ActiveDirectory + name);

    /// <exception cref="AdwsFaultException">The body has a fault.</exception>
    public void Check()
    {
        if (Body.FirstOrDefault(e => e.Name == Soap + "Fault") is { } fault)
        {
            throw new AdwsFaultException(SoapFault.FromElement(fault));
        }
    }

    /// <summary>An element of the body.</summary>
    /// <exception cref="AdwsFaultException">The body has a fault.</exception>
    /// <exception cref="WireFormatException">The body does not have the element.</exception>
    public XElement Result(XName name)
    {
        Check();
        return Body.FirstOrDefault(e => e.Name == name)
            ?? throw new WireFormatException($"the body has no {name.LocalName}");
    }
}
