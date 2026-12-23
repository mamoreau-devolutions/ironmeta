using System.Globalization;
using System.Text;

namespace Devolutions.IronWmi.WsMan;

/// <summary>XML namespaces of WS-Management messages.</summary>
public static class Ns
{
    /// <summary>SOAP 1.2 envelope.</summary>
    public const string Soap = "http://www.w3.org/2003/05/soap-envelope";

    /// <summary>WS-Addressing (2004/08).</summary>
    public const string Addressing = "http://schemas.xmlsoap.org/ws/2004/08/addressing";

    /// <summary>WS-Management (DSP0226).</summary>
    public const string WsMan = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";

    /// <summary>Microsoft's WS-Management extensions ([MS-WSMV]).</summary>
    public const string MsWsMan = "http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd";

    /// <summary>WS-Enumeration.</summary>
    public const string Enumeration = "http://schemas.xmlsoap.org/ws/2004/09/enumeration";

    /// <summary>WS-Transfer.</summary>
    public const string Transfer = "http://schemas.xmlsoap.org/ws/2004/09/transfer";

    /// <summary>WS-Eventing.</summary>
    public const string Eventing = "http://schemas.xmlsoap.org/ws/2004/08/eventing";

    /// <summary>XML Schema instance.</summary>
    public const string Xsi = "http://www.w3.org/2001/XMLSchema-instance";

    /// <summary>The WS-Addressing anonymous role.</summary>
    public const string Anonymous = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";

    /// <summary>WS-Management identity (<c>wsmid</c>, DSP0226 11).</summary>
    public const string Identity = "http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd";
}

/// <summary>The <c>a:Action</c> URIs of the requests.</summary>
public static class Actions
{
    /// <summary>WS-Transfer <c>Get</c>.</summary>
    public const string Get = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get";

    /// <summary>WS-Transfer <c>Put</c>.</summary>
    public const string Put = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Put";

    /// <summary>WS-Transfer <c>Create</c>.</summary>
    public const string Create = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create";

    /// <summary>WS-Transfer <c>Delete</c>.</summary>
    public const string Delete = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete";

    /// <summary>WS-Enumeration <c>Enumerate</c>.</summary>
    public const string Enumerate = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate";

    /// <summary>WS-Enumeration <c>Pull</c>.</summary>
    public const string Pull = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull";

    /// <summary>WS-Enumeration <c>Release</c>.</summary>
    public const string Release = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Release";

    /// <summary>WS-Eventing <c>Subscribe</c>.</summary>
    public const string Subscribe = "http://schemas.xmlsoap.org/ws/2004/08/eventing/Subscribe";

    /// <summary>WS-Eventing <c>Unsubscribe</c>.</summary>
    public const string Unsubscribe = "http://schemas.xmlsoap.org/ws/2004/08/eventing/Unsubscribe";

    /// <summary>WS-Eventing <c>Renew</c>.</summary>
    public const string Renew = "http://schemas.xmlsoap.org/ws/2004/08/eventing/Renew";
}

/// <summary>
/// One <c>w:Option</c> of a <c>w:OptionSet</c> ([MS-WSMV] 3.1.4.1.10): a name, a value and an optional XML Schema type
/// (<c>xs:int</c>, <c>xs:boolean</c>, <c>xs:string</c>, ...).
/// </summary>
/// <param name="Name">The option name.</param>
/// <param name="Value">The option value.</param>
/// <param name="TypeName">The <c>Type</c> attribute, such as <c>xs:int</c>.</param>
public sealed record WsOption(string Name, string Value, string? TypeName = null)
{
    /// <summary>An option of type <paramref name="typeName"/> (<c>xs:int</c>, <c>xs:boolean</c>, ...).</summary>
    public static WsOption Typed(string name, string value, string typeName) => new(name, value, typeName);
}

/// <summary>Settings shared by every request of a client.</summary>
public sealed class Settings
{
    /// <summary>Settings for the endpoint <paramref name="to"/>, such as <c>http://server:5985/wsman</c>.</summary>
    public Settings(string to)
    {
        To = to;
    }

    /// <summary>The endpoint, such as <c>http://server:5985/wsman</c>.</summary>
    public string To { get; set; }

    /// <summary><c>w:MaxEnvelopeSize</c>, in octets.</summary>
    public uint MaxEnvelopeSize { get; set; } = 512_000;

    /// <summary><c>w:OperationTimeout</c>, in seconds.</summary>
    public uint OperationTimeout { get; set; } = 60;

    /// <summary><c>w:Locale</c> and <c>p:DataLocale</c>, such as <c>en-US</c>.</summary>
    public string Locale { get; set; } = "en-US";

    /// <summary>
    /// Options sent with every request, after the request's own (an option of the request wins over one of the same
    /// name here): the WMI context of a session, say.
    /// </summary>
    public List<WsOption> Options { get; set; } = [];

    /// <summary>
    /// Leaves out what only Windows has, for other servers, such as Intel AMT: the languages, and the options whose names begin
    /// with <c>msftwinrm:</c>. Leaves out <c>w:MaxEnvelopeSize</c> too, whose smallest value differs.
    /// </summary>
    public bool IsStandard { get; set; }

    /// <summary>Settings with the same values, to change apart.</summary>
    public Settings Clone()
    {
        var copy = (Settings)MemberwiseClone();
        copy.Options = [.. Options];
        return copy;
    }
}

/// <summary>
/// One request ([MS-WSMV] 3.1.4, DSP0226): header fields and body. The static methods build the WS-Transfer,
/// WS-Enumeration, WS-Eventing and custom action (method) requests.
/// </summary>
public sealed class Request
{
    /// <summary>The pull delivery mode of WS-Eventing subscriptions (DSP0226 10.2.9.4).</summary>
    public const string PullDelivery = "http://schemas.dmtf.org/wbem/wsman/1/wsman/Pull";

    /// <summary>A request at <paramref name="resourceUri"/> with the action <paramref name="action"/>.</summary>
    public Request(string resourceUri, string action)
    {
        ResourceUri = resourceUri;
        Action = action;
    }

    /// <summary>The <c>w:ResourceURI</c>.</summary>
    public string ResourceUri { get; set; }

    /// <summary>The <c>a:Action</c>.</summary>
    public string Action { get; set; }

    /// <summary>The selectors (keys) of an instance, by name.</summary>
    public List<(string Name, string Value)> Selectors { get; set; } = [];

    /// <summary>
    /// The selectors whose value is a reference, such as those of an association, as the content of an
    /// <c>a:EndpointReference</c>, already serialized: servers do not find the instance by the text of a path.
    /// </summary>
    public List<(string Name, string Reference)> References { get; set; } = [];

    /// <summary>The body content (inside <c>s:Body</c>), already serialized.</summary>
    public string Body { get; set; } = "";

    /// <summary>The options (<c>w:OptionSet</c>) of this request.</summary>
    public List<WsOption> Options { get; set; } = [];

    /// <summary>More header elements, already serialized (such as the <c>wse:Identifier</c> of a subscription).</summary>
    public List<string> Headers { get; set; } = [];

    /// <summary>
    /// The <c>Identify</c> request (DSP0226 11): an envelope with an empty header and no addressing. WinRM answers it
    /// without authentication when the HTTP request carries <c>WSMANIDENTIFY: unauthenticated</c> ([MS-WSMV]
    /// 3.1.4.1.23).
    /// </summary>
    public static string IdentifyEnvelope() =>
        $"<s:Envelope xmlns:s=\"{Ns.Soap}\" xmlns:wsmid=\"{Ns.Identity}\"><s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>";

    /// <summary>The SOAP envelope, with message ID <paramref name="messageId"/> (a <c>uuid:...</c> URI, unique per
    /// request).</summary>
    public string Envelope(Settings settings, string messageId)
    {
        var x = new StringBuilder(1024 + Body.Length);
        var locale = Xml.Escape(settings.Locale);
        x.Append("<s:Envelope xmlns:s=\"").Append(Ns.Soap)
            .Append("\" xmlns:a=\"").Append(Ns.Addressing)
            .Append("\" xmlns:w=\"").Append(Ns.WsMan)
            .Append("\" xmlns:p=\"").Append(Ns.MsWsMan)
            .Append("\" xmlns:n=\"").Append(Ns.Enumeration)
            .Append("\" xmlns:xsi=\"").Append(Ns.Xsi)
            .Append("\"><s:Header>")
            .Append("<a:To>").Append(Xml.Escape(settings.To)).Append("</a:To>")
            .Append("<w:ResourceURI s:mustUnderstand=\"true\">").Append(Xml.Escape(ResourceUri)).Append("</w:ResourceURI>")
            .Append("<a:ReplyTo><a:Address s:mustUnderstand=\"true\">").Append(Ns.Anonymous)
            .Append("</a:Address></a:ReplyTo>")
            .Append("<a:Action s:mustUnderstand=\"true\">").Append(Xml.Escape(Action)).Append("</a:Action>");
        if (!settings.IsStandard)
        {
            x.Append("<w:MaxEnvelopeSize s:mustUnderstand=\"true\">")
                .Append(settings.MaxEnvelopeSize.ToString(CultureInfo.InvariantCulture))
                .Append("</w:MaxEnvelopeSize>");
        }

        x.Append("<a:MessageID>").Append(Xml.Escape(messageId)).Append("</a:MessageID>");
        if (!settings.IsStandard)
        {
            x.Append("<w:Locale xml:lang=\"").Append(locale).Append("\" s:mustUnderstand=\"false\"/>")
                .Append("<p:DataLocale xml:lang=\"").Append(locale).Append("\" s:mustUnderstand=\"false\"/>");
        }

        x.Append("<w:OperationTimeout>PT").Append(settings.OperationTimeout.ToString(CultureInfo.InvariantCulture))
            .Append(".000S</w:OperationTimeout>");
        if (Selectors.Count > 0 || References.Count > 0)
        {
            x.Append("<w:SelectorSet>");
            foreach (var (name, value) in Selectors)
            {
                x.Append("<w:Selector Name=\"").Append(Xml.Escape(name)).Append("\">")
                    .Append(Xml.Escape(value)).Append("</w:Selector>");
            }

            foreach (var (name, reference) in References)
            {
                x.Append("<w:Selector Name=\"").Append(Xml.Escape(name)).Append("\"><a:EndpointReference>")
                    .Append(reference).Append("</a:EndpointReference></w:Selector>");
            }

            x.Append("</w:SelectorSet>");
        }

        var options = Options
            .Concat(settings.Options.Where(o => !Options.Any(own => own.Name == o.Name)))
            .ToList();
        if (settings.IsStandard)
        {
            options.RemoveAll(o => o.Name.StartsWith("msftwinrm:", StringComparison.Ordinal));
        }

        if (options.Count > 0)
        {
            x.Append("<w:OptionSet s:mustUnderstand=\"true\">");
            foreach (var option in options)
            {
                x.Append("<w:Option Name=\"").Append(Xml.Escape(option.Name)).Append('"');
                if (option.TypeName is not null)
                {
                    x.Append(" Type=\"").Append(Xml.Escape(option.TypeName)).Append('"');
                }

                x.Append('>').Append(Xml.Escape(option.Value)).Append("</w:Option>");
            }

            x.Append("</w:OptionSet>");
        }

        foreach (var header in Headers)
        {
            x.Append(header);
        }

        x.Append("</s:Header><s:Body>").Append(Body).Append("</s:Body></s:Envelope>");
        return x.ToString();
    }

    internal static Request Make(
        string resourceUri,
        string action,
        IReadOnlyList<(string Name, string Value)>? selectors,
        string body) =>
        new(resourceUri, action)
        {
            Selectors = selectors is null ? [] : [.. selectors],
            Body = body,
        };

    /// <summary>WS-Transfer <c>Get</c> of the instance with <paramref name="selectors"/> (none for a singleton).</summary>
    public static Request Get(string resourceUri, IReadOnlyList<(string Name, string Value)>? selectors = null) =>
        Make(resourceUri, Actions.Get, selectors, "");

    /// <summary>WS-Transfer <c>Delete</c> of the instance with <paramref name="selectors"/>.</summary>
    public static Request Delete(string resourceUri, IReadOnlyList<(string Name, string Value)>? selectors = null) =>
        Make(resourceUri, Actions.Delete, selectors, "");

    /// <summary>WS-Transfer <c>Put</c>: replaces the instance with <paramref name="selectors"/> by
    /// <paramref name="instance"/> (see <see cref="CimXml.InstanceXml"/>).</summary>
    public static Request Put(
        string resourceUri,
        IReadOnlyList<(string Name, string Value)>? selectors,
        string instance) =>
        Make(resourceUri, Actions.Put, selectors, instance);

    /// <summary>WS-Transfer <c>Create</c> of <paramref name="instance"/> (see <see cref="CimXml.InstanceXml"/>).</summary>
    public static Request Create(string resourceUri, string instance) =>
        Make(resourceUri, Actions.Create, null, instance);

    /// <summary>An <c>xs:duration</c> of <paramref name="ms"/> milliseconds: <c>PT12.345S</c>.</summary>
    public static string Duration(uint ms) =>
        string.Create(CultureInfo.InvariantCulture, $"PT{ms / 1000}.{ms % 1000:D3}S");

    /// <summary>
    /// Reads an <c>xs:duration</c> of days, hours, minutes and seconds (<c>PT600S</c>, <c>P1DT2H</c>, <c>PT0.5S</c>) in
    /// milliseconds; null for years or months, a negative duration, or invalid text.
    /// </summary>
    public static ulong? ParseDuration(string text)
    {
        text = text.Trim();
        if (!text.StartsWith('P'))
        {
            return null;
        }

        text = text[1..];
        var t = text.IndexOf('T', StringComparison.Ordinal);
        var days = t < 0 ? text : text[..t];
        var time = t < 0 ? "" : text[(t + 1)..];
        ulong ms = 0;
        if (days.Length > 0)
        {
            if (!days.EndsWith('D') || ParseUnsigned(days[..^1]) is not { } d)
            {
                return null;
            }

            try
            {
                ms = checked(d * 86_400_000);
            }
            catch (OverflowException)
            {
                return null;
            }
        }

        var number = new StringBuilder();
        foreach (var c in time)
        {
            double unit;
            switch (c)
            {
                case 'H':
                    unit = 3_600_000.0;
                    break;
                case 'M':
                    unit = 60_000.0;
                    break;
                case 'S':
                    unit = 1000.0;
                    break;
                case >= '0' and <= '9' or '.':
                    number.Append(c);
                    continue;
                default:
                    return null;
            }

            var digits = number.ToString();
            number.Clear();
            if (!double.TryParse(digits, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var value))
            {
                return null;
            }

            // Rounded to milliseconds, saturating as Rust's `as u64` does.
            var rounded = Math.Round(value * unit, MidpointRounding.AwayFromZero);
            var part = rounded >= 18446744073709551615.0 ? ulong.MaxValue : (ulong)rounded;
            if (ulong.MaxValue - ms < part)
            {
                return null;
            }

            ms += part;
        }

        return number.Length == 0 && text != "T" ? ms : null;
    }

    /// <summary>A decimal number with an optional leading <c>+</c>, as Rust's <c>u64::from_str</c> reads it.</summary>
    private static ulong? ParseUnsigned(string text)
    {
        var digits = text.StartsWith('+') ? text[1..] : text;
        return digits.Length > 0
            && ulong.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
                ? value
                : null;
    }

    internal static string Num(uint value) => value.ToString(CultureInfo.InvariantCulture);

    /// <summary>WS-Enumeration <c>Enumerate</c> of all the instances of the class at <paramref name="resourceUri"/>.</summary>
    public static Request Enumerate(string resourceUri, uint maxElements) =>
        Make(
            resourceUri,
            Actions.Enumerate,
            null,
            $"<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{Num(maxElements)}</w:MaxElements></n:Enumerate>");

    /// <summary>WS-Enumeration <c>Pull</c> of up to <paramref name="maxElements"/> more results.
    /// <paramref name="resourceUri"/> is that of the <c>Enumerate</c>.</summary>
    public static Request Pull(string resourceUri, string context, uint maxElements) =>
        Make(
            resourceUri,
            Actions.Pull,
            null,
            $"<n:Pull><n:EnumerationContext>{Xml.Escape(context)}</n:EnumerationContext><n:MaxElements>{Num(maxElements)}</n:MaxElements></n:Pull>");

    /// <summary>WS-Eventing <c>Renew</c> of a subscription for <paramref name="expiresMs"/> more milliseconds, addressed
    /// to its subscription manager.</summary>
    public static Request Renew(SubscriptionManager manager, uint expiresMs)
    {
        var request = Unsubscribe(manager);
        request.Action = Actions.Renew;
        request.Body =
            $"<e:Renew xmlns:e=\"{Ns.Eventing}\"><e:Expires>{Duration(expiresMs)}</e:Expires></e:Renew>";
        return request;
    }

    /// <summary>WS-Enumeration <c>Pull</c> of the events of a pull-mode subscription: waits at most
    /// <paramref name="maxTimeMs"/> milliseconds for up to <paramref name="maxElements"/> events. A <c>w:TimedOut</c>
    /// fault means no event came.</summary>
    public static Request PullEvents(string resourceUri, string context, uint maxElements, uint maxTimeMs) =>
        Make(
            resourceUri,
            Actions.Pull,
            null,
            $"<n:Pull><n:EnumerationContext>{Xml.Escape(context)}</n:EnumerationContext><n:MaxTime>{Duration(maxTimeMs)}</n:MaxTime><n:MaxElements>{Num(maxElements)}</n:MaxElements></n:Pull>");

    /// <summary>WS-Eventing <c>Unsubscribe</c>, addressed to the subscription manager of a <c>SubscribeResponse</c>.</summary>
    public static Request Unsubscribe(SubscriptionManager manager)
    {
        var request = Make(
            manager.ResourceUri,
            Actions.Unsubscribe,
            null,
            $"<e:Unsubscribe xmlns:e=\"{Ns.Eventing}\"/>");
        request.Selectors = [.. manager.Selectors];
        if (manager.Identifier is not null)
        {
            request.Headers.Add(
                $"<e:Identifier xmlns:e=\"{Ns.Eventing}\">{Xml.Escape(manager.Identifier)}</e:Identifier>");
        }

        return request;
    }

    /// <summary>WS-Enumeration <c>Release</c> of an enumeration not read to its end.</summary>
    public static Request Release(string resourceUri, string context) =>
        Make(
            resourceUri,
            Actions.Release,
            null,
            $"<n:Release><n:EnumerationContext>{Xml.Escape(context)}</n:EnumerationContext></n:Release>");
}
