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
/// (<c>xs:int</c>, <c>xs:boolean</c>, <c>xs:string</c>, ...). For a CIM/WMI resource, Windows adds the options named
/// <c>wmi:&lt;name&gt;</c> to the <c>IWbemContext</c> of the call under <c>&lt;name&gt;</c>, and groups the values of
/// the options named <c>wmiarray:&lt;name&gt;</c> into an array.
/// </summary>
/// <param name="Name">The option name.</param>
/// <param name="Value">The option value.</param>
/// <param name="TypeName">The <c>Type</c> attribute, such as <c>xs:int</c>.</param>
public sealed record WsOption(string Name, string Value, string? TypeName = null)
{
    /// <summary>An option of type <paramref name="typeName"/> (<c>xs:int</c>, <c>xs:boolean</c>, ...).</summary>
    public static WsOption Typed(string name, string value, string typeName) => new(name, value, typeName);

    /// <summary>The <c>wmi:</c> option for the WMI context property <paramref name="name"/>
    /// (<c>__ProviderArchitecture</c>, say), typed from its value.</summary>
    public static WsOption WmiInt(string name, int value) =>
        Typed($"wmi:{name}", value.ToString(CultureInfo.InvariantCulture), "xs:int");

    /// <summary>The <c>wmi:</c> option for a boolean WMI context property.</summary>
    public static WsOption WmiBool(string name, bool value) =>
        Typed($"wmi:{name}", value ? "true" : "false", "xs:boolean");

    /// <summary>The <c>wmi:</c> option for a string WMI context property.</summary>
    public static WsOption WmiString(string name, string value) => Typed($"wmi:{name}", value, "xs:string");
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
}

/// <summary>What an association query returns, like WQL <c>ASSOCIATORS OF</c> and <c>REFERENCES OF</c>.</summary>
public enum AssociationKind
{
    /// <summary>The instances associated with the object (<c>wsmb:AssociatedInstances</c>).</summary>
    Associators,

    /// <summary>The association instances that refer to the object (<c>wsmb:AssociationInstances</c>).</summary>
    References,
}

/// <summary>The optional conditions of an association query (DSP0227 8.2.1): each one left null is not applied.</summary>
public sealed record AssociationFilter
{
    /// <summary>The association class through which the instances are associated (associators only; for references,
    /// use <see cref="ResultClass"/>).</summary>
    public string? AssociationClass { get; init; }

    /// <summary>The role of the object in the association.</summary>
    public string? Role { get; init; }

    /// <summary>The class of the results: the associated class, or for references the association class.</summary>
    public string? ResultClass { get; init; }

    /// <summary>The role of the results in the association (associators only).</summary>
    public string? ResultRole { get; init; }
}

/// <summary>What each item of an enumeration holds (DSP0226 8.7, <c>w:EnumerationMode</c>).</summary>
public enum EnumerationMode
{
    /// <summary>The objects.</summary>
    Objects,

    /// <summary>The objects with their endpoint references (<c>EnumerateObjectAndEPR</c>).</summary>
    ObjectsAndReferences,

    /// <summary>Only the endpoint references (<c>EnumerateEPR</c>).</summary>
    References,
}

/// <summary>The options of an <c>Enumerate</c> (<see cref="Request.EnumerateWith"/>).</summary>
public sealed record EnumerateOptions
{
    /// <summary>The most items per response.</summary>
    public uint MaxElements { get; init; } = 32;

    /// <summary>Whether the <c>EnumerateResponse</c> already holds the first items (<c>w:OptimizeEnumeration</c>), saving
    /// a round trip.</summary>
    public bool Optimize { get; init; } = true;

    /// <summary>What each item holds.</summary>
    public EnumerationMode Mode { get; init; } = EnumerationMode.Objects;

    /// <summary>A WQL filter; null enumerates the class of the resource URI.</summary>
    public string? Wql { get; init; }

    /// <summary>How long the server keeps the enumeration context between pulls (<c>n:Expires</c>), in milliseconds.
    /// WinRM refuses it (<c>w:UnsupportedFeature</c>).</summary>
    public uint? ExpiresMs { get; init; }
}

/// <summary>
/// One request ([MS-WSMV] 3.1.4, DSP0226): header fields and body. The static methods build the WS-Transfer,
/// WS-Enumeration, WS-Eventing and custom action (method) requests.
/// </summary>
public sealed class Request
{
    /// <summary>The filter dialect of WQL queries ([MS-WSMV] 2.2.4.15).</summary>
    public const string WqlDialect = "http://schemas.microsoft.com/wbem/wsman/1/WQL";

    /// <summary>The resource URI prefix of WMI classes ([MS-WSMV] 2.2.4.40).</summary>
    public const string WmiResourcePrefix = "http://schemas.microsoft.com/wbem/wsman/1/wmi/";

    /// <summary>The resource URI of class definitions in CIM-XML ([MS-WSMV] 3.1.4.1.38, DSP0227 15.4).</summary>
    public const string CimXmlSchemaUri = "http://schemas.dmtf.org/wbem/cim-xml/2/cim-schema/2/*";

    /// <summary>The association query dialect of the WS-Management CIM binding (DSP0227 8.2), which WinRM supports on CIM
    /// resource URIs ([MS-WSMV] 3.1.4.1.13).</summary>
    public const string AssociationDialect = "http://schemas.dmtf.org/wbem/wsman/1/cimbinding/associationFilter";

    /// <summary>The namespace of the WS-Management CIM binding elements (<c>wsmb</c>).</summary>
    public const string CimBinding = "http://schemas.dmtf.org/wbem/wsman/1/cimbinding.xsd";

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

    /// <summary>
    /// The resource URI of a WMI class: <paramref name="ns"/> with <c>\</c> or <c>/</c> separators, such as
    /// <c>root\cimv2</c>. A class of <c>*</c> addresses the whole namespace, as WQL enumerations need.
    /// </summary>
    public static string WmiResourceUri(string ns, string className) =>
        $"{WmiResourcePrefix}{ns.Replace('\\', '/').Trim('/')}/{className}";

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
            .Append("<a:Action s:mustUnderstand=\"true\">").Append(Xml.Escape(Action)).Append("</a:Action>")
            .Append("<w:MaxEnvelopeSize s:mustUnderstand=\"true\">")
            .Append(settings.MaxEnvelopeSize.ToString(CultureInfo.InvariantCulture))
            .Append("</w:MaxEnvelopeSize>")
            .Append("<a:MessageID>").Append(Xml.Escape(messageId)).Append("</a:MessageID>")
            .Append("<w:Locale xml:lang=\"").Append(locale).Append("\" s:mustUnderstand=\"false\"/>")
            .Append("<p:DataLocale xml:lang=\"").Append(locale).Append("\" s:mustUnderstand=\"false\"/>")
            .Append("<w:OperationTimeout>PT").Append(settings.OperationTimeout.ToString(CultureInfo.InvariantCulture))
            .Append(".000S</w:OperationTimeout>");
        if (Selectors.Count > 0)
        {
            x.Append("<w:SelectorSet>");
            foreach (var (name, value) in Selectors)
            {
                x.Append("<w:Selector Name=\"").Append(Xml.Escape(name)).Append("\">")
                    .Append(Xml.Escape(value)).Append("</w:Selector>");
            }

            x.Append("</w:SelectorSet>");
        }

        var options = Options
            .Concat(settings.Options.Where(o => !Options.Any(own => own.Name == o.Name)))
            .ToList();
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

    private static Request Make(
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

    /// <summary>WS-Transfer <c>Get</c> of the definition of <paramref name="className"/> in <paramref name="ns"/>
    /// (<c>root\cimv2</c>), in CIM-XML, with its qualifiers and inherited properties.</summary>
    public static Request GetClass(string ns, string className)
    {
        var request = Make(
            CimXmlSchemaUri,
            Actions.Get,
            [("__cimnamespace", ns.Replace('\\', '/').Trim('/')), ("ClassName", className)],
            "");
        request.Options =
        [
            new WsOption("IncludeQualifiers", "true"),
            new WsOption("IncludeInheritedElements", "true"),
        ];
        return request;
    }

    /// <summary>WS-Transfer <c>Delete</c> of the instance with <paramref name="selectors"/>.</summary>
    public static Request Delete(string resourceUri, IReadOnlyList<(string Name, string Value)>? selectors = null) =>
        Make(resourceUri, Actions.Delete, selectors, "");

    /// <summary>WS-Transfer <c>Put</c>: replaces the instance with <paramref name="selectors"/> by
    /// <paramref name="instance"/> (see <see cref="Cim.InstanceXml"/>).</summary>
    public static Request Put(
        string resourceUri,
        IReadOnlyList<(string Name, string Value)>? selectors,
        string instance) =>
        Make(resourceUri, Actions.Put, selectors, instance);

    /// <summary>WS-Transfer <c>Create</c> of <paramref name="instance"/> (see <see cref="Cim.InstanceXml"/>).</summary>
    public static Request Create(string resourceUri, string instance) =>
        Make(resourceUri, Actions.Create, null, instance);

    /// <summary>WS-Enumeration <c>Enumerate</c> of the WQL query <paramref name="query"/> in <paramref name="ns"/>, with
    /// the first <paramref name="maxElements"/> results in the response (<c>w:OptimizeEnumeration</c>).</summary>
    public static Request EnumerateWql(string ns, string query, uint maxElements) =>
        Make(
            WmiResourceUri(ns, "*"),
            Actions.Enumerate,
            null,
            $"<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{Num(maxElements)}</w:MaxElements><w:Filter Dialect=\"{WqlDialect}\">{Xml.Escape(query)}</w:Filter></n:Enumerate>");

    /// <summary>WS-Enumeration <c>Enumerate</c> of the instances associated with <paramref name="obj"/>, or of the
    /// associations that refer to it, in <paramref name="ns"/> (DSP0227 8.2).</summary>
    public static Request EnumerateAssociated(
        string ns,
        Reference obj,
        AssociationKind kind,
        AssociationFilter filter,
        uint maxElements)
    {
        var conditions = new StringBuilder();
        void Condition(string name, string? value)
        {
            if (value is not null)
            {
                conditions.Append("<b:").Append(name).Append('>').Append(Xml.Escape(value))
                    .Append("</b:").Append(name).Append('>');
            }
        }

        string element;
        if (kind == AssociationKind.Associators)
        {
            Condition("AssociationClassName", filter.AssociationClass);
            Condition("Role", filter.Role);
            Condition("ResultClassName", filter.ResultClass);
            Condition("ResultRole", filter.ResultRole);
            element = "AssociatedInstances";
        }
        else
        {
            Condition("ResultClassName", filter.ResultClass);
            Condition("Role", filter.Role);
            element = "AssociationInstances";
        }

        return Make(
            WmiResourceUri(ns, "*"),
            Actions.Enumerate,
            null,
            $"<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{Num(maxElements)}</w:MaxElements><w:Filter Dialect=\"{AssociationDialect}\"><b:{element} xmlns:b=\"{CimBinding}\"><b:Object>{obj.EprXml()}</b:Object>{conditions}</b:{element}></w:Filter></n:Enumerate>");
    }

    /// <summary><see cref="EnumerateWql"/> in <c>EnumerateObjectAndEPR</c> mode (DSP0226 8.7, [MS-WSMV] 3.1.4.1.17):
    /// each item also carries the endpoint reference of its instance, in <see cref="Instance.Reference"/>.</summary>
    public static Request EnumerateWqlWithReferences(string ns, string query, uint maxElements) =>
        Make(
            WmiResourceUri(ns, "*"),
            Actions.Enumerate,
            null,
            $"<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{Num(maxElements)}</w:MaxElements><w:EnumerationMode>EnumerateObjectAndEPR</w:EnumerationMode><w:Filter Dialect=\"{WqlDialect}\">{Xml.Escape(query)}</w:Filter></n:Enumerate>");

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

    private static string Num(uint value) => value.ToString(CultureInfo.InvariantCulture);

    /// <summary>WS-Enumeration <c>Enumerate</c> at <paramref name="resourceUri"/> with <paramref name="options"/>; for a
    /// WQL filter, the resource URI is the all-classes one of the namespace (<c>WmiResourceUri(ns, "*")</c>).</summary>
    public static Request EnumerateWith(string resourceUri, EnumerateOptions options)
    {
        var body = new StringBuilder("<n:Enumerate>");
        if (options.ExpiresMs is { } ms)
        {
            body.Append("<n:Expires>").Append(Duration(ms)).Append("</n:Expires>");
        }

        if (options.Optimize)
        {
            body.Append("<w:OptimizeEnumeration/><w:MaxElements>").Append(Num(options.MaxElements))
                .Append("</w:MaxElements>");
        }

        switch (options.Mode)
        {
            case EnumerationMode.ObjectsAndReferences:
                body.Append("<w:EnumerationMode>EnumerateObjectAndEPR</w:EnumerationMode>");
                break;
            case EnumerationMode.References:
                body.Append("<w:EnumerationMode>EnumerateEPR</w:EnumerationMode>");
                break;
            default:
                break;
        }

        if (options.Wql is not null)
        {
            body.Append("<w:Filter Dialect=\"").Append(WqlDialect).Append("\">").Append(Xml.Escape(options.Wql))
                .Append("</w:Filter>");
        }

        body.Append("</n:Enumerate>");
        return Make(resourceUri, Actions.Enumerate, null, body.ToString());
    }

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

    /// <summary>WS-Eventing <c>Subscribe</c> to the WQL event query <paramref name="query"/> in <paramref name="ns"/> (the
    /// all-classes resource URI, DSP0227 10.2.1.1), with pull delivery: read the events with <see cref="PullEvents"/>,
    /// end with <see cref="Unsubscribe"/>.</summary>
    public static Request SubscribeWql(string ns, string query) => SubscribeWqlExpiring(ns, query, null);

    /// <summary><see cref="SubscribeWql"/> for a subscription that ends after <paramref name="expiresMs"/> milliseconds
    /// unless renewed (<see cref="Renew"/>); null lets the server choose.</summary>
    public static Request SubscribeWqlExpiring(string ns, string query, uint? expiresMs)
    {
        var expires = expiresMs is { } ms ? $"<e:Expires>{Duration(ms)}</e:Expires>" : "";
        return Make(
            WmiResourceUri(ns, "*"),
            Actions.Subscribe,
            null,
            $"<e:Subscribe xmlns:e=\"{Ns.Eventing}\"><e:Delivery Mode=\"{PullDelivery}\"></e:Delivery>{expires}<w:Filter Dialect=\"{WqlDialect}\">{Xml.Escape(query)}</w:Filter></e:Subscribe>");
    }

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

    /// <summary>The custom action that calls <paramref name="method"/> on the class at <paramref name="resourceUri"/> (no
    /// selectors: a static method) or on one of its instances, with the input parameters <paramref name="parameters"/>
    /// ([MS-WSMV] 3.1.4.1.32).</summary>
    public static Request Invoke(
        string resourceUri,
        IReadOnlyList<(string Name, string Value)>? selectors,
        string method,
        IReadOnlyList<(string Name, Value Value)> parameters)
    {
        var body = Cim.PropertiesXml($"{method}_INPUT", resourceUri, parameters);
        var request = Make(resourceUri, $"{resourceUri}/{method}", selectors, body);

        // Without this option (which PowerShell's CIM cmdlets send), WMI rejects embedded instances in input parameters
        // with "invalid parameter".
        request.Options = [new WsOption("msftwinrm:UsePreciseArrays", "true")];
        return request;
    }
}
