using System.Globalization;

namespace Devolutions.IronWmi.WsMan;

/// <summary>Response envelopes: faults, WS-Transfer, WS-Enumeration and method outputs.</summary>
public static class Response
{
    /// <summary>The <c>s:Body</c> of a response.</summary>
    /// <exception cref="WsManFaultException">The response is a SOAP fault.</exception>
    /// <exception cref="WsManException">The response is malformed.</exception>
    public static Element Body(string document)
    {
        var envelope = Xml.Parse(document);
        if (envelope.Name != "Envelope")
        {
            throw WsManException.Protocol($"expected s:Envelope, got {envelope.Name}");
        }

        var body = envelope.Child("Body") ?? throw WsManException.Protocol("no s:Body");
        if (body.Child("Fault") is { } fault)
        {
            throw new WsManFaultException(ParseFault(fault));
        }

        return body;
    }

    private static Fault ParseFault(Element fault)
    {
        string? Text(params ReadOnlySpan<string> path) => fault.Path(path)?.Text.Trim();
        var detail = fault.Child("Detail");
        var wsman = detail?.Child("WSManFault");
        var wmiError = detail?.Child("MSFT_WmiError");
        var message = (wsman?.Child("Message")?.DeepText() ?? wmiError?.Child("Message")?.Text)?.Trim();
        return new Fault
        {
            Code = Text("Code", "Value") ?? "",
            Subcode = Text("Code", "Subcode", "Value"),
            Reason = Text("Reason", "Text") ?? "",
            WsManCode = (wsman?.Attribute("Code") ?? wmiError?.Child("error_Code")?.Text.Trim()) is { } code ? ParseCode(code) : null,
            Message = string.IsNullOrEmpty(message) ? null : message,
            CimError = wmiError?.Child("CIMStatusCode")?.Text.Trim() is { } status && ParseCode(status) is { } number
                && wmiError.Child("MessageID")?.Text.Trim() is { } id
                    ? new CimError(number, id)
                    : null,
        };
    }

    /// <summary>A <c>u32</c> in decimal, or in hexadecimal after <c>0x</c>, with an optional <c>+</c> as Rust reads
    /// them.</summary>
    private static uint? ParseCode(string code)
    {
        var hex = code.StartsWith("0x", StringComparison.Ordinal);
        var digits = hex ? code[2..] : code;
        if (digits.StartsWith('+'))
        {
            digits = digits[1..];
        }

        if (digits.Length == 0 || digits[0] is '+' or '-')
        {
            return null;
        }

        return uint.TryParse(
            digits,
            hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None,
            CultureInfo.InvariantCulture,
            out var value)
            ? value
            : null;
    }

    /// <summary>The <c>RenewResponse</c> of a <c>Renew</c>: the new lifetime of the subscription in milliseconds, if the
    /// server says.</summary>
    public static ulong? Renewed(string document)
    {
        var body = Body(document);
        var response = body.Child("RenewResponse") ?? throw WsManException.Protocol("expected RenewResponse");
        return Expires(response);
    }

    internal static ulong? Expires(Element response) =>
        response.Child("Expires") is { } expires ? Request.ParseDuration(expires.Text) : null;
}

/// <summary>An <c>IdentifyResponse</c> (DSP0226 11): what the WS-Management service is.</summary>
public sealed record Identity
{
    /// <summary>The supported protocol versions, such as <c>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</c>.</summary>
    public List<string> ProtocolVersions { get; init; } = [];

    /// <summary><c>Microsoft Corporation</c> for WinRM.</summary>
    public string ProductVendor { get; init; } = "";

    /// <summary>For WinRM <c>OS: 10.0.20348 SP: 0.0 Stack: 3.0</c> (<c>OS: 0.0.0 SP: 0.0 Stack: 3.0</c>
    /// unauthenticated).</summary>
    public string ProductVersion { get; init; } = "";

    /// <summary>The enabled security profiles, such as <c>.../secprofile/http/spnego-kerberos</c>; WinRM gives them only
    /// to an authenticated request.</summary>
    public List<string> SecurityProfiles { get; init; } = [];

    /// <summary>Reads an <c>IdentifyResponse</c>.</summary>
    public static Identity Decode(string document)
    {
        var body = Response.Body(document);
        var response = body.Child("IdentifyResponse")
            ?? throw WsManException.Protocol("no wsmid:IdentifyResponse");
        string Text(string name) => response.Child(name)?.Text.Trim() ?? "";
        return new Identity
        {
            ProtocolVersions = response.ChildrenNamed("ProtocolVersion").Select(e => e.Text.Trim()).ToList(),
            ProductVendor = Text("ProductVendor"),
            ProductVersion = Text("ProductVersion"),
            SecurityProfiles = response.Child("SecurityProfiles")?.ChildrenNamed("SecurityProfileName")
                .Select(e => e.Text.Trim()).ToList() ?? [],
        };
    }
}

/// <summary>The subscription manager of a subscription (<c>wse:SubscriptionManager</c>), to address
/// <c>Unsubscribe</c> to.</summary>
public sealed record SubscriptionManager
{
    /// <summary>The <c>a:Address</c>.</summary>
    public string Address { get; init; } = "";

    /// <summary>The <c>w:ResourceURI</c> reference parameter.</summary>
    public string ResourceUri { get; init; } = "";

    /// <summary>The <c>w:SelectorSet</c> reference parameter.</summary>
    public List<(string Name, string Value)> Selectors { get; init; } = [];

    /// <summary>The <c>wse:Identifier</c> reference parameter.</summary>
    public string? Identifier { get; init; }
}

/// <summary>The response of a pull-mode <c>Subscribe</c>.</summary>
public sealed record Subscription
{
    /// <summary>The subscription manager.</summary>
    public SubscriptionManager Manager { get; init; } = new();

    /// <summary>The enumeration context to pull the events with.</summary>
    public string Context { get; init; } = "";

    /// <summary>When the subscription ends unless renewed, in milliseconds from now (<c>e:Expires</c>), if the server
    /// says.</summary>
    public ulong? ExpiresMs { get; init; }

    /// <summary>Reads a <c>SubscribeResponse</c>.</summary>
    public static Subscription Decode(string document)
    {
        var body = Response.Body(document);
        var response = body.Child("SubscribeResponse") ?? throw WsManException.Protocol("expected SubscribeResponse");
        var manager = response.Child("SubscriptionManager")
            ?? throw WsManException.Protocol("SubscribeResponse without SubscriptionManager");

        // WS-Addressing 2004/08 has both reference parameters and reference properties.
        var parameters = manager.Child("ReferenceParameters") ?? manager.Child("ReferenceProperties");
        var context = response.Child("EnumerationContext")?.Text.Trim()
            ?? throw WsManException.Protocol("pull-mode SubscribeResponse without EnumerationContext");
        var identifier = manager.Child("ReferenceParameters")?.Child("Identifier")
            ?? manager.Child("ReferenceProperties")?.Child("Identifier");
        return new Subscription
        {
            Manager = new SubscriptionManager
            {
                Address = manager.Child("Address")?.Text.Trim() ?? "",
                ResourceUri = parameters?.Child("ResourceURI")?.Text.Trim() ?? "",
                Selectors = parameters?.Child("SelectorSet")?.ChildrenNamed("Selector")
                    .Select(s => (s.Attribute("Name") ?? "", s.Text)).ToList() ?? [],
                Identifier = identifier?.Text.Trim(),
            },
            Context = context,
            ExpiresMs = Response.Expires(response),
        };
    }
}
