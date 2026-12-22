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
            WsManCode = wsman?.Attribute("Code") is { } code ? ParseCode(code) : null,
            Message = string.IsNullOrEmpty(message) ? null : message,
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

    private static Instance FirstChild(Element body, string what) =>
        body.Children.Count > 0
            ? global::Devolutions.IronWmi.WsMan.Instance.FromElement(body.Children[0])
            : throw WsManException.Protocol($"empty {what} response");

    /// <summary>The instance of a <c>Get</c> or <c>Put</c> response.</summary>
    public static Instance Instance(string document) => FirstChild(Body(document), "Get");

    /// <summary>The output parameters of a method call (<c>Method_OUTPUT</c>).</summary>
    public static Instance MethodOutput(string document) => FirstChild(Body(document), "method");

    /// <summary>The reference of the instance made by a <c>Create</c> (<c>t:ResourceCreated</c>).</summary>
    public static Reference Created(string document)
    {
        var body = Body(document);
        return (body.Child("ResourceCreated") is { } created ? Reference.FromElement(created) : null)
            ?? throw WsManException.Protocol("Create response without t:ResourceCreated");
    }

    /// <summary>The <c>RenewResponse</c> of a <c>Renew</c>: the new lifetime of the subscription in milliseconds, if the
    /// server says.</summary>
    public static ulong? Renewed(string document)
    {
        var body = Body(document);
        var response = body.Child("RenewResponse") ?? throw WsManException.Protocol("expected RenewResponse");
        return Expires(response);
    }

    /// <summary>The events of a <c>Pull</c> on a subscription; a <c>w:TimedOut</c> fault gives no event. The enumeration
    /// context may change: pull next with the returned one.</summary>
    public static EnumerationPage Events(string document, string context)
    {
        try
        {
            return EnumerationPage.Decode(document);
        }
        catch (WsManFaultException e) when (e.Fault.Subcode?.EndsWith("TimedOut", StringComparison.Ordinal) == true)
        {
            return new EnumerationPage { Context = context };
        }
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

/// <summary>A page of an enumeration: the response of <c>Enumerate</c> (optimized) or <c>Pull</c>.</summary>
public sealed class EnumerationPage
{
    /// <summary>
    /// The pages in a row with no items and a context that a client pulls before giving up on an enumeration: a server
    /// answering every <c>Pull</c> with an empty page would otherwise keep the client pulling forever (WinRM answers a
    /// <c>Pull</c> with no items in time with a <c>w:TimedOut</c> fault instead).
    /// </summary>
    public const uint MaxEmptyPages = 64;

    /// <summary>The items.</summary>
    public List<Instance> Items { get; set; } = [];

    /// <summary>The context for the next <c>Pull</c>; null once the enumeration ended.</summary>
    public string? Context { get; set; }

    /// <summary>Counts this page in <paramref name="empty"/>, the pages in a row with no items.</summary>
    /// <exception cref="WsManException">A context has followed <see cref="MaxEmptyPages"/> empty pages.</exception>
    public void CheckProgress(ref uint empty)
    {
        if (Items.Count > 0 || Context is null)
        {
            empty = 0;
            return;
        }

        empty++;
        if (empty > MaxEmptyPages)
        {
            throw WsManException.Protocol($"the server sent {MaxEmptyPages} empty enumeration pages in a row");
        }
    }

    /// <summary>Reads an <c>EnumerateResponse</c> or a <c>PullResponse</c>.</summary>
    public static EnumerationPage Decode(string document)
    {
        var body = Response.Body(document);
        var response = body.Children.FirstOrDefault(c => c.Name is "EnumerateResponse" or "PullResponse")
            ?? throw WsManException.Protocol("expected EnumerateResponse or PullResponse");
        var ended = response.Child("EndOfSequence") is not null;
        var items = new List<Instance>();
        if (response.Child("Items") is { } list)
        {
            foreach (var child in list.Children)
            {
                if (Item(child) is { } item)
                {
                    items.Add(item);
                }
            }
        }

        var context = response.Child("EnumerationContext")?.Text.Trim();
        return new EnumerationPage
        {
            Items = items,
            Context = !ended && !string.IsNullOrEmpty(context) ? context : null,
        };
    }

    /// <summary>
    /// One enumeration item: an instance; with <c>EnumerateObjectAndEPR</c> a <c>w:Item</c> holding the instance and its
    /// <c>a:EndpointReference</c>; with <c>EnumerateEPR</c> a bare <c>a:EndpointReference</c> (or a <c>w:Item</c> holding
    /// only one), read as an instance without properties whose class comes from the reference.
    /// </summary>
    private static Instance? Item(Element element)
    {
        static Instance? ReferenceOnly(Element element) =>
            Reference.FromElement(element) is { } reference
                ? new Instance { ClassName = reference.ClassName, Reference = reference }
                : null;

        switch (element.Name)
        {
            case "EndpointReference":
                return ReferenceOnly(element);
            case "Item":
                break;
            default:
                return Instance.FromElement(element);
        }

        var obj = element.Children.FirstOrDefault(c => c.Name != "EndpointReference");
        if (obj is null)
        {
            return element.Child("EndpointReference") is { } epr ? ReferenceOnly(epr) : null;
        }

        var instance = Instance.FromElement(obj);
        instance.Reference = element.Child("EndpointReference") is { } reference ? Reference.FromElement(reference) : null;
        return instance;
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
