using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.WsCim;

/// <summary>Response envelopes that hold CIM instances.</summary>
public static class WmiResponse
{
    private static Instance FirstChild(Element body, string what) =>
        body.Children.Count > 0
            ? global::Devolutions.IronWmi.WsCim.Instance.FromElement(body.Children[0])
            : throw WsManException.Protocol($"empty {what} response");

    /// <summary>The instance of a <c>Get</c> or <c>Put</c> response.</summary>
    public static Instance Instance(string document) => FirstChild(Response.Body(document), "Get");

    /// <summary>The output parameters of a method call (<c>Method_OUTPUT</c>).</summary>
    public static Instance MethodOutput(string document) => FirstChild(Response.Body(document), "method");

    /// <summary>The reference of the instance made by a <c>Create</c> (<c>t:ResourceCreated</c>).</summary>
    public static Reference Created(string document)
    {
        var body = Response.Body(document);
        return (body.Child("ResourceCreated") is { } created ? Reference.FromElement(created) : null)
            ?? throw WsManException.Protocol("Create response without t:ResourceCreated");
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
