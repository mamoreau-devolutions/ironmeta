using System.Globalization;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Server;

/// <summary>A request, with the header blocks that the server reads.</summary>
internal sealed record WmiMessage
{
    public required string Action { get; init; }

    public required string ResourceUri { get; init; }

    public required string MessageId { get; init; }

    public required List<(string Name, string Value)> Selectors { get; init; }

    /// <summary>The <c>e:Identifier</c> of an <c>Unsubscribe</c>.</summary>
    public required string Identifier { get; init; }

    public required List<(string Name, string Value)> Options { get; init; }

    /// <summary>The octets that the response may have.</summary>
    public required long? MaxEnvelopeSize { get; init; }

    public required Element Body { get; init; }

    /// <summary>The method that the action calls; null when it is another action.</summary>
    public required string? Method { get; init; }

    /// <summary>The resource of a query, whose text names the class.</summary>
    private const string AllCimClasses = "http://schemas.dmtf.org/wbem/wscim/1/*";

    /// <exception cref="WsManFaultException">The envelope is malformed.</exception>
    public static WmiMessage Parse(string envelope)
    {
        Element root;
        try
        {
            root = Xml.Parse(envelope);
        }
        catch (WsManException e)
        {
            throw Faults.Invalid(e.Message);
        }

        var header = root.Child("Header") ?? throw Faults.Invalid("no s:Header");
        var body = root.Child("Body") ?? throw Faults.Invalid("no s:Body");
        string? Text(string name) => header.Child(name)?.Text.Trim();
        var action = Text("Action") ?? throw Faults.Invalid("no a:Action");
        var resourceUri = Text("ResourceURI") ?? "";
        var method = MethodOf(action, resourceUri);
        var selectors = KeysOf(header.Child("SelectorSet"));
        var cimClass = resourceUri == AllCimClasses ? "*"
            : WmiInspect.StandardClass(resourceUri);
        if (cimClass is not null)
        {
            // The DMTF URIs, as the CIM cmdlets of Windows send them: the namespace is a selector.
            var index = selectors.FindIndex(s => AsciiCase.Equals(s.Name, "__cimnamespace"));
            var ns = index < 0 ? "root/cimv2" : selectors[index].Value;
            if (index >= 0)
            {
                selectors.RemoveAt(index);
            }

            resourceUri = WmiRequest.WmiResourceUri(ns, cimClass);
        }
        else if (resourceUri.StartsWith(WmiRequest.WmiResourcePrefix, StringComparison.Ordinal))
        {
            // They send it with these URIs too, which have the namespace already.
            selectors.RemoveAll(s => AsciiCase.Equals(s.Name, "__cimnamespace"));
        }

        return new WmiMessage
        {
            Action = action,
            Method = method,
            ResourceUri = resourceUri,
            MessageId = Text("MessageID") ?? "",
            Selectors = selectors,
            Identifier = Text("Identifier") ?? "",
            Options = Named(header.Child("OptionSet"), "Option"),
            MaxEnvelopeSize = ulong.TryParse(
                Text("MaxEnvelopeSize"),
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out var size)
                    ? (long)Math.Min(size, long.MaxValue)
                    : null,
            Body = body,
        };
    }

    public string? Selector(string name)
    {
        var index = Selectors.FindIndex(s => AsciiCase.Equals(s.Name, name));
        return index < 0 ? null : Selectors[index].Value;
    }

    /// <summary>The namespace and class of the resource URI; the class is <c>*</c> for a query.</summary>
    public (string Namespace, string Class) Resource()
    {
        var separator = ResourceUri.LastIndexOf('/');
        return ResourceUri.StartsWith(WmiRequest.WmiResourcePrefix, StringComparison.Ordinal)
            && separator >= WmiRequest.WmiResourcePrefix.Length
                ? (ResourceUri[WmiRequest.WmiResourcePrefix.Length..separator], ResourceUri[(separator + 1)..])
                : throw Faults.Sender(
                    "a:DestinationUnreachable",
                    "The resource URI is missing or it has an incorrect format.",
                    0x8033_8000);
    }

    /// <summary>The instance, or the parameters, in the body; null when it is empty.</summary>
    public Instance? BodyInstance() => Body.Children is [var first, ..] ? Instance.FromElement(first) : null;

    /// <summary>The method of an action below the resource URI as the client sent it, which may be the DMTF one.</summary>
    private static string? MethodOf(string action, string resourceUri) =>
        resourceUri.Length > 0
        && action.StartsWith(resourceUri, StringComparison.Ordinal)
        && action.Length > resourceUri.Length + 1
        && action[resourceUri.Length] == '/'
            ? action[(resourceUri.Length + 1)..]
            : null;

    /// <summary>The selectors, those that are references as paths.</summary>
    private static List<(string Name, string Value)> KeysOf(Element? set) =>
        set is null ? [] : [.. set.ChildrenNamed("Selector").Select(e => (
            e.Attribute("Name") ?? "",
            e.Child("EndpointReference") is { } epr && Reference.FromElement(epr) is { } reference ? reference.ToPath() : e.Text))];

    private static List<(string Name, string Value)> Named(Element? set, string name) =>
        set is null ? [] : [.. set.ChildrenNamed(name).Select(e => (e.Attribute("Name") ?? "", e.Text))];
}
