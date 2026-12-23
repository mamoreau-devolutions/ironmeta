using System.Globalization;
using System.Text;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.WsCim;

/// <summary>The kind of a WS-Management operation.</summary>
public enum OperationKind
{
    /// <summary>WS-Transfer <c>Get</c>.</summary>
    Get,

    /// <summary>WS-Transfer <c>Put</c>.</summary>
    Put,

    /// <summary>WS-Transfer <c>Create</c>.</summary>
    Create,

    /// <summary>WS-Transfer <c>Delete</c>.</summary>
    Delete,

    /// <summary>WS-Enumeration <c>Enumerate</c>.</summary>
    Enumerate,

    /// <summary>WS-Enumeration <c>Pull</c>.</summary>
    Pull,

    /// <summary>WS-Enumeration <c>Release</c>.</summary>
    Release,

    /// <summary>WS-Eventing <c>Subscribe</c>.</summary>
    Subscribe,

    /// <summary>WS-Eventing <c>Unsubscribe</c>.</summary>
    Unsubscribe,

    /// <summary>A method call.</summary>
    Invoke,

    /// <summary><c>Identify</c> (DSP0226 11), whose envelope has no action.</summary>
    Identify,

    /// <summary>Any other action (WS-Eventing <c>Renew</c>, shell actions, ...).</summary>
    Other,
}

/// <summary>The WS-Management operation of a request.</summary>
/// <param name="Kind">The kind of operation.</param>
/// <param name="Method">For <see cref="OperationKind.Invoke"/>, the method name: the last segment of the action.</param>
public readonly record struct Operation(OperationKind Kind, string? Method = null)
{
    /// <summary>A method call of <paramref name="method"/>.</summary>
    public static Operation Invoke(string method) => new(OperationKind.Invoke, method);

    /// <summary>Whether the operation only reads: <c>Get</c>, <c>Enumerate</c>, <c>Pull</c>, <c>Release</c>,
    /// <c>Identify</c>. Methods, subscriptions and writes are not.</summary>
    public bool IsReadOnly => Kind is OperationKind.Get or OperationKind.Enumerate or OperationKind.Pull
        or OperationKind.Release or OperationKind.Identify;
}

/// <summary>The filter of an <c>Enumerate</c> or a <c>Subscribe</c>.</summary>
public abstract record RequestFilter
{
    private protected RequestFilter()
    {
    }

    /// <summary>A WQL query (data or event query).</summary>
    /// <param name="Query">The query.</param>
    public sealed record Wql(string Query) : RequestFilter;

    /// <summary>An association filter (DSP0227 8.2): the object, and the conditions.</summary>
    /// <param name="Kind">What the query returns.</param>
    /// <param name="Object">The object.</param>
    /// <param name="Filter">The conditions.</param>
    public sealed record Association(AssociationKind Kind, Reference Object, AssociationFilter Filter) : RequestFilter;

    /// <summary>Another dialect, with the filter's text.</summary>
    /// <param name="Dialect">The dialect URI.</param>
    /// <param name="Text">The text of the filter.</param>
    public sealed record Other(string Dialect, string Text) : RequestFilter;
}

/// <summary>What a request asks, read from its envelope, for a proxy or a gateway to check before it forwards the
/// request.</summary>
public sealed class RequestInfo
{
    /// <summary>The header blocks <see cref="Parse"/> reads.</summary>
    private static readonly string[] HeadersRead = ["Action", "ResourceURI", "SelectorSet", "OptionSet", "MessageID", "To"];

    /// <summary>The <c>a:Action</c> URI.</summary>
    public string Action { get; init; } = "";

    /// <summary>The operation.</summary>
    public Operation Operation { get; init; }

    /// <summary>The <c>w:ResourceURI</c>.</summary>
    public string ResourceUri { get; init; } = "";

    /// <summary>For a WMI resource URI, the namespace with <c>/</c> separators (<c>root/cimv2</c>) ...</summary>
    public string? Namespace { get; init; }

    /// <summary>... and the class (<c>*</c> for a namespace-wide query).</summary>
    public string? Class { get; init; }

    /// <summary>The <c>w:SelectorSet</c>, by name; a reference-valued selector as the object path it refers to.</summary>
    public List<(string Name, string Value)> Selectors { get; init; } = [];

    /// <summary>The filter of an <c>Enumerate</c> or a <c>Subscribe</c>.</summary>
    public RequestFilter? Filter { get; init; }

    /// <summary>The input parameters of a method call, by name, in their text form (an embedded object or a reference as
    /// its XML text content).</summary>
    public List<(string Name, string Value)> Arguments { get; init; } = [];

    /// <summary>The options (<c>w:OptionSet</c>): name and value, in order. <see cref="WmiContext"/> gives the WMI context
    /// Windows makes of them.</summary>
    public List<(string Name, string Value)> Options { get; init; } = [];

    /// <summary>The <c>a:MessageID</c>, which a refusal relates to.</summary>
    public string MessageId { get; init; } = "";

    /// <summary>The <c>a:To</c> address.</summary>
    public string To { get; init; } = "";

    /// <summary>
    /// The child of <paramref name="parent"/> with local name <paramref name="name"/>, refusing two. Names are compared
    /// without their namespace, so a policy reading the first of two (<c>x:Action</c> and <c>a:Action</c>) could judge
    /// another request than the one the server, which reads the right namespace, performs.
    /// </summary>
    private static Element? Single(Element parent, string name)
    {
        Element? first = null;
        foreach (var child in parent.Children)
        {
            if (child.Name == name)
            {
                if (first is not null)
                {
                    throw WsManException.Xml($"two {name} elements");
                }

                first = child;
            }
        }

        return first;
    }

    /// <summary>Reads the request envelope <paramref name="envelope"/>.</summary>
    /// <exception cref="WsManException">The envelope is malformed, or holds two of a header block it reads.</exception>
    public static RequestInfo Parse(string envelope)
    {
        var root = Xml.Parse(envelope);
        var header = Single(root, "Header") ?? throw WsManException.Xml("no s:Header");
        var body = Single(root, "Body") ?? throw WsManException.Xml("no s:Body");
        foreach (var name in HeadersRead)
        {
            Single(header, name);
        }

        string Text(string name) => header.Child(name)?.Text.Trim() ?? "";
        var action = Text("Action");
        var resourceUri = Text("ResourceURI");
        var selectors = Reference.ReadSelectors(header.Child("SelectorSet"));
        string? Selector(string wanted)
        {
            foreach (var (name, value) in selectors)
            {
                if (AsciiCase.Equals(name, wanted))
                {
                    return value;
                }
            }

            return null;
        }

        string? ns = null;
        string? className = null;
        if (resourceUri == WmiRequest.CimXmlSchemaUri)
        {
            // The definition of a class: the class is a selector, as is its namespace.
            ns = Selector("__cimnamespace") ?? "root/cimv2";
            className = Selector("ClassName") is { Length: > 0 } selected ? selected : null;
        }
        else if (resourceUri.StartsWith(WmiRequest.WmiResourcePrefix, StringComparison.Ordinal)
            && resourceUri[WmiRequest.WmiResourcePrefix.Length..] is var wmiPath
            && wmiPath.LastIndexOf('/') is var slash and >= 0)
        {
            ns = wmiPath[..slash];
            className = wmiPath[(slash + 1)..];
        }
        else if (WmiInspect.StandardClass(resourceUri) is { Length: > 0 } cimClass)
        {
            // WinRM serves the DMTF CIM URI of a class from the `__cimnamespace` selector, root/cimv2 without. The path is
            // read as the target reads it, `<namespace>/<class>` split at its last `/`: a class such as
            // `cimv2/Win32_Process` with `__cimnamespace=root` names Win32_Process in root/cimv2.
            var cimNamespace = Selector("__cimnamespace") ?? "root/cimv2";
            var path = $"{cimNamespace.Trim('/')}/{cimClass}";
            var last = path.LastIndexOf('/');
            ns = path[..last];
            className = path[(last + 1)..];
        }

        var operation = action switch
        {
            "" when body.Child("Identify") is not null => new Operation(OperationKind.Identify),
            Actions.Get => new Operation(OperationKind.Get),
            Actions.Put => new Operation(OperationKind.Put),
            Actions.Create => new Operation(OperationKind.Create),
            Actions.Delete => new Operation(OperationKind.Delete),
            Actions.Enumerate => new Operation(OperationKind.Enumerate),
            Actions.Pull => new Operation(OperationKind.Pull),
            Actions.Release => new Operation(OperationKind.Release),
            Actions.Subscribe => new Operation(OperationKind.Subscribe),
            Actions.Unsubscribe => new Operation(OperationKind.Unsubscribe),
            _ => MethodOf(action, resourceUri),
        };
        var filter = operation.Kind switch
        {
            OperationKind.Enumerate => body.Path("Enumerate", "Filter") is { } f ? ReadFilter(f) : null,
            OperationKind.Subscribe => body.Path("Subscribe", "Filter") is { } f ? ReadFilter(f) : null,
            _ => null,
        };
        var arguments = operation.Kind == OperationKind.Invoke
            && body.Child($"{operation.Method}_INPUT") is { } input
                ? input.Children.Select(argument => (argument.Name, argument.DeepText())).ToList()
                : [];
        return new RequestInfo
        {
            Action = action,
            Operation = operation,
            ResourceUri = resourceUri,
            Namespace = ns,
            Class = className,
            Selectors = selectors,
            Filter = filter,
            Arguments = arguments,
            Options = header.Child("OptionSet")?.ChildrenNamed("Option")
                .Select(o => (o.Attribute("Name") ?? "", o.Text)).ToList() ?? [],
            MessageId = Text("MessageID"),
            To = Text("To"),
        };
    }

    private static Operation MethodOf(string action, string resourceUri)
    {
        if (resourceUri.Length > 0
            && action.StartsWith(resourceUri, StringComparison.Ordinal)
            && action.Length > resourceUri.Length + 1
            && action[resourceUri.Length] == '/')
        {
            var method = action[(resourceUri.Length + 1)..];
            if (!method.Contains('/', StringComparison.Ordinal))
            {
                return Operation.Invoke(method);
            }
        }

        return new Operation(OperationKind.Other);
    }

    private static RequestFilter ReadFilter(Element filter)
    {
        var dialect = filter.Attribute("Dialect")?.Trim() ?? WmiRequest.WqlDialect;
        if (AsciiCase.Equals(dialect, WmiRequest.WqlDialect))
        {
            return new RequestFilter.Wql(filter.Text.Trim());
        }

        if (dialect == WmiRequest.AssociationDialect)
        {
            foreach (var (name, kind) in new[]
            {
                ("AssociatedInstances", AssociationKind.Associators),
                ("AssociationInstances", AssociationKind.References),
            })
            {
                if (filter.Child(name) is not { } element
                    || element.Child("Object") is not { } objectElement
                    || Reference.FromElement(objectElement) is not { } obj)
                {
                    continue;
                }

                string? Condition(string conditionName) => element.Child(conditionName)?.Text.Trim();
                return new RequestFilter.Association(
                    kind,
                    obj,
                    new AssociationFilter
                    {
                        AssociationClass = Condition("AssociationClassName"),
                        Role = Condition("Role"),
                        ResultClass = Condition("ResultClassName"),
                        ResultRole = Condition("ResultRole"),
                    });
            }
        }

        return new RequestFilter.Other(dialect, filter.DeepText());
    }

    /// <summary>The WMI context of the request (<see cref="WmiInspect.WmiContext"/> of its options): what the provider gets
    /// as its <c>IWbemContext</c>, such as <c>__ProviderArchitecture</c>.</summary>
    public List<(string Name, string Value)> WmiContext() => WmiInspect.WmiContext(Options);

    /// <summary>The WQL text of a query or event subscription.</summary>
    public string? Query() => Filter is RequestFilter.Wql wql ? wql.Query : null;

    /// <summary>
    /// The classes the request names, for a filter to decide on: the class of its resource URI (not <c>*</c>), the
    /// classes of its WQL query (<see cref="ObjectPath.QueryClasses"/>), and for an association filter the class of the
    /// object and the association and result classes. Without duplicates (compared without case).
    /// </summary>
    public List<string> Classes()
    {
        var classes = new List<string>();
        void Push(string? name)
        {
            if (!string.IsNullOrEmpty(name)
                && name != "*"
                && !classes.Any(c => AsciiCase.Equals(c, name)))
            {
                classes.Add(name);
            }
        }

        Push(Class);
        switch (Filter)
        {
            case RequestFilter.Wql wql:
                foreach (var name in ObjectPath.QueryClasses(wql.Query))
                {
                    Push(name);
                }

                break;
            case RequestFilter.Association association:
                // Its resource URI may be the name of the class alone.
                Push(association.Object.ClassName);
                Push(association.Filter.AssociationClass);
                Push(association.Filter.ResultClass);
                break;

            default:
                break;
        }

        return classes;
    }

    /// <summary>The value of the selector <paramref name="name"/> (ASCII case-insensitive, as WMI key names are).</summary>
    public string? Selector(string name)
    {
        foreach (var (n, v) in Selectors)
        {
            if (AsciiCase.Equals(n, name))
            {
                return v;
            }
        }

        return null;
    }
}

/// <summary>How WinRM maps resource URIs and options to WMI.</summary>
public static class WmiInspect
{
    /// <summary>The prefix of the DMTF CIM resource URIs of classes (<c>.../cim-schema/2/Win32_Process</c>), which WinRM
    /// maps to WMI classes.</summary>
    public const string CimResourcePrefix = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/";

    /// <summary>The prefix of the resource URIs of the classes of Intel AMT whose names begin with <c>AMT_</c>.</summary>
    public const string AmtResourcePrefix = "http://intel.com/wbem/wscim/1/amt-schema/1/";

    /// <summary>The prefix of the resource URIs of the classes of Intel AMT whose names begin with <c>IPS_</c>.</summary>
    public const string IpsResourcePrefix = "http://intel.com/wbem/wscim/1/ips-schema/1/";

    /// <summary>
    /// The resource URI of a class on a server that is not Windows, such as Intel AMT, by the schema that the name begins with:
    /// <c>CIM_</c>, <c>AMT_</c> or <c>IPS_</c>. Null for another schema.
    /// </summary>
    public static string? StandardResourceUri(string className)
    {
        ArgumentNullException.ThrowIfNull(className);
        var prefix = className.Split('_', 2) switch
        {
            ["CIM", _] => CimResourcePrefix,
            ["AMT", _] => AmtResourcePrefix,
            ["IPS", _] => IpsResourcePrefix,
            _ => null,
        };
        return prefix is null ? null : prefix + className;
    }

    /// <summary>What follows the prefix of the DMTF or Intel schemas in a resource URI; null for another URI.</summary>
    public static string? StandardClass(string resourceUri)
    {
        ArgumentNullException.ThrowIfNull(resourceUri);
        foreach (var prefix in new[] { CimResourcePrefix, AmtResourcePrefix, IpsResourcePrefix })
        {
            if (resourceUri.StartsWith(prefix, StringComparison.Ordinal))
            {
                return resourceUri[prefix.Length..];
            }
        }

        return null;
    }

    /// <summary>
    /// The WMI context of a request, as Windows makes it of its options ([MS-WSMV] 3.1.4.1.10): an option named
    /// <c>wmi:&lt;name&gt;</c> is the property <c>&lt;name&gt;</c> (a later one replaces an earlier one), the values of
    /// the options named <c>wmiarray:&lt;name&gt;</c> are joined by commas, in order. Other options are not part of it.
    /// Values are the text sent (Windows converts them by their <c>Type</c>).
    /// </summary>
    public static List<(string Name, string Value)> WmiContext(IReadOnlyList<(string Name, string Value)> options)
    {
        var context = new List<(string Name, string Value)>();
        foreach (var (optionName, value) in options)
        {
            if (optionName.StartsWith("wmi:", StringComparison.Ordinal))
            {
                var name = optionName["wmi:".Length..];
                context.RemoveAll(c => c.Name == name);
                context.Add((name, value));
            }
            else if (optionName.StartsWith("wmiarray:", StringComparison.Ordinal))
            {
                var name = optionName["wmiarray:".Length..];
                var at = context.FindIndex(c => c.Name == name);
                if (at >= 0)
                {
                    context[at] = (name, context[at].Value + "," + value);
                }
                else
                {
                    context.Add((name, value));
                }
            }
        }

        return context;
    }
}
