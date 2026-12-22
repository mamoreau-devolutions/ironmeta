using System.Globalization;
using System.Text;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi.WsMan;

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
        if (resourceUri == Request.CimXmlSchemaUri)
        {
            // The definition of a class: the class is a selector, as is its namespace.
            ns = Selector("__cimnamespace") ?? "root/cimv2";
            className = Selector("ClassName") is { Length: > 0 } selected ? selected : null;
        }
        else if (resourceUri.StartsWith(Request.WmiResourcePrefix, StringComparison.Ordinal)
            && resourceUri[Request.WmiResourcePrefix.Length..] is var wmiPath
            && wmiPath.LastIndexOf('/') is var slash and >= 0)
        {
            ns = wmiPath[..slash];
            className = wmiPath[(slash + 1)..];
        }
        else if (resourceUri.StartsWith(Inspect.CimResourcePrefix, StringComparison.Ordinal)
            && resourceUri.Length > Inspect.CimResourcePrefix.Length)
        {
            // WinRM serves the DMTF CIM URI of a class from the `__cimnamespace` selector, root/cimv2 without. The path is
            // read as the target reads it, `<namespace>/<class>` split at its last `/`: a class such as
            // `cimv2/Win32_Process` with `__cimnamespace=root` names Win32_Process in root/cimv2.
            var cimClass = resourceUri[Inspect.CimResourcePrefix.Length..];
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
        var dialect = filter.Attribute("Dialect") ?? Request.WqlDialect;
        if (AsciiCase.Equals(dialect, Request.WqlDialect))
        {
            return new RequestFilter.Wql(filter.Text.Trim());
        }

        if (dialect == Request.AssociationDialect)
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

    /// <summary>The WMI context of the request (<see cref="Inspect.WmiContext"/> of its options): what the provider gets
    /// as its <c>IWbemContext</c>, such as <c>__ProviderArchitecture</c>.</summary>
    public List<(string Name, string Value)> WmiContext() => Inspect.WmiContext(Options);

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
                {
                    var uri = association.Object.ResourceUri;
                    var slash = uri.LastIndexOf('/');
                    if (slash >= 0)
                    {
                        Push(uri[(slash + 1)..]);
                    }

                    Push(association.Filter.AssociationClass);
                    Push(association.Filter.ResultClass);
                    break;
                }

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

/// <summary>
/// What a WS-Management request asks, read from its envelope (<see cref="RequestInfo"/>), for a proxy or a gateway to
/// check before it forwards the request; and the envelopes it answers with when it refuses one.
/// </summary>
public static class Inspect
{
    /// <summary>The prefix of the DMTF CIM resource URIs of classes (<c>.../cim-schema/2/Win32_Process</c>), which WinRM
    /// maps to WMI classes.</summary>
    public const string CimResourcePrefix = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/";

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

    /// <summary>The <c>w:AccessDenied</c> fault (<c>ERROR_ACCESS_DENIED</c>) a refused request is answered with.</summary>
    public static Fault AccessDenied(string reason) => new()
    {
        Code = "s:Sender",
        Subcode = "w:AccessDenied",
        Reason = reason,
        WsManCode = 5,
    };

    /// <summary>The envelope of <paramref name="fault"/>, in reply to the request whose <c>a:MessageID</c> is
    /// <paramref name="relatesTo"/>.</summary>
    public static string FaultEnvelope(string relatesTo, Fault fault)
    {
        var x = new StringBuilder();
        x.Append("<s:Envelope xmlns:s=\"").Append(Ns.Soap).Append("\" xmlns:a=\"").Append(Ns.Addressing)
            .Append("\" xmlns:w=\"").Append(Ns.WsMan)
            .Append("\"><s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action><a:MessageID>uuid:")
            .Append(MessageNumber(relatesTo)).Append("</a:MessageID><a:RelatesTo>").Append(Xml.Escape(relatesTo))
            .Append("</a:RelatesTo></s:Header><s:Body><s:Fault><s:Code><s:Value>").Append(Xml.Escape(fault.Code))
            .Append("</s:Value>");
        if (fault.Subcode is not null)
        {
            x.Append("<s:Subcode><s:Value>").Append(Xml.Escape(fault.Subcode)).Append("</s:Value></s:Subcode>");
        }

        x.Append("</s:Code><s:Reason><s:Text xml:lang=\"en-US\">").Append(Xml.Escape(fault.Reason))
            .Append("</s:Text></s:Reason>");
        if (fault.WsManCode is { } code)
        {
            x.Append("<s:Detail><f:WSManFault xmlns:f=\"http://schemas.microsoft.com/wbem/wsman/1/wsmanfault\" Code=\"")
                .Append(code.ToString(CultureInfo.InvariantCulture)).Append("\"><f:Message>")
                .Append(Xml.Escape(fault.Message ?? fault.Reason)).Append("</f:Message></f:WSManFault></s:Detail>");
        }

        x.Append("</s:Fault></s:Body></s:Envelope>");
        return x.ToString();
    }

    /// <summary>A message ID for a reply, derived from the request's (no randomness needed: it only has to differ from
    /// it).</summary>
    private static string MessageNumber(string relatesTo)
    {
        var hash = 0xcbf2_9ce4_8422_2325UL;
        foreach (var b in System.Text.Encoding.UTF8.GetBytes(relatesTo))
        {
            hash = unchecked((hash ^ b) * 0x0100_0000_01b3UL);
        }

        return string.Create(
            CultureInfo.InvariantCulture,
            $"{hash >> 32:X8}-{(hash >> 16) & 0xffff:X4}-{hash & 0xffff:X4}-{(hash >> 48) & 0xffff:X4}-{hash & 0xffff_ffff_ffffUL:X12}");
    }

    /// <summary>
    /// Replaces the text of the element at <paramref name="path"/> (local names below the envelope's root, such as
    /// <c>["Header", "To"]</c> or <c>["Body", "Enumerate", "Filter"]</c>) by <paramref name="text"/> (escaped), for a
    /// proxy that rewrites a request. At each step the first child of that name is taken, as
    /// <see cref="RequestInfo.Parse"/> reads it, so what was checked is what gets rewritten; comments and CDATA are not
    /// mistaken for elements. The element must hold text only. Null when there is no such element, or when the document
    /// is not well-formed up to it.
    /// </summary>
    public static string? ReplaceText(string envelope, IReadOnlyList<string> path, string text)
    {
        if (path.Count == 0)
        {
            return null;
        }

        var reader = new Tokenizer(envelope);

        // The depth below the root of the current element (0: the root), and how many steps of `path` the open elements
        // match.
        var depth = 0;
        var matched = 0;
        var rootSeen = false;
        while (true)
        {
            var before = reader.Position;
            var token = reader.Next();
            var after = reader.Position;
            switch (token.Kind)
            {
                case TokenKind.Error:
                case TokenKind.Eof:
                    return null;
                case TokenKind.Start when !rootSeen:
                    rootSeen = true;
                    break;
                case TokenKind.Empty when !rootSeen:
                    return null;
                case TokenKind.Start:
                    depth++;
                    if (depth == matched + 1 && Local(token.Name) == path[matched])
                    {
                        matched++;
                        if (matched == path.Count)
                        {
                            // The content runs to the end tag; refused if it holds an element.
                            while (true)
                            {
                                var end = reader.Position;
                                switch (reader.Next().Kind)
                                {
                                    case TokenKind.Start:
                                    case TokenKind.Empty:
                                    case TokenKind.Eof:
                                    case TokenKind.Error:
                                        return null;
                                    case TokenKind.End:
                                        return string.Concat(envelope.AsSpan(0, after), Xml.Escape(text), envelope.AsSpan(end));
                                    default:
                                        break;
                                }
                            }
                        }
                    }

                    break;
                case TokenKind.Empty:
                    if (depth == matched && Local(token.Name) == path[matched])
                    {
                        if (matched + 1 != path.Count)
                        {
                            // The first element of this step has no children.
                            return null;
                        }

                        var raw = envelope[before..after];
                        return string.Concat(
                            envelope.AsSpan(0, before),
                            raw.AsSpan(0, raw.Length - 2).TrimEnd(),
                            $">{Xml.Escape(text)}</{token.Name}>",
                            envelope.AsSpan(after));
                    }

                    break;
                case TokenKind.End:
                    // The first element of a step ended without the next step: as Parse reads it, there is none.
                    if (depth == 0 || depth == matched)
                    {
                        return null;
                    }

                    depth--;
                    break;
                default:
                    break;
            }
        }
    }

    private static string Local(string name) => name[(name.LastIndexOf(':') + 1)..];

    private enum TokenKind
    {
        Start,
        Empty,
        End,
        Other,
        Eof,
        Error,
    }

    private readonly record struct Token(TokenKind Kind, string Name = "");

    /// <summary>
    /// A forward-only reader of XML markup that tells where each token starts and ends, as <see cref="ReplaceText"/>
    /// needs: start, empty and end tags (end tags checked against their start tag), with text, comments, CDATA and
    /// processing instructions skipped over. A document type declaration is refused, as <see cref="Xml.Parse"/> refuses
    /// it.
    /// </summary>
    private sealed class Tokenizer
    {
        private readonly string _document;
        private readonly Stack<string> _open = new();

        public Tokenizer(string document)
        {
            _document = document;
        }

        public int Position { get; private set; }

        public Token Next()
        {
            var s = _document;
            var at = Position;
            if (at >= s.Length)
            {
                return new Token(TokenKind.Eof);
            }

            if (s[at] != '<')
            {
                // Text, up to the next markup; every reference must be closed.
                var lt = s.IndexOf('<', at);
                var end = lt < 0 ? s.Length : lt;
                for (var i = at; i < end; i++)
                {
                    if (s[i] == '&')
                    {
                        var semicolon = s.IndexOf(';', i, end - i);
                        if (semicolon < 0)
                        {
                            return Fail();
                        }

                        i = semicolon;
                    }
                }

                Position = end;
                return new Token(TokenKind.Other);
            }

            if (Starts(at, "<!--"))
            {
                return Skip(at + 4, "-->");
            }

            if (Starts(at, "<![CDATA["))
            {
                return Skip(at + 9, "]]>");
            }

            if (Starts(at, "<?"))
            {
                return Skip(at + 2, "?>");
            }

            if (Starts(at, "<!"))
            {
                return Fail();
            }

            if (Starts(at, "</"))
            {
                var close = s.IndexOf('>', at);
                if (close < 0)
                {
                    return Fail();
                }

                var name = s[(at + 2)..close].TrimEnd(' ', '\t', '\r', '\n');
                if (_open.Count == 0 || _open.Pop() != name)
                {
                    return Fail();
                }

                Position = close + 1;
                return new Token(TokenKind.End, name);
            }

            // A start or empty tag: the name runs to white space, `/` or `>`; the tag ends at the first `>` outside a
            // quoted attribute value.
            var nameEnd = at + 1;
            while (nameEnd < s.Length && s[nameEnd] is not (' ' or '\t' or '\r' or '\n' or '/' or '>'))
            {
                nameEnd++;
            }

            if (nameEnd == at + 1)
            {
                return Fail();
            }

            var tagName = s[(at + 1)..nameEnd];
            char? quote = null;
            for (var i = nameEnd; i < s.Length; i++)
            {
                var c = s[i];
                if (quote is not null)
                {
                    if (c == quote)
                    {
                        quote = null;
                    }
                }
                else if (c is '"' or '\'')
                {
                    quote = c;
                }
                else if (c == '>')
                {
                    Position = i + 1;
                    if (s[i - 1] == '/')
                    {
                        return new Token(TokenKind.Empty, tagName);
                    }

                    _open.Push(tagName);
                    return new Token(TokenKind.Start, tagName);
                }
            }

            return Fail();
        }

        private bool Starts(int at, string prefix) => string.CompareOrdinal(_document, at, prefix, 0, prefix.Length) == 0;

        private Token Skip(int from, string terminator)
        {
            var end = _document.IndexOf(terminator, from, StringComparison.Ordinal);
            if (end < 0)
            {
                return Fail();
            }

            Position = end + terminator.Length;
            return new Token(TokenKind.Other);
        }

        private Token Fail()
        {
            Position = _document.Length;
            return new Token(TokenKind.Error);
        }
    }
}
