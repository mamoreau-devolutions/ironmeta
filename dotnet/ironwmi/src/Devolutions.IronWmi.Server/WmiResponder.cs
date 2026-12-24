using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Xml;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Server;

/// <summary>
/// Answers the WS-Management requests of one client from a <see cref="Repository"/>, one at a time, and keeps its
/// enumerations and subscriptions. It does no I/O.
/// </summary>
public sealed class WmiResponder : IWinRmSession
{
    /// <summary>The enumerations, and the subscriptions, that a client may keep open at once.</summary>
    internal const int MaxOpenOperations = 256;

    private const string FaultAction = "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault";

    /// <summary>The octets of a response around its items, besides the enumeration context.</summary>
    private const int EnvelopeOverhead = 1536;

    /// <summary>The lifetime of a subscription that asks for none, as WinRM gives.</summary>
    private const uint DefaultSubscriptionMs = 600_000;

    /// <summary>The longest lifetime of a subscription: one day.</summary>
    private const uint MaxLifetimeMs = 86_400_000;

    /// <summary>The longest a <c>Pull</c> waits for events, whatever its <c>n:MaxTime</c>.</summary>
    private static readonly TimeSpan MaxPullWait = TimeSpan.FromMinutes(5);

    private readonly Repository _repository;
    private readonly Dictionary<string, Enumeration> _enumerations = [];
    private readonly Dictionary<string, Subscription> _subscriptions = [];
    private long _nextId = 1;

    public WmiResponder(Repository repository)
    {
        ArgumentNullException.ThrowIfNull(repository);
        _repository = repository;
    }

    internal int OpenEnumerations => _enumerations.Count;

    internal int OpenSubscriptions => _subscriptions.Count;

    /// <inheritdoc />
    /// <remarks>A <c>Pull</c> of events waits for one up to its <c>n:MaxTime</c> (DSP0226 10.2.3).</remarks>
    public async Task<string> RespondAsync(string envelope, CancellationToken cancellationToken = default)
    {
        if (IdentifyResponder.Respond(envelope, isAuthenticated: true) is { } identity)
        {
            return identity;
        }

        var messageId = "";
        try
        {
            var request = WmiMessage.Parse(envelope);
            messageId = request.MessageId;
            var body = await DispatchAsync(request, cancellationToken).ConfigureAwait(false);
            return Envelope($"{request.Action}Response", messageId, body);
        }
        catch (WsManFaultException e)
        {
            return Envelope(FaultAction, messageId, FaultXml(e.Fault));
        }
    }

    /// <summary>Forgets the enumerations and subscriptions.</summary>
    public ValueTask DisposeAsync()
    {
        _enumerations.Clear();
        _subscriptions.Clear();
        return ValueTask.CompletedTask;
    }

    private async ValueTask<string> DispatchAsync(WmiMessage request, CancellationToken cancellationToken)
    {
        switch (request.Action)
        {
            case Actions.Get when request.ResourceUri == WmiRequest.CimXmlSchemaUri:
                {
                    var ns = request.Selector("__cimnamespace") ?? "root/cimv2";
                    var className = request.Selector("ClassName") ?? "";
                    CheckNamespace(ns);
                    return _repository.ClassDefinition(ns, className) ?? throw Faults.NoDefinition(ns, className);
                }

            case Actions.Get:
                {
                    var (ns, className) = Resource(request);
                    var instance = _repository.FindOne(ns, className, request.Selectors);
                    return InstanceXml(instance ?? throw Faults.NotFound(className), request.ResourceUri);
                }

            case Actions.Put:
                {
                    var (ns, className) = Resource(request);
                    var update = request.BodyInstance() ?? throw Faults.Invalid("empty Put");
                    var instance = _repository.Update(ns, className, request.Selectors, update.Properties);
                    return InstanceXml(instance ?? throw Faults.NotFound(className), request.ResourceUri);
                }

            case Actions.Create:
                return Create(request);
            case Actions.Delete:
                {
                    var (ns, className) = Resource(request);
                    if (request.Selectors.Count == 0)
                    {
                        // Every instance of the class would match.
                        throw Faults.Sender("w:InvalidSelectors", "the instance to delete has no selectors");
                    }

                    return _repository.Remove(ns, className, request.Selectors) ? "" : throw Faults.NotFound(className);
                }

            case Actions.Enumerate:
                return Enumerate(request);
            case Actions.Pull:
                return await PullAsync(request, cancellationToken).ConfigureAwait(false);
            case Actions.Release:
                if ((request.Body.Path("Release", "EnumerationContext") ?? request.Body.Child("EnumerationContext"))
                    ?.Text.Trim() is { } context)
                {
                    _enumerations.Remove(context);
                    _subscriptions.Remove(context);
                }

                return "";
            case Actions.Subscribe:
                return Subscribe(request);
            case Actions.Renew:
                // As WinRM, which keeps a subscription until its end but does not extend it.
                throw Faults.Receiver(
                    "e:UnableToRenew",
                    "The WS-Management service cannot renew the event subscription. Create a new subscription.",
                    0x8033_8024);
            case Actions.Unsubscribe:
                return _subscriptions.Remove(request.Identifier)
                    ? ""
                    : throw Faults.Sender("e:InvalidMessage", "unknown subscription");
            default:
                return request.Method is { } method
                    ? await InvokeAsync(request, method, cancellationToken).ConfigureAwait(false)
                    : throw Faults.Sender("a:ActionNotSupported", $"the action {request.Action} is not supported");
        }
    }

    /// <summary>The namespace and class of a request, which exist; the class may be <c>*</c>, for any.</summary>
    private (string Namespace, string ClassName) Resource(WmiMessage request)
    {
        var (ns, className) = request.Resource();
        Check(ns, className);
        return (ns, className);
    }

    private void Check(string ns, string className)
    {
        CheckNamespace(ns);
        if (className != "*" && !_repository.HasClass(ns, className))
        {
            throw Faults.NoClass(ns, className);
        }
    }

    private void CheckNamespace(string ns)
    {
        if (!_repository.HasNamespace(ns))
        {
            throw Faults.NoNamespace(ns);
        }
    }

    private string Create(WmiMessage request)
    {
        var (ns, className) = request.Resource();
        if (className.Length == 0 || !className.All(c => c != ':' && XmlConvert.IsNCNameChar(c)))
        {
            // It becomes the name of an element.
            throw Faults.Invalid("invalid class name");
        }

        Check(ns, className);
        var instance = request.BodyInstance() ?? throw Faults.Invalid("empty Create");
        instance.ClassName = className;
        var selectors = _repository.Create(ns, instance)
            ?? throw Faults.Sender("w:AlreadyExists", "an instance with these keys exists", 0x8033_8033);
        var reference = ReferenceXml(request.ResourceUri, selectors.ConvertAll(s => s.Name), instance);
        return $"<t:ResourceCreated>{reference}</t:ResourceCreated>";
    }

    private async ValueTask<string> InvokeAsync(WmiMessage request, string method, CancellationToken cancellationToken)
    {
        var (ns, className) = Resource(request);
        var handler = _repository.Method(ns, className, method) ?? throw Faults.NoMethod(className, method);
        Instance? target = null;
        if (request.Selectors.Count > 0)
        {
            target = _repository.FindOne(ns, className, request.Selectors) ?? throw Faults.NotFound(className);
        }

        var call = new WmiMethodCall(
            target,
            request.BodyInstance() ?? new Instance(),
            WmiInspect.WmiContext(request.Options));
        var output = await handler(call, cancellationToken).ConfigureAwait(false);
        var body = CimXml.PropertiesXml($"{method}_OUTPUT", request.ResourceUri, output);

        // It has to fit in an envelope whole.
        return body.Length > request.MaxEnvelopeSize ? throw TooLarge() : body;
    }

    private string Enumerate(WmiMessage request)
    {
        var enumerate = request.Body.Child("Enumerate") ?? throw Faults.Invalid("no n:Enumerate");
        var (ns, className) = Resource(request);
        if (enumerate.Child("Expires") is not null)
        {
            // As WinRM, whose enumeration contexts do not expire.
            throw Faults.Sender(
                "w:UnsupportedFeature",
                "The WS-Management service does not support the expiration time.",
                0x8033_8068);
        }

        if (_enumerations.Count >= MaxOpenOperations)
        {
            throw Faults.Quota();
        }

        var context = NewId();
        _enumerations.Add(context, new Enumeration(Items(enumerate, ns, className)));
        if (enumerate.Child("OptimizeEnumeration") is null)
        {
            return $"<n:EnumerateResponse><n:EnumerationContext>{context}</n:EnumerationContext></n:EnumerateResponse>";
        }

        try
        {
            var page = Page(context, MaxElements(enumerate), request.MaxEnvelopeSize);
            return $"<n:EnumerateResponse>{page}</n:EnumerateResponse>";
        }
        catch (WsManFaultException)
        {
            // The client does not get its context.
            _enumerations.Remove(context);
            throw;
        }
    }

    /// <summary>The items of an <c>Enumerate</c>, as the content of <c>w:Items</c>.</summary>
    private List<string> Items(Element enumerate, string ns, string className)
    {
        var filter = enumerate.Child("Filter");
        var dialect = filter?.Attribute("Dialect")?.Trim();
        var mode = enumerate.Child("EnumerationMode")?.Text.Trim();
        if (filter is not null && dialect == WmiRequest.AssociationDialect)
        {
            return AssociationItems(ns, mode, ReadAssociationFilter(filter));
        }

        if (filter is not null && dialect != WmiRequest.WqlDialect)
        {
            throw Faults.Sender("w:FilteringRequestedUnavailable", "unknown dialect");
        }

        if (filter is not null && AssociationQuery.Is(filter.Text))
        {
            return AssociationItems(ns, mode, AssociationQuery.Parse(filter.Text) ?? throw Faults.InvalidQuery());
        }

        var query = filter is null
            ? new WqlQuery(null, className, null)
            : Wql.Parse(filter.Text) ?? throw Faults.InvalidQuery();
        if (!_repository.HasClass(ns, query.Class))
        {
            throw Faults.NoQueriedClass();
        }

        var uri = WmiRequest.WmiResourceUri(ns, query.Class);
        var keys = _repository.Keys(ns, query.Class);
        return
        [
            .. _repository.Instances(ns, query.Class)
                .Where(query.Selects)
                .Select(i => ItemXml(mode, uri, keys, i, query.Project(i, keys))),
        ];
    }

    private List<string> AssociationItems(string ns, string? mode, AssociationQuery query)
    {
        if (!_repository.HasClass(ns, query.Class))
        {
            throw Faults.NoQueriedClass();
        }

        return query.Evaluate(_repository, ns).ConvertAll(i =>
        {
            var className = i.ClassName ?? "";
            return ItemXml(mode, WmiRequest.WmiResourceUri(ns, className), _repository.Keys(ns, className), i, i);
        });
    }

    /// <summary>
    /// An item of an enumeration in <paramref name="mode"/>: <paramref name="selected"/>, the properties of
    /// <paramref name="instance"/> that the query selects, its endpoint reference or both.
    /// </summary>
    private static string ItemXml(
        string? mode, string uri, IReadOnlyList<string> keys, Instance instance, Instance selected)
    {
        return mode switch
        {
            "EnumerateObjectAndEPR" => $"<w:Item>{InstanceXml(selected, uri)}{Epr()}</w:Item>",
            "EnumerateEPR" => $"<w:Item>{Epr()}</w:Item>",
            _ => InstanceXml(selected, uri),
        };

        string Epr() => $"<a:EndpointReference>{ReferenceXml(uri, keys, instance)}</a:EndpointReference>";
    }

    /// <summary>The query of a filter in the association dialect (DSP0227 8.2).</summary>
    private static AssociationQuery ReadAssociationFilter(Element filter)
    {
        var associated = filter.Child("AssociatedInstances");
        var associations = filter.Child("AssociationInstances");
        if (associated is null == associations is null)
        {
            throw Faults.InvalidQuery(reason: "expected one b:AssociatedInstances or b:AssociationInstances");
        }

        var query = (associated ?? associations)!;
        var target = query.Child("Object") is { } element ? Reference.FromElement(element) : null;
        if (target is null)
        {
            throw Faults.InvalidQuery(reason: "no valid b:Object");
        }

        string? Condition(string name) => query.Child(name)?.Text.Trim();
        return new AssociationQuery
        {
            IsAssociators = associated is not null,
            Class = target.ClassName,
            Selectors = target.Selectors,
            AssociationClass = associated is null ? null : Condition("AssociationClassName"),
            ResultClass = Condition("ResultClassName"),
            Role = Condition("Role"),
            ResultRole = associated is null ? null : Condition("ResultRole"),
        };
    }

    /// <summary>
    /// The next items of an enumeration, with its context or the end of the sequence. There are fewer than asked for when
    /// they would not fit in the client's <c>w:MaxEnvelopeSize</c> (DSP0226 6.2); an item that does not fit alone is a
    /// fault, and stays.
    /// </summary>
    private string Page(string context, int max, long? maxEnvelopeSize)
    {
        var enumeration = _enumerations[context];
        var page = new StringBuilder("<w:Items>");
        long used = EnvelopeOverhead + context.Length;
        var count = 0;
        while (count < max && enumeration.Next < enumeration.Items.Count)
        {
            var item = enumeration.Items[enumeration.Next];
            used += Encoding.UTF8.GetByteCount(item);
            if (used > maxEnvelopeSize)
            {
                break;
            }

            page.Append(item);
            enumeration.Items[enumeration.Next++] = "";
            count++;
        }

        page.Append("</w:Items>");
        if (enumeration.Next == enumeration.Items.Count)
        {
            _enumerations.Remove(context);
            return page.Append("<w:EndOfSequence/>").ToString();
        }

        return count > 0
            ? $"<n:EnumerationContext>{context}</n:EnumerationContext>{page}"
            : throw TooLarge();
    }

    private static WsManFaultException TooLarge() => Faults.Sender(
        "w:EncodingLimit",
        "The response that the WS-Management service computed exceeds the maximum envelope size in the request.");

    private async ValueTask<string> PullAsync(WmiMessage request, CancellationToken cancellationToken)
    {
        var pull = request.Body.Child("Pull") ?? throw Faults.Invalid("no n:Pull");
        var context = pull.Child("EnumerationContext")?.Text.Trim() ?? "";
        var max = MaxElements(pull);
        if (_enumerations.ContainsKey(context))
        {
            return $"<n:PullResponse>{Page(context, max, request.MaxEnvelopeSize)}</n:PullResponse>";
        }

        var wait = pull.Child("MaxTime") is { } time && Request.ParseDuration(time.Text) is { } ms
            ? TimeSpan.FromMilliseconds(Math.Min(ms, MaxPullWait.TotalMilliseconds))
            : TimeSpan.Zero;
        var elapsed = Stopwatch.StartNew();
        while (true)
        {
            DropExpired();
            if (!_subscriptions.TryGetValue(context, out var subscription))
            {
                throw Faults.Sender(
                    "n:InvalidEnumerationContext",
                    "The enumeration context supplied in the message is not valid.");
            }

            // Before looking, so that an event raised right after is not missed.
            var raised = _repository.NextEvent();
            if (TakeEvents(subscription, max, request.MaxEnvelopeSize) is { } items)
            {
                return $"<n:PullResponse><n:EnumerationContext>{context}</n:EnumerationContext><w:Items>{items}</w:Items></n:PullResponse>";
            }

            var left = wait - elapsed.Elapsed;
            if (left <= TimeSpan.Zero)
            {
                throw Faults.Receiver("w:TimedOut", "The operation timed out.");
            }

            using var waiting = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            await Task.WhenAny(raised, Task.Delay(left, waiting.Token)).ConfigureAwait(false);
            await waiting.CancelAsync().ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
        }
    }

    /// <summary>The next events of a subscription, as many as fit in the client's envelope; null when there is none.</summary>
    private string? TakeEvents(Subscription subscription, int max, long? maxEnvelopeSize)
    {
        var items = new StringBuilder();
        long used = EnvelopeOverhead;
        for (var count = 0; count < max; count++)
        {
            var cursor = subscription.Cursor;
            if (_repository.TakeEvents(subscription.Namespace, subscription.Query, ref cursor, 1) is not [var next])
            {
                subscription.Cursor = cursor;
                break;
            }

            var item = InstanceXml(subscription.Query.Project(next, []), subscription.ResourceUri);
            used += Encoding.UTF8.GetByteCount(item);
            if (used > maxEnvelopeSize && count > 0)
            {
                // Left for the next Pull. One that does not fit alone is sent: it would block the others for ever.
                break;
            }

            subscription.Cursor = cursor;
            items.Append(item);
        }

        return items.Length > 0 ? items.ToString() : null;
    }

    private string Subscribe(WmiMessage request)
    {
        var subscribe = request.Body.Child("Subscribe") ?? throw Faults.Invalid("no e:Subscribe");
        if (subscribe.Child("Delivery")?.Attribute("Mode")?.Trim() is { } mode && mode != Request.PullDelivery)
        {
            // A push subscriber would wait for events that never come (WS-Eventing 4.1).
            throw Faults.Sender("e:DeliveryModeRequestedUnavailable", "only pull delivery is supported");
        }

        var (ns, _) = request.Resource();
        var filter = subscribe.Child("Filter");
        if (filter?.Attribute("Dialect")?.Trim() != WmiRequest.WqlDialect)
        {
            throw Faults.Sender("w:FilteringRequestedUnavailable", "a WQL filter is needed");
        }

        var query = Wql.Parse(filter.Text) ?? throw Faults.InvalidQuery("e:EventSourceUnableToProcess");
        var lifetime = DefaultSubscriptionMs;
        if (subscribe.Child("Expires") is { } expires)
        {
            lifetime = Request.ParseDuration(expires.Text) is { } ms
                ? (uint)Math.Min(ms, MaxLifetimeMs)
                : throw Faults.Sender("e:InvalidExpirationTime", "The expiration time is not valid.");
        }

        DropExpired();
        if (_subscriptions.Count >= MaxOpenOperations)
        {
            throw Faults.Quota();
        }

        var id = NewId();
        _subscriptions.Add(id, new Subscription
        {
            Namespace = ns,
            Query = query,
            ResourceUri = WmiRequest.WmiResourceUri(Repository.Normalize(ns), query.Class),
            Expires = Environment.TickCount64 + lifetime,
            Cursor = _repository.EventCursor(),
        });

        // As WinRM, the identifier is also the enumeration context.
        return $"<e:SubscribeResponse><e:SubscriptionManager><a:Address>{Ns.Anonymous}</a:Address><a:ReferenceProperties>"
            + $"<e:Identifier>{id}</e:Identifier></a:ReferenceProperties></e:SubscriptionManager>"
            + $"<e:Expires>{Request.Duration(lifetime)}</e:Expires>"
            + $"<n:EnumerationContext>{id}</n:EnumerationContext></e:SubscribeResponse>";
    }

    private void DropExpired()
    {
        var now = Environment.TickCount64;
        foreach (var (id, subscription) in _subscriptions)
        {
            if (subscription.Expires <= now)
            {
                _subscriptions.Remove(id);
            }
        }
    }

    private string NewId() =>
        string.Create(CultureInfo.InvariantCulture, $"uuid:00000000-0000-0000-0000-{_nextId++:X12}");

    private string Envelope(string action, string relatesTo, string body) =>
        $"<s:Envelope xmlns:s=\"{Ns.Soap}\" xmlns:a=\"{Ns.Addressing}\" xmlns:w=\"{Ns.WsMan}\" xmlns:n=\"{Ns.Enumeration}\" "
        + $"xmlns:t=\"{Ns.Transfer}\" xmlns:e=\"{Ns.Eventing}\" xmlns:xsi=\"{Ns.Xsi}\" xml:lang=\"en-US\"><s:Header>"
        + $"<a:Action>{Xml.Escape(action)}</a:Action><a:MessageID>{NewId()}</a:MessageID><a:To>{Ns.Anonymous}</a:To>"
        + $"<a:RelatesTo>{Xml.Escape(relatesTo)}</a:RelatesTo></s:Header><s:Body>{body}</s:Body></s:Envelope>";

    private static string FaultXml(Fault fault)
    {
        var x = new StringBuilder();
        x.Append("<s:Fault><s:Code><s:Value>").Append(Xml.Escape(fault.Code)).Append("</s:Value>");
        if (fault.Subcode is { } subcode)
        {
            x.Append("<s:Subcode><s:Value>").Append(Xml.Escape(subcode)).Append("</s:Value></s:Subcode>");
        }

        x.Append("</s:Code><s:Reason><s:Text xml:lang=\"en-US\">").Append(Xml.Escape(fault.Reason))
            .Append("</s:Text></s:Reason>");
        if (fault.CimError is { } error)
        {
            var message = Xml.Escape(fault.Message ?? fault.Reason);
            x.Append("<s:Detail><p:MSFT_WmiError xmlns:p=\"http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/MSFT_WmiError\" ")
                .Append("xmlns:b=\"http://schemas.dmtf.org/wbem/wsman/1/cimbinding.xsd\" b:IsCIM_Error=\"true\"><p:CIMStatusCode>")
                .Append(error.Status.ToString(CultureInfo.InvariantCulture)).Append("</p:CIMStatusCode><p:Message>").Append(message)
                .Append("</p:Message><p:MessageID>").Append(Xml.Escape(error.MessageId)).Append("</p:MessageID><p:error_Code>")
                .Append((fault.WsManCode ?? 0).ToString(CultureInfo.InvariantCulture))
                .Append("</p:error_Code><p:error_Type>HRESULT</p:error_Type><p:error_WindowsErrorMessage>").Append(message)
                .Append("</p:error_WindowsErrorMessage></p:MSFT_WmiError></s:Detail>");
        }
        else if (fault.WsManCode is { } code)
        {
            x.Append("<s:Detail><f:WSManFault xmlns:f=\"http://schemas.microsoft.com/wbem/wsman/1/wsmanfault\" Code=\"")
                .Append(code.ToString(CultureInfo.InvariantCulture)).Append("\"><f:Message>")
                .Append(Xml.Escape(fault.Message ?? fault.Reason)).Append("</f:Message></f:WSManFault></s:Detail>");
        }

        return x.Append("</s:Fault>").ToString();
    }

    private static string InstanceXml(Instance instance, string uri)
    {
        if (instance.ClassName is { } className)
        {
            return CimXml.InstanceXml(className, uri, instance.Properties);
        }

        // Selected properties only, in the namespace of the class.
        const string Name = "X";
        var x = CimXml.InstanceXml(Name, uri, instance.Properties);
        var start = x.IndexOf('>', StringComparison.Ordinal) + 1;
        return $"<w:XmlFragment xmlns:p=\"{Xml.Escape(uri)}\">{x[start..^$"</p:{Name}>".Length]}</w:XmlFragment>";
    }

    /// <summary>The content of the endpoint reference of an instance: its key values, a reference as a nested one (DSP0226 5.1.2.2).</summary>
    private static string ReferenceXml(string uri, IReadOnlyList<string> keys, Instance instance)
    {
        var x = new StringBuilder();
        x.Append("<a:Address>").Append(Ns.Anonymous)
            .Append("</a:Address><a:ReferenceParameters><w:ResourceURI>").Append(Xml.Escape(uri))
            .Append("</w:ResourceURI><w:SelectorSet>");
        foreach (var key in keys)
        {
            if (instance.Get(key) is { } value)
            {
                x.Append("<w:Selector Name=\"").Append(Xml.Escape(key)).Append("\">")
                    .Append(value is Value.ReferenceValue { Reference: var reference }
                        ? $"<a:EndpointReference>{reference.EprXml()}</a:EndpointReference>"
                        : Xml.Escape(Repository.TextOf(value) ?? ""))
                    .Append("</w:Selector>");
            }
        }

        return x.Append("</w:SelectorSet></a:ReferenceParameters>").ToString();
    }

    private static int MaxElements(Element element) =>
        ulong.TryParse(
            element.Child("MaxElements")?.Text.Trim(),
            NumberStyles.None,
            CultureInfo.InvariantCulture,
            out var max)
                ? (int)Math.Clamp(max, 1, int.MaxValue)
                : 1;

    /// <summary>An enumeration, whose items are rendered when it starts.</summary>
    private sealed class Enumeration(List<string> items)
    {
        public List<string> Items { get; } = items;

        /// <summary>The index of the next item.</summary>
        public int Next { get; set; }
    }

    private sealed class Subscription
    {
        public required string Namespace { get; init; }

        public required WqlQuery Query { get; init; }

        public required string ResourceUri { get; init; }

        /// <summary>When it ends, on the clock of <see cref="Environment.TickCount64"/>.</summary>
        public required long Expires { get; init; }

        /// <summary>The sequence number of the next event to look at.</summary>
        public required long Cursor { get; set; }
    }
}
