using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi;

/// <summary>
/// WMI over WinRM (WS-Management), for one namespace of one server. It connects with the first request, and opens a new
/// connection when the last one was lost. Safe for concurrent use; requests beyond
/// <see cref="WinRmOptions.MaxConnections"/> wait for each other.
/// </summary>
/// <remarks>
/// A SOAP fault is a <see cref="WsManFaultException"/>. The other failures are those of
/// <see cref="WinRmTransport.SendAsync"/>.
/// </remarks>
public sealed partial class WinRmClient : IWmiRowClient, IWmiEventBatches, IAsyncDisposable, IDisposable
{
    /// <summary>What a request waits for on top of the operation timeout that the server applies.</summary>
    private static readonly TimeSpan TimeoutMargin = TimeSpan.FromSeconds(30);

    /// <summary>What the end of an enumeration or subscription waits for: the server ends it by itself later.</summary>
    internal static readonly TimeSpan ReleaseTimeout = TimeSpan.FromSeconds(10);

    private readonly WinRmTransport _transport;
    private readonly bool _ownsTransport;
    private readonly ConcurrentDictionary<string, ClassSchema> _classes;
    private readonly Settings _settings;

    /// <summary>The time of the options for a request, when it is less than what the server has by default.</summary>
    private readonly TimeSpan? _requestTimeout;

    /// <summary>
    /// A client for <paramref name="ns"/>, such as <c>root\cimv2</c>. Without a
    /// <see cref="WinRmOptions.SecurityContextFactory"/>, it uses <see cref="SspiSecurityContextFactory"/>.
    /// </summary>
    public WinRmClient(WinRmOptions options, string ns = "root\\cimv2")
        : this(
            new WinRmTransport(options with
            {
                SecurityContextFactory = options.SecurityContextFactory ?? SspiSecurityContextFactory.Instance,
            }),
            ns,
            ownsTransport: true)
    {
    }

    /// <summary>
    /// A client for <paramref name="ns"/> over connections that others use too, such as clients of other namespaces.
    /// </summary>
    /// <param name="transport">The connections.</param>
    /// <param name="ns">The WMI namespace.</param>
    /// <param name="ownsTransport">Whether disposing the client disposes <paramref name="transport"/>.</param>
    public WinRmClient(WinRmTransport transport, string ns, bool ownsTransport = false)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentException.ThrowIfNullOrEmpty(ns);
        _transport = transport;
        _ownsTransport = ownsTransport;
        _settings = new Settings(transport.Endpoint)
        {
            IsStandard = transport.Options.Authentication == WinRmAuthentication.Digest,
            Locale = transport.Options.Locale,
        };
        var limit = transport.Options.RequestTimeout;
        if (limit != Timeout.InfiniteTimeSpan && limit < OperationTimeout + TimeoutMargin)
        {
            _requestTimeout = limit;
            _settings.OperationTimeout = Math.Clamp((uint)(limit * 0.75).TotalSeconds, 1, _settings.OperationTimeout);
        }

        Namespace = ns;
        Home = new WmiHome(transport.Options.ServerName, ns);
        _classes = new(StringComparer.OrdinalIgnoreCase);
    }

    private WinRmClient(WinRmClient client, IReadOnlyList<WsOption> options)
    {
        _transport = client._transport;
        _classes = client._classes;
        _settings = client._settings.Clone();
        _requestTimeout = client._requestTimeout;
        Namespace = client.Namespace;
        Home = client.Home;
        BatchSize = client.BatchSize;
        ContextOptions = options;
    }

    /// <summary>The WMI namespace of the queries.</summary>
    public string Namespace { get; }

    /// <summary>Where the objects of this client are.</summary>
    private WmiHome Home { get; }

    /// <summary>The most instances in one response.</summary>
    public uint BatchSize { get; init; } = 100;

    /// <summary>
    /// How long the server works on a request before it answers with a <c>w:TimedOut</c> fault, in whole seconds; at
    /// most the server's <c>MaxTimeoutms</c>. The client waits 30 seconds more. A minute by default, or less when
    /// <see cref="WinRmOptions.RequestTimeout"/> leaves less: that is then how long the client waits.
    /// </summary>
    public TimeSpan OperationTimeout
    {
        get => TimeSpan.FromSeconds(_settings.OperationTimeout);
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, TimeSpan.FromSeconds(1));
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, TimeSpan.FromDays(24));
            _settings.OperationTimeout = (uint)value.TotalSeconds;
            _requestTimeout = null;
        }
    }

    /// <summary>
    /// The largest response the server may send, in bytes. WinRM puts fewer instances in a response to respect it,
    /// answers <c>w:EncodingLimit</c> when one instance does not fit, and refuses less than 8192.
    /// </summary>
    public uint MaxEnvelopeSize
    {
        get => _settings.MaxEnvelopeSize;
        init => _settings.MaxEnvelopeSize = value;
    }

    /// <summary>The language of the messages and values: that of <see cref="WinRmOptions.Locale"/> by default.</summary>
    public string Locale
    {
        get => _settings.Locale;
        init => _settings.Locale = value;
    }

    /// <summary>
    /// Options sent with every request: the WMI context, as <see cref="WmiOption"/> makes it
    /// (<c>__ProviderArchitecture</c> and <c>__RequiredArchitecture</c> for the 32-bit registry view, say).
    /// </summary>
    public IReadOnlyList<WsOption> ContextOptions
    {
        get => _settings.Options;
        init => _settings.Options = [.. value];
    }

    /// <summary>
    /// The options that carry the properties of <paramref name="context"/> ([MS-WSMV] 3.1.4.1.10): <c>wmi:</c> for a value,
    /// <c>wmiarray:</c> for each item of an array, with their types: untyped, the values reach the provider as strings. A
    /// property that is <see cref="ContextValue.Null"/> has no option.
    /// </summary>
    public static IReadOnlyList<WsOption> OptionsOf(WbemContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var options = new List<WsOption>();
        foreach (var (name, value) in context.Properties)
        {
            var (prefix, items) = value is ContextValue.Array array ? ("wmiarray:", array.Items) : ("wmi:", [value]);
            options.AddRange(items
                .Where(item => item is not ContextValue.Null)
                .Select(item => WsOption.Typed(prefix + name, item.ToText(), SchemaType(item))));
        }

        return options;
    }

    private static string SchemaType(ContextValue value) => value switch
    {
        ContextValue.Bool => "xs:boolean",
        ContextValue.I1 => "xs:byte",
        ContextValue.UI1 => "xs:unsignedByte",
        ContextValue.I2 => "xs:short",
        ContextValue.UI2 => "xs:unsignedShort",
        ContextValue.I4 => "xs:int",
        ContextValue.UI4 => "xs:unsignedInt",
        ContextValue.R4 => "xs:float",
        ContextValue.R8 => "xs:double",
        _ => "xs:string",
    };

    /// <summary>
    /// This client with another WMI context, or none, instead of <see cref="ContextOptions"/>: for one call, say, whose provider
    /// takes options, as that of <c>MSFT_NetFirewallRule</c> the ports of a new rule. It shares this client's connections, and
    /// ends with it: it need not be disposed.
    /// </summary>
    public WinRmClient WithContext(WbemContext? context) => new(this, context is null ? [] : OptionsOf((WbemContext)context));

    /// <summary>Connects and authenticates now rather than with the first request.</summary>
    public Task ConnectAsync(CancellationToken cancellationToken = default) => _transport.ConnectAsync(cancellationToken);

    /// <summary>Sends <paramref name="request"/> and returns the envelope of the response, which may be a fault.</summary>
    public Task<string> SendAsync(Request request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return ForwardAsync(request.Envelope(_settings, WinRmTransport.NewMessageId()), cancellationToken);
    }

    /// <summary>
    /// Sends an envelope as it is and returns that of the response as it is, for a relay that checks requests with
    /// <see cref="RequestInfo"/>.
    /// </summary>
    public Task<string> ForwardAsync(string envelope, CancellationToken cancellationToken = default) =>
        _transport.SendAsync(envelope, _requestTimeout ?? (OperationTimeout + TimeoutMargin), cancellationToken);

    /// <summary>What the server is, asked on the authenticated connection: it then gives its version.</summary>
    public async Task<Identity> IdentifyAsync(CancellationToken cancellationToken = default) =>
        Identity.Decode(await ForwardAsync(Request.IdentifyEnvelope(), cancellationToken).ConfigureAwait(false));

    /// <summary>The instances that a WQL query gives, read a response at a time.</summary>
    public IAsyncEnumerable<Instance> QueryAsync(string wql, CancellationToken cancellationToken = default) =>
        PagesAsync(WmiRequest.EnumerateWql(Namespace, wql, BatchSize), BatchSize, cancellationToken);

    /// <summary>The same, each instance with its path in <see cref="Instance.Reference"/>.</summary>
    public IAsyncEnumerable<Instance> QueryWithReferencesAsync(string wql, CancellationToken cancellationToken = default) =>
        PagesAsync(WmiRequest.EnumerateWqlWithReferences(Namespace, wql, BatchSize), BatchSize, cancellationToken);

    /// <summary>The same as <see cref="QueryAsync"/>, with the types that the definitions of the classes give.</summary>
    public async IAsyncEnumerable<TypedInstance> QueryTypedAsync(
        string wql,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await foreach (var instance in QueryAsync(wql, cancellationToken).ConfigureAwait(false))
        {
            // The items of a query that selects properties do not name their class.
            var className = instance.ClassName ?? Schema.WqlClass(wql)
                ?? throw new WsManException(WsManErrorKind.Protocol, "no class to type the instance with");
            var schema = await GetClassAsync(className, cancellationToken).ConfigureAwait(false);
            yield return TypedInstance.New(schema, instance);
        }
    }

    /// <summary>
    /// The same as <see cref="QueryTypedAsync"/>, with .NET values, and as over DCOM: with embedded objects, with their path
    /// and their keys, and null for each property selected that has no value, some of which WinRM leaves out.
    /// </summary>
    public async IAsyncEnumerable<WmiRow> QueryRowsAsync(
        string wql, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var selected = Schema.WqlProperties(wql);
        await foreach (var instance in QueryWithReferencesAsync(wql, cancellationToken).ConfigureAwait(false))
        {
            // Selected properties come without their class.
            var className = instance.ClassName
                ?? (instance.Reference is { ClassName.Length: > 0 } reference ? reference.ClassName : Schema.WqlClass(wql))
                ?? throw new WsManException(WsManErrorKind.Protocol, "no class to type the instance with");
            var path = instance.Reference is { } own ? ObjectPathOf(own) : null;
            yield return await RowAsync(className, instance, selected, path, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Recursion bounded by the depth of the XML.</summary>
    private async Task<WmiRow> RowAsync(
        string className,
        Instance instance,
        IReadOnlyList<string>? selected,
        string? path,
        CancellationToken cancellationToken)
    {
        var schema = await GetClassAsync(className, cancellationToken).ConfigureAwait(false);
        return await RowOfAsync(schema, instance, selected, path, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The values of <paramref name="instance"/> with the types of <paramref name="schema"/>.</summary>
    private async Task<WmiRow> RowOfAsync(
        ClassSchema schema,
        Instance instance,
        IReadOnlyList<string>? selected,
        string? path,
        CancellationToken cancellationToken)
    {
        // As Instance.Get finds them: the first, whatever the case.
        var values = new Dictionary<string, Value>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in instance.Properties)
        {
            values.TryAdd(name, value);
        }

        var properties = new List<(string, object?)>(schema.Properties.Count);
        foreach (var property in schema.Properties)
        {
            if (!values.TryGetValue(property.Name, out var value) && selected?.Contains(property.Name, StringComparer.OrdinalIgnoreCase) == false)
            {
                continue;
            }

            properties.Add((property.Name, value switch
            {
                null => null,
                Value.InstanceValue v => property.Type.IsArray
                    ? new[] { await EmbeddedAsync(v.Instance).ConfigureAwait(false) }
                    : await EmbeddedAsync(v.Instance).ConfigureAwait(false),
                Value.ArrayValue v when v.Items.Any(i => i is Value.InstanceValue) && v.Items.All(i => i is Value.InstanceValue or Value.NullValue) =>
                    await ArrayAsync(v.Items).ConfigureAwait(false),
                Value.ReferenceValue v => PathOf(v.Reference),
                Value.ArrayValue v when v.Items.Any(i => i is Value.ReferenceValue) && v.Items.All(i => i is Value.ReferenceValue or Value.NullValue) =>
                    v.Items.Select(i => i is Value.ReferenceValue r ? PathOf(r.Reference) : null).ToArray(),
                _ => value.ToCim(property.Type) switch
                {
                    null => null,

                    // A provider can give the path as text.
                    CimValue.Reference r => WmiRow.RelativePath(r.Value, Namespace),
                    { } typed => WmiRow.ToObject(typed),
                },
            }));
        }

        return new WmiRow(schema.Name, properties, Home, path);

        async Task<WmiRow> EmbeddedAsync(Instance embedded)
        {
            var schema = embedded.ClassName is { } name
                ? await KnownClassAsync(name, cancellationToken).ConfigureAwait(false)
                : null;
            return await RowOfAsync(schema ?? Untyped(embedded), embedded, null, null, cancellationToken).ConfigureAwait(false);
        }

        async Task<WmiRow?[]> ArrayAsync(IReadOnlyList<Value> items)
        {
            var rows = new WmiRow?[items.Count];
            for (var i = 0; i < rows.Length; i++)
            {
                rows[i] = items[i] is Value.InstanceValue v ? await EmbeddedAsync(v.Instance).ConfigureAwait(false) : null;
            }

            return rows;
        }
    }

    /// <summary>The definition of a class, or null when the namespace does not have it for this user.</summary>
    private async Task<ClassSchema?> KnownClassAsync(string className, CancellationToken cancellationToken)
    {
        try
        {
            return await GetClassAsync(className, cancellationToken).ConfigureAwait(false);
        }
        catch (WsManFaultException e)
            when (WmiError.StatusOf(e) is CimStatus.InvalidClass or CimStatus.NotFound or CimStatus.AccessDenied)
        {
            return null;
        }
    }

    /// <summary>What the values themselves tell of their class: anything but dates and references is text.</summary>
    private static ClassSchema Untyped(Instance instance)
    {
        return new ClassSchema
        {
            Name = instance.ClassName ?? "",
            Properties = [.. instance.Properties.Select(p => new PropertySchema { Name = p.Name, Type = TypeOf(p.Value) })],
        };

        static CimType TypeOf(Value value) => value switch
        {
            Value.ArrayValue array => new CimType(
                (array.Items.Find(i => i is not Value.NullValue) is { } item ? TypeOf(item) : CimType.Scalar(CimBaseType.String)).Base, true),
            Value.DateTimeValue or Value.IntervalValue => CimType.Scalar(CimBaseType.DateTime),
            _ => CimType.Scalar(CimBaseType.String),
        };
    }

    /// <summary>The path that a reference stands for, without the server, nor the namespace when it is this one.</summary>
    private string PathOf(Reference reference) => WmiRow.RelativePath(FullPath(reference), Namespace);

    /// <summary>The path of an object, as rows have it. Those among the keys are in the right form already.</summary>
    private string? ObjectPathOf(Reference reference) => WmiRow.ObjectPath(FullPath(reference), Namespace, _ => false);

    private static string FullPath(Reference reference) =>
        reference.Namespace is { } home ? $"{home}:{reference.ToPath()}" : reference.ToPath();

    /// <summary>
    /// The instances of <paramref name="className"/> or, with a WQL filter in <paramref name="options"/>, those that it
    /// gives, whatever the class.
    /// </summary>
    public IAsyncEnumerable<Instance> EnumerateAsync(
        string className,
        EnumerateOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new EnumerateOptions { MaxElements = BatchSize };
        var uri = Uri(options.Wql is null ? className : "*");
        return PagesAsync(WmiRequest.EnumerateWith(uri, options), options.MaxElements, cancellationToken);
    }

    /// <summary>The instances associated with the one of <paramref name="className"/> that has these keys (WQL
    /// <c>ASSOCIATORS OF</c>).</summary>
    public IAsyncEnumerable<Instance> AssociatorsAsync(
        string className,
        IReadOnlyList<(string Name, string Value)> keys,
        AssociationFilter? filter = null,
        CancellationToken cancellationToken = default) =>
        AssociatedAsync(className, keys, AssociationKind.Associators, filter, cancellationToken);

    /// <summary>The associations of the instance of <paramref name="className"/> that has these keys (WQL
    /// <c>REFERENCES OF</c>).</summary>
    public IAsyncEnumerable<Instance> ReferencesAsync(
        string className,
        IReadOnlyList<(string Name, string Value)> keys,
        AssociationFilter? filter = null,
        CancellationToken cancellationToken = default) =>
        AssociatedAsync(className, keys, AssociationKind.References, filter, cancellationToken);

    private IAsyncEnumerable<Instance> AssociatedAsync(
        string className,
        IReadOnlyList<(string Name, string Value)> keys,
        AssociationKind kind,
        AssociationFilter? filter,
        CancellationToken cancellationToken) =>
        PagesAsync(
            WmiRequest.EnumerateAssociated(
                Namespace,
                Reference.New(Namespace, className, keys),
                kind,
                filter ?? new AssociationFilter(),
                BatchSize),
            BatchSize,
            cancellationToken);

    private async IAsyncEnumerable<Instance> PagesAsync(
        Request enumerate,
        uint batchSize,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var page = EnumerationPage.Decode(await SendAsync(enumerate, cancellationToken).ConfigureAwait(false));
        uint empty = 0;
        try
        {
            while (true)
            {
                foreach (var item in page.Items)
                {
                    yield return item;
                }

                if (page.Context is not { } context)
                {
                    yield break;
                }

                // Of no more use once pulled: a pull that fails ends the enumeration.
                page.Context = null;
                var pull = Request.Pull(enumerate.ResourceUri, context, batchSize);
                page = EnumerationPage.Decode(await SendAsync(pull, cancellationToken).ConfigureAwait(false));
                page.CheckProgress(ref empty);
            }
        }
        finally
        {
            // The caller stopped before the end: the server need not keep the rest.
            if (page.Context is { } rest)
            {
                try
                {
                    // Even when the caller canceled the rest.
                    using var limit = new CancellationTokenSource(ReleaseTimeout);
                    await SendAsync(Request.Release(enumerate.ResourceUri, rest), limit.Token).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    // It expires by itself.
                }
            }
        }
    }

    /// <summary>The instance of <paramref name="className"/> that has these keys; none for a class with a single
    /// instance.</summary>
    public async Task<Instance> GetAsync(
        string className,
        IReadOnlyList<(string Name, string Value)>? keys = null,
        CancellationToken cancellationToken = default) =>
        WmiResponse.Instance(await SendAsync(Request.Get(Uri(className), keys), cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// Calls a method of the instance of <paramref name="className"/> that has these keys, or a static one without
    /// keys, and returns its output parameters, <c>ReturnValue</c> included.
    /// </summary>
    public async Task<Instance> InvokeAsync(
        string className,
        IReadOnlyList<(string Name, string Value)>? keys,
        string method,
        IReadOnlyList<(string Name, Value Value)>? parameters = null,
        CancellationToken cancellationToken = default) =>
        WmiResponse.MethodOutput(await SendAsync(
            WmiRequest.Invoke(Uri(className), keys, method, parameters ?? []),
            cancellationToken).ConfigureAwait(false));

    /// <summary>The same with the types that the definition of the class gives.</summary>
    /// <exception cref="ArgumentException">
    /// The class has no such method, or a parameter has a value that WS-Management cannot carry.
    /// </exception>
    public async Task<IReadOnlyList<(string Name, CimValue? Value)>> InvokeTypedAsync(
        string className,
        IReadOnlyList<(string Name, string Value)>? keys,
        string method,
        IReadOnlyList<(string Name, CimValue Value)>? parameters = null,
        CancellationToken cancellationToken = default)
    {
        var schema = await GetClassAsync(className, cancellationToken).ConfigureAwait(false);
        var signature = schema.Method(method)
            ?? throw new ArgumentException($"{className} has no method {method}", nameof(method));
        var inputs = (parameters ?? [])
            .Select(p => (p.Name, Value.FromCimIn(p.Value, Namespace)
                ?? throw new ArgumentException($"parameter {p.Name} cannot be sent over WinRM", nameof(parameters))))
            .ToList();
        var output = await InvokeAsync(className, keys, signature.Name, inputs, cancellationToken).ConfigureAwait(false);
        return signature.TypeOutput(output);
    }

    /// <summary>The definition of a class, with its inherited members. Asked once per client.</summary>
    public async Task<ClassSchema> GetClassAsync(string className, CancellationToken cancellationToken = default)
    {
        if (_classes.TryGetValue(className, out var known))
        {
            return known;
        }

        var schema = Schema.DecodeClass(
            await SendAsync(WmiRequest.GetClass(Namespace, className), cancellationToken).ConfigureAwait(false));
        return _classes.GetOrAdd(className, schema);
    }

    /// <summary>Creates an instance and returns its path.</summary>
    public async Task<Reference> CreateAsync(
        string className,
        IReadOnlyList<(string Name, Value Value)> properties,
        CancellationToken cancellationToken = default)
    {
        var uri = Uri(className);
        var request = Request.Create(uri, CimXml.InstanceXml(className, uri, properties));
        return WmiResponse.Created(await SendAsync(request, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Changes these properties of an instance and returns it.</summary>
    public async Task<Instance> PutAsync(
        string className,
        IReadOnlyList<(string Name, string Value)>? keys,
        IReadOnlyList<(string Name, Value Value)> properties,
        CancellationToken cancellationToken = default) =>
        WmiResponse.Instance(await SendAsync(PutRequest(className, keys, properties), cancellationToken).ConfigureAwait(false));

    private Request PutRequest(
        string className,
        IReadOnlyList<(string Name, string Value)>? keys,
        IReadOnlyList<(string Name, Value Value)> properties)
    {
        var uri = Uri(className);
        if (_settings.IsStandard)
        {
            // Servers other than Windows take no `xsi:nil`: a property without a value is left out.
            properties = [.. properties.Where(p => p.Value is not Value.NullValue)];
        }

        return Request.Put(uri, keys, CimXml.InstanceXml(className, uri, properties));
    }

    /// <summary>Deletes an instance.</summary>
    public async Task DeleteAsync(
        string className,
        IReadOnlyList<(string Name, string Value)>? keys,
        CancellationToken cancellationToken = default) =>
        Response.Body(await SendAsync(Request.Delete(Uri(className), keys), cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// Subscribes to a WQL event query, such as
    /// <c>SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'</c>.
    /// </summary>
    /// <param name="wql">The query.</param>
    /// <param name="lifetime">When the subscription ends; null lets the server choose (WinRM: 10 minutes).</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async Task<WinRmSubscription> SubscribeAsync(
        string wql,
        TimeSpan? lifetime = null,
        CancellationToken cancellationToken = default)
    {
        var request = WmiRequest.SubscribeWqlExpiring(Namespace, wql, lifetime is { } t ? Milliseconds(t) : null);
        var subscription = Subscription.Decode(await SendAsync(request, cancellationToken).ConfigureAwait(false));
        return new WinRmSubscription(this, request.ResourceUri, subscription);
    }

    /// <inheritdoc />
    public IAsyncEnumerable<WmiRow> WatchRowsAsync(string wql, CancellationToken cancellationToken = default) =>
        WatchRowsAsync(wql, null, cancellationToken);

    IAsyncEnumerable<IReadOnlyList<WmiRow>> IWmiEventBatches.WatchBatchesAsync(
        string wql, CancellationToken cancellationToken) =>
        WatchBatchesAsync(wql, null, cancellationToken);

    /// <summary>
    /// The same with subscriptions that end after <paramref name="lifetime"/>. WinRM does not renew them: at half of its time,
    /// another one takes the place of each.
    /// </summary>
    internal async IAsyncEnumerable<WmiRow> WatchRowsAsync(
        string wql, TimeSpan? lifetime, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await foreach (var batch in WatchBatchesAsync(wql, lifetime, cancellationToken).ConfigureAwait(false))
        {
            foreach (var row in batch)
            {
                yield return row;
            }
        }
    }

    internal async IAsyncEnumerable<IReadOnlyList<WmiRow>> WatchBatchesAsync(
        string wql, TimeSpan? lifetime, [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        // Also shorter than what most devices on the way allow without traffic.
        var wait = TimeSpan.FromSeconds(Math.Min(20, OperationTimeout.TotalSeconds / 2));
        var subscription = await SubscribeAsync(wql, lifetime, cancellationToken).ConfigureAwait(false);
        try
        {
            yield return [];
            var start = Stopwatch.GetTimestamp();
            while (true)
            {
                var slice = wait;
                IReadOnlyList<Instance> events = [];
                if (subscription.Lifetime is { } time)
                {
                    slice = time / 4 < wait ? time / 4 : wait;
                    if (Stopwatch.GetElapsedTime(start) >= time / 2)
                    {
                        var next = await SubscribeAsync(wql, lifetime, cancellationToken).ConfigureAwait(false);
                        var last = subscription;
                        (subscription, start) = (next, Stopwatch.GetTimestamp());
                        events = await LastAsync(last, cancellationToken).ConfigureAwait(false);
                    }
                }

                if (events.Count == 0)
                {
                    events = await subscription.NextAsync(slice, cancellationToken: cancellationToken).ConfigureAwait(false);
                }

                var rows = new List<WmiRow>(events.Count);
                foreach (var instance in events)
                {
                    var schema = instance.ClassName is { } name
                        ? await KnownClassAsync(name, cancellationToken).ConfigureAwait(false)
                        : null;
                    rows.Add(await RowOfAsync(schema ?? Untyped(instance), instance, null, null, cancellationToken)
                        .ConfigureAwait(false));
                }

                yield return rows;
            }
        }
        finally
        {
            await subscription.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// All that came to a subscription before the one that follows it. If it has ended already, events are lost: that is an
    /// error.
    /// </summary>
    private static async Task<IReadOnlyList<Instance>> LastAsync(
        WinRmSubscription subscription, CancellationToken cancellationToken)
    {
        await using (subscription.ConfigureAwait(false))
        {
            var events = new List<Instance>();
            while (true)
            {
                var page = await subscription.NextAsync(TimeSpan.FromMilliseconds(1), cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                if (page.Count == 0)
                {
                    return events;
                }

                events.AddRange(page);
            }
        }
    }

    internal static uint Milliseconds(TimeSpan time)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(time.Ticks, nameof(time));
        return (uint)Math.Min(time.TotalMilliseconds, uint.MaxValue);
    }

    /// <summary>With Digest, the classes of the schemas of the DMTF and Intel have their own URIs.</summary>
    private string Uri(string className) =>
        (_settings.IsStandard ? WmiInspect.StandardResourceUri(className) : null)
        ?? WmiRequest.WmiResourceUri(Namespace, className);

    public ValueTask DisposeAsync() => _ownsTransport ? _transport.DisposeAsync() : ValueTask.CompletedTask;

    public void Dispose()
    {
        if (_ownsTransport)
        {
            _transport.Dispose();
        }
    }
}

/// <summary>A subscription to events, which the client asks for. Not for concurrent use.</summary>
public sealed class WinRmSubscription : IAsyncDisposable
{
    private readonly WinRmClient _client;
    private readonly string _resourceUri;
    private readonly SubscriptionManager _manager;
    private string _context;
    private bool _ended;

    internal WinRmSubscription(WinRmClient client, string resourceUri, Subscription subscription)
    {
        _client = client;
        _resourceUri = resourceUri;
        _context = subscription.Context;

        // The subscription's own address when the server names none for its manager.
        _manager = subscription.Manager.ResourceUri.Length > 0
            ? subscription.Manager
            : subscription.Manager with { ResourceUri = resourceUri };
        Lifetime = Time(subscription.ExpiresMs);
    }

    /// <summary>The lifetime the server granted last, from that response on; null when it did not say.</summary>
    public TimeSpan? Lifetime { get; private set; }

    /// <summary>
    /// Waits at most <paramref name="wait"/>, which must be less than <see cref="WinRmClient.OperationTimeout"/>, for up
    /// to <paramref name="max"/> events. None is not an error.
    /// </summary>
    public async Task<IReadOnlyList<Instance>> NextAsync(
        TimeSpan wait,
        uint max = 100,
        CancellationToken cancellationToken = default)
    {
        var request = Request.PullEvents(_resourceUri, _context, max, WinRmClient.Milliseconds(wait));
        var page = WmiResponse.Events(await _client.SendAsync(request, cancellationToken).ConfigureAwait(false), _context);
        _context = page.Context ?? _context;
        return page.Items;
    }

    /// <summary>
    /// Asks for <paramref name="lifetime"/> more. WinRM refuses it (<c>e:UnableToRenew</c>): subscribe again before
    /// <see cref="Lifetime"/> is over.
    /// </summary>
    public async Task RenewAsync(TimeSpan lifetime, CancellationToken cancellationToken = default)
    {
        var request = Request.Renew(_manager, WinRmClient.Milliseconds(lifetime));
        Lifetime = Time(Response.Renewed(await _client.SendAsync(request, cancellationToken).ConfigureAwait(false)));
    }

    /// <summary>Ends the subscription.</summary>
    public async Task UnsubscribeAsync(CancellationToken cancellationToken = default)
    {
        Response.Body(await _client.SendAsync(Request.Unsubscribe(_manager), cancellationToken).ConfigureAwait(false));
        _ended = true;
    }

    /// <summary>Ends the subscription if it has not ended; the server ends it later if that fails.</summary>
    public async ValueTask DisposeAsync()
    {
        if (_ended)
        {
            return;
        }

        _ended = true;
        try
        {
            using var limit = new CancellationTokenSource(WinRmClient.ReleaseTimeout);
            await UnsubscribeAsync(limit.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // It expires by itself.
        }
    }

    private static TimeSpan? Time(ulong? ms) =>
        ms is { } value ? TimeSpan.FromMilliseconds(Math.Min(value, int.MaxValue)) : null;
}
