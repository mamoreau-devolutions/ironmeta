using System.Text;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Server;

/// <summary>A call of a WMI method.</summary>
/// <param name="Target">The instance called; null for a static call.</param>
/// <param name="Input">The input parameters.</param>
/// <param name="Context">
/// The context of the call: its <c>wmi:</c> and <c>wmiarray:</c> options ([MS-WSMV] 3.1.4.1.10), such as
/// <c>__ProviderArchitecture</c>, with their values as sent.
/// </param>
public sealed record WmiMethodCall(Instance? Target, Instance Input, IReadOnlyList<(string Name, string Value)> Context);

/// <summary>
/// Implements a method: gives the output parameters, <c>ReturnValue</c> included, or throws a
/// <see cref="WsManFaultException"/>. Called concurrently, and canceled when the client goes away.
/// </summary>
public delegate Task<IReadOnlyList<(string Name, Value Value)>> WmiMethodHandler(
    WmiMethodCall call,
    CancellationToken cancellationToken);

/// <summary>
/// The data of the server, in memory: instances by namespace and class, class definitions, methods and events. All
/// members may be called concurrently. Names compare without case, and <c>root\cimv2</c> is <c>root/cimv2</c>.
/// </summary>
public sealed class Repository
{
    /// <summary>The events kept per namespace until the subscriptions take them; the oldest is dropped beyond.</summary>
    public const int MaxPendingEvents = 10_000;

    /// <summary>The class whose instances are the namespaces right below another one.</summary>
    private const string NamespaceClass = "__NAMESPACE";

    /// <summary>The superclasses followed.</summary>
    private const int MaxInheritance = 64;

    private readonly object _lock = new();

    /// <summary>By normalized namespace.</summary>
    private readonly Dictionary<string, List<Instance>> _instances = [];

    /// <summary>The names of the key properties, by namespace and class.</summary>
    private readonly Dictionary<(string Namespace, string Class), string[]> _keys = [];
    private readonly Dictionary<(string Namespace, string Class, string Method), WmiMethodHandler> _methods = [];

    /// <summary>The CIM-XML definitions, by namespace and class.</summary>
    private readonly Dictionary<(string Namespace, string Class), string> _classes = [];

    /// <summary>The classes that ever had an instance, keys or a definition.</summary>
    private readonly HashSet<(string Namespace, string Class)> _names = [];

    /// <summary>
    /// The events by namespace, with their sequence numbers: each subscription reads them from its own cursor, so that
    /// each gets every event raised since it was made.
    /// </summary>
    private readonly Dictionary<string, Queue<(long Sequence, Instance Event)>> _events = [];
    private long _nextEvent;
    private TaskCompletionSource _raised = NewSignal();

    /// <summary>Adds an instance, whose <see cref="Instance.ClassName"/> must be set.</summary>
    public void Add(string ns, Instance instance)
    {
        ArgumentNullException.ThrowIfNull(ns);
        ArgumentNullException.ThrowIfNull(instance);
        if (string.IsNullOrEmpty(instance.ClassName))
        {
            throw new ArgumentException("the instance has no class name", nameof(instance));
        }

        lock (_lock)
        {
            AddLocked(ns, instance);
        }
    }

    /// <summary>
    /// Adds an instance, in the place of the one that has the same keys if there is one. The class has declared keys.
    /// </summary>
    public void Replace(string ns, Instance instance)
    {
        ArgumentNullException.ThrowIfNull(ns);
        ArgumentNullException.ThrowIfNull(instance);
        var className = instance.ClassName ?? "";
        List<(string Name, string Value)> selectors =
            [.. Keys(ns, className).Where(key => instance.Text(key) is not null).Select(key => (key, instance.Text(key)!))];
        lock (_lock)
        {
            if (selectors.Count > 0)
            {
                Remove(ns, className, selectors);
            }

            Add(ns, instance);
        }
    }

    /// <summary>Declares the key properties of a class: they name the instance that a <c>Create</c> makes.</summary>
    public void SetKeys(string ns, string className, params string[] keys)
    {
        lock (_lock)
        {
            _names.Add(Key(ns, className));
            _keys[Key(ns, className)] = [.. keys];
        }
    }

    /// <summary>The key properties of a class; empty when not declared.</summary>
    public IReadOnlyList<string> Keys(string ns, string className)
    {
        lock (_lock)
        {
            return _keys.GetValueOrDefault(Key(ns, className)) ?? (IsNamespaceClass(className) ? ["Name"] : []);
        }
    }

    /// <summary>
    /// Adds a class definition, a CIM-XML <c>&lt;CLASS NAME="..."&gt;</c> element (DSP0201). Its <c>key</c> qualifiers
    /// declare the keys of the class.
    /// </summary>
    /// <exception cref="WsManException">The definition is malformed.</exception>
    public void AddClass(string ns, string classXml)
    {
        ArgumentNullException.ThrowIfNull(classXml);
        var schema = ClassSchema.FromElement(Xml.Parse(classXml));
        var keys = schema.Keys().ToArray();
        lock (_lock)
        {
            if (keys.Length > 0)
            {
                _keys[Key(ns, schema.Name)] = keys;
            }

            _names.Add(Key(ns, schema.Name));
            _classes[Key(ns, schema.Name)] = classXml;
        }
    }

    /// <summary>The CIM-XML definition of a class, as added; null if there is none.</summary>
    public string? Class(string ns, string className)
    {
        lock (_lock)
        {
            return _classes.GetValueOrDefault(Key(ns, className));
        }
    }

    /// <summary>
    /// The CIM-XML definition of a class as WinRM gives it: with the properties and methods it inherits from the
    /// superclasses that the namespace defines (<c>PROPAGATED="true"</c>), and the <c>CLASSORIGIN</c> of each.
    /// </summary>
    public string? ClassDefinition(string ns, string className)
    {
        if (Class(ns, className) is not { } xml)
        {
            return null;
        }

        var definition = Xml.Parse(xml);
        var name = definition.Attribute("NAME") ?? className;
        foreach (var member in definition.Children.Where(IsMember))
        {
            SetAttribute(member, "CLASSORIGIN", name);
        }

        var inherited = new List<Element>();
        var seen = new HashSet<string> { AsciiCase.ToLower(name) };
        var superclass = definition.Attribute("SUPERCLASS");
        while (superclass is not null
            && seen.Count <= MaxInheritance
            && seen.Add(AsciiCase.ToLower(superclass))
            && Class(ns, superclass) is { } parentXml)
        {
            var parent = Xml.Parse(parentXml);
            var parentName = parent.Attribute("NAME") ?? superclass;
            foreach (var member in parent.Children.Where(IsMember))
            {
                if (definition.Children.Find(e => IsSameMember(e, member)) is { } redeclared)
                {
                    // An override keeps the origin of the declaration.
                    SetAttribute(redeclared, "PROPAGATED", "true");
                    SetAttribute(redeclared, "CLASSORIGIN", member.Attribute("CLASSORIGIN") ?? parentName);
                }
                else if (!inherited.Exists(e => IsSameMember(e, member)))
                {
                    SetAttribute(member, "PROPAGATED", "true");
                    if (member.Attribute("CLASSORIGIN") is null)
                    {
                        SetAttribute(member, "CLASSORIGIN", parentName);
                    }

                    inherited.Add(member);
                }
            }

            superclass = parent.Attribute("SUPERCLASS");
        }

        if (inherited.Count == 0)
        {
            return xml;
        }

        // Qualifiers, then the properties (inherited first), then the methods.
        var own = definition.Children;
        definition.Children =
        [
            .. own.Where(e => !IsMember(e)),
            .. inherited.Where(e => !IsMethod(e)),
            .. own.Where(e => IsMember(e) && !IsMethod(e)),
            .. inherited.Where(IsMethod),
            .. own.Where(IsMethod),
        ];
        var text = new StringBuilder();
        WriteElement(definition, text);
        return text.ToString();
    }

    /// <summary>Implements a method of a class.</summary>
    public void OnMethod(string ns, string className, string method, WmiMethodHandler handler)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(handler);
        var (space, name) = Key(ns, className);
        lock (_lock)
        {
            _methods[(space, name, AsciiCase.ToLower(method))] = handler;
        }
    }

    /// <summary>Implements a method of a class that answers at once.</summary>
    public void OnMethod(
        string ns,
        string className,
        string method,
        Func<WmiMethodCall, IReadOnlyList<(string Name, Value Value)>> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        OnMethod(ns, className, method, (call, _) => Task.FromResult(handler(call)));
    }

    /// <summary>
    /// Raises an event, an instance of an event class such as <c>__InstanceCreationEvent</c>, for the subscriptions of
    /// the namespace whose query selects it.
    /// </summary>
    public void RaiseEvent(string ns, Instance e)
    {
        ArgumentNullException.ThrowIfNull(ns);
        ArgumentNullException.ThrowIfNull(e);
        TaskCompletionSource raised;
        lock (_lock)
        {
            var space = Normalize(ns);
            if (!_events.TryGetValue(space, out var pending))
            {
                _events[space] = pending = new Queue<(long Sequence, Instance Event)>();
            }

            if (pending.Count >= MaxPendingEvents)
            {
                pending.Dequeue();
            }

            pending.Enqueue((_nextEvent++, Copy(e)));
            raised = _raised;
            _raised = NewSignal();
        }

        raised.TrySetResult();
    }

    /// <summary>The instances of a class, without those of its subclasses.</summary>
    public IReadOnlyList<Instance> Instances(string ns, string className)
    {
        lock (_lock)
        {
            return [.. OfClass(ns, className).Select(Copy)];
        }
    }

    /// <summary>All the instances of a namespace.</summary>
    internal List<Instance> InstancesIn(string ns)
    {
        lock (_lock)
        {
            return [.. All(ns).Select(Copy)];
        }
    }

    /// <summary>Completes at the next event raised, in any namespace.</summary>
    internal Task NextEvent()
    {
        lock (_lock)
        {
            return _raised.Task;
        }
    }

    /// <summary>Where a subscription made now starts to read the events.</summary>
    internal long EventCursor()
    {
        lock (_lock)
        {
            return _nextEvent;
        }
    }

    /// <summary>
    /// Up to <paramref name="max"/> events raised since <paramref name="cursor"/> that <paramref name="query"/> selects;
    /// the cursor moves past those looked at. They stay for the other subscriptions.
    /// </summary>
    internal List<Instance> TakeEvents(string ns, WqlQuery query, ref long cursor, int max)
    {
        var selected = new List<Instance>();
        lock (_lock)
        {
            if (!_events.TryGetValue(Normalize(ns), out var pending))
            {
                return selected;
            }

            foreach (var (sequence, e) in pending)
            {
                if (selected.Count >= max)
                {
                    break;
                }

                if (sequence < cursor)
                {
                    continue;
                }

                cursor = sequence + 1;
                if (IsOf(e, query.Class) && query.Selects(e))
                {
                    selected.Add(Copy(e));
                }
            }
        }

        return selected;
    }

    /// <summary>The events that wait in a namespace.</summary>
    internal List<Instance> PendingEvents(string ns)
    {
        lock (_lock)
        {
            return _events.TryGetValue(Normalize(ns), out var pending) ? [.. pending.Select(p => p.Event)] : [];
        }
    }

    internal WmiMethodHandler? Method(string ns, string className, string method)
    {
        var (space, name) = Key(ns, className);
        lock (_lock)
        {
            return _methods.GetValueOrDefault((space, name, AsciiCase.ToLower(method)));
        }
    }

    /// <summary>The instance whose properties match the selectors; null if there is none.</summary>
    internal Instance? Find(string ns, string className, IReadOnlyList<(string Name, string Value)> selectors)
    {
        lock (_lock)
        {
            return Matching(ns, className, selectors).FirstOrDefault() is { } found ? Copy(found) : null;
        }
    }

    /// <summary>The only instance that the selectors match; null if there is none.</summary>
    /// <exception cref="WsManFaultException">They match several.</exception>
    internal Instance? FindOne(string ns, string className, IReadOnlyList<(string Name, string Value)> selectors)
    {
        lock (_lock)
        {
            return FindOneLocked(ns, className, selectors) is { } found ? Copy(found) : null;
        }
    }

    /// <summary>
    /// Sets properties of the only instance that the selectors match, and gives it; null if there is none.
    /// </summary>
    /// <exception cref="WsManFaultException">They match several.</exception>
    internal Instance? Update(
        string ns,
        string className,
        IReadOnlyList<(string Name, string Value)> selectors,
        IReadOnlyList<(string Name, Value Value)> properties)
    {
        lock (_lock)
        {
            if (FindOneLocked(ns, className, selectors) is not { } instance)
            {
                return null;
            }

            foreach (var (name, value) in properties)
            {
                var index = instance.Properties.FindIndex(p => AsciiCase.Equals(p.Name, name));
                if (index < 0)
                {
                    instance.Properties.Add((name, value));
                }
                else
                {
                    instance.Properties[index] = (instance.Properties[index].Name, value);
                }
            }

            return Copy(instance);
        }
    }

    /// <summary>
    /// Adds an instance, unless one has the same keys, and gives its key values: those of all its properties when the
    /// keys of the class are not known. Null when it exists.
    /// </summary>
    internal List<(string Name, string Value)>? Create(string ns, Instance instance)
    {
        var className = instance.ClassName!;
        lock (_lock)
        {
            var keys = _keys.GetValueOrDefault(Key(ns, className)) ?? [];
            var selectors = new List<(string Name, string Value)>();
            foreach (var (name, value) in instance.Properties)
            {
                if ((keys.Length == 0 || keys.Any(k => AsciiCase.Equals(k, name))) && KeyText(value) is { } text)
                {
                    selectors.Add((name, text));
                }
            }

            if (selectors.Count > 0 && Matching(ns, className, selectors).Any())
            {
                return null;
            }

            AddLocked(ns, instance);
            return selectors;
        }
    }

    /// <summary>Removes the only instance that the selectors match; whether there was one.</summary>
    /// <exception cref="WsManFaultException">They match several.</exception>
    internal bool Remove(string ns, string className, IReadOnlyList<(string Name, string Value)> selectors)
    {
        lock (_lock)
        {
            return FindOneLocked(ns, className, selectors) is { } instance
                && _instances[Normalize(ns)].RemoveAll(i => ReferenceEquals(i, instance)) > 0;
        }
    }

    /// <summary>
    /// Whether a class exists: it is one of the system, or has or had an instance, keys, a definition or a method, or it is the
    /// superclass of another one.
    /// </summary>
    internal bool HasClass(string ns, string className)
    {
        var key = Key(ns, className);
        lock (_lock)
        {
            return className.StartsWith("__", StringComparison.Ordinal)
                || _names.Contains(key)
                || _methods.Keys.Any(m => (m.Namespace, m.Class) == key)
                || DescendantsLocked(ns, className).Count > 0;
        }
    }

    /// <summary>
    /// Whether a namespace exists: it was created, or it, or one below it, holds instances, classes or methods.
    /// </summary>
    internal bool HasNamespace(string ns)
    {
        var space = Normalize(ns);
        lock (_lock)
        {
            return Namespaces().Any(n => n == space || n.StartsWith(space + "/", StringComparison.Ordinal));
        }
    }

    /// <summary>The names of the namespaces right below one (<c>cimv2</c> for <c>root</c>), sorted.</summary>
    internal List<string> ChildNamespaces(string ns)
    {
        var prefix = Normalize(ns) + "/";
        lock (_lock)
        {
            return
            [
                .. Namespaces()
                    .Where(n => n.StartsWith(prefix, StringComparison.Ordinal))
                    .Select(n => n[prefix.Length..].Split('/')[0])
                    .Where(n => n.Length > 0)
                    .Distinct()
                    .Order(StringComparer.Ordinal),
            ];
        }
    }

    /// <summary>Removes a class, its subclasses and their instances; whether the class was there.</summary>
    internal bool RemoveClass(string ns, string className)
    {
        lock (_lock)
        {
            if (!_classes.ContainsKey(Key(ns, className)))
            {
                return false;
            }

            foreach (var doomed in DescendantsLocked(ns, className).Append(AsciiCase.ToLower(className)))
            {
                _classes.Remove(Key(ns, doomed));
                _names.Remove(Key(ns, doomed));
                _keys.Remove(Key(ns, doomed));
                if (_instances.TryGetValue(Normalize(ns), out var instances))
                {
                    instances.RemoveAll(i => IsOf(i, doomed));
                }
            }

            return true;
        }
    }

    /// <summary>The classes that derive from one, directly or not, in lower case.</summary>
    internal List<string> Descendants(string ns, string className)
    {
        lock (_lock)
        {
            return DescendantsLocked(ns, className);
        }
    }

    /// <summary>The instances of a class, and with <paramref name="deep"/> those of its subclasses.</summary>
    internal List<Instance> InstancesOf(string ns, string className, bool deep)
    {
        lock (_lock)
        {
            if (IsNamespaceClass(className))
            {
                return [.. OfClass(ns, className).Select(Copy)];
            }

            var classes = new HashSet<string> { AsciiCase.ToLower(className) };
            if (deep)
            {
                classes.UnionWith(DescendantsLocked(ns, className));
            }

            return
            [
                .. All(ns).Where(i => i.ClassName is { } name && classes.Contains(AsciiCase.ToLower(name))).Select(Copy),
            ];
        }
    }

    /// <summary>The CIM-XML definitions of the classes of a namespace.</summary>
    internal List<string> ClassesIn(string ns)
    {
        lock (_lock)
        {
            return ClassesInLocked(ns);
        }
    }

    /// <summary>The instances, keys and classes, as a backup holds them.</summary>
    internal RepositorySnapshot Snapshot()
    {
        lock (_lock)
        {
            return new RepositorySnapshot(CopyOf(_instances), new(_keys), new(_classes), [.. _names]);
        }
    }

    /// <summary>Goes back to the data of a snapshot, and drops the pending events.</summary>
    internal void Restore(RepositorySnapshot snapshot)
    {
        lock (_lock)
        {
            Replace(_instances, CopyOf(snapshot.Instances));
            Replace(_keys, snapshot.Keys);
            Replace(_classes, snapshot.Classes);
            _names.Clear();
            _names.UnionWith(snapshot.Names);
            _events.Clear();
        }

        static void Replace<TKey, TValue>(Dictionary<TKey, TValue> target, Dictionary<TKey, TValue> source)
            where TKey : notnull
        {
            target.Clear();
            foreach (var (key, value) in source)
            {
                target.Add(key, value);
            }
        }
    }

    /// <summary><c>root\cimv2</c>, <c>root/cimv2</c> and <c>ROOT/CIMV2</c> are the same namespace.</summary>
    internal static string Normalize(string ns) => AsciiCase.ToLower(ns.Replace('\\', '/').Trim('/'));

    internal static bool IsOf(Instance instance, string className) =>
        instance.ClassName is { } name && AsciiCase.Equals(name, className);

    /// <summary>The text of a scalar, which selectors and WQL literals compare with; null for another value.</summary>
    internal static string? TextOf(Value value) => value switch
    {
        Value.TextValue text => text.Content,
        Value.DateTimeValue dateTime => dateTime.Content,
        Value.IntervalValue interval => interval.Content,
        _ => null,
    };

    /// <summary>The text of the value of a key: for a reference, the path.</summary>
    internal static string? KeyText(Value value) =>
        value is Value.ReferenceValue { Reference: var reference } ? reference.ToPath() : TextOf(value);

    /// <summary>
    /// Whether a path is that of the instance that the reference refers to; whatever their namespaces, which the test server
    /// does not compare.
    /// </summary>
    private static bool IsPathOf(string path, Reference reference) =>
        PathParts.Parse(path) is { } parts
        && AsciiCase.Equals(parts.Class, reference.ClassName)
        && parts.Keys.Count == reference.Selectors.Count
        && parts.Keys.All(k => reference.Selectors.Exists(s =>
            (k.Name.Length == 0 || AsciiCase.Equals(k.Name, s.Name)) && AsciiCase.Equals(k.Value, s.Value)));

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static (string Namespace, string Class) Key(string ns, string className)
    {
        ArgumentNullException.ThrowIfNull(ns);
        ArgumentNullException.ThrowIfNull(className);
        return (Normalize(ns), AsciiCase.ToLower(className));
    }

    private static Instance Copy(Instance instance) => instance with { Properties = [.. instance.Properties] };

    private static Dictionary<string, List<Instance>> CopyOf(Dictionary<string, List<Instance>> instances) =>
        instances.ToDictionary(e => e.Key, e => e.Value.ConvertAll(Copy));

    private static bool IsNamespaceClass(string className) => AsciiCase.Equals(className, NamespaceClass);

    private static bool IsMethod(Element element) => element.Name == "METHOD";

    private static bool IsMember(Element element) =>
        element.Name is "PROPERTY" or "PROPERTY.ARRAY" or "PROPERTY.REFERENCE" or "METHOD";

    private static bool IsSameMember(Element a, Element b) =>
        IsMember(a)
        && IsMethod(a) == IsMethod(b)
        && a.Attribute("NAME") is { } left
        && b.Attribute("NAME") is { } right
        && AsciiCase.Equals(left, right);

    private static void SetAttribute(Element element, string name, string value)
    {
        var index = element.Attributes.FindIndex(a => a.Name == name);
        if (index < 0)
        {
            element.Attributes.Add((name, value));
        }
        else
        {
            element.Attributes[index] = (name, value);
        }
    }

    /// <summary>Writes an element of CIM-XML, which has no mixed content. Its depth is bounded by the parser.</summary>
    private static void WriteElement(Element element, StringBuilder text)
    {
        var name = element.Prefix is { } prefix ? $"{prefix}:{element.Name}" : element.Name;
        text.Append('<').Append(name);
        foreach (var (attribute, value) in element.Attributes)
        {
            text.Append(' ').Append(attribute).Append("=\"").Append(Xml.Escape(value)).Append('"');
        }

        if (element.Text.Length == 0 && element.Children.Count == 0)
        {
            text.Append("/>");
            return;
        }

        text.Append('>').Append(Xml.Escape(element.Text));
        foreach (var child in element.Children)
        {
            WriteElement(child, text);
        }

        text.Append("</").Append(name).Append('>');
    }

    private List<Instance> All(string ns) => _instances.GetValueOrDefault(Normalize(ns)) ?? [];

    private void AddLocked(string ns, Instance instance)
    {
        var space = Normalize(ns);
        if (!_instances.TryGetValue(space, out var instances))
        {
            _instances[space] = instances = [];
        }

        _names.Add(Key(ns, instance.ClassName!));
        instances.Add(Copy(instance));
    }

    /// <summary>The instances of a class. For <c>__NAMESPACE</c>, those added, and the other namespaces below this one.</summary>
    private IEnumerable<Instance> OfClass(string ns, string className)
    {
        var instances = All(ns).Where(i => IsOf(i, className));
        if (!IsNamespaceClass(className))
        {
            return instances;
        }

        List<Instance> children = [.. instances];
        var others = ChildNamespaces(ns).Where(name => !children.Exists(c => AsciiCase.Equals(c.Text("Name") ?? "", name)));
        return [.. children, .. others.Select(name => Instance.New(NamespaceClass, "").With("Name", Value.Text(name)))];
    }

    private IEnumerable<Instance> Matching(
        string ns,
        string className,
        IReadOnlyList<(string Name, string Value)> selectors) =>
        OfClass(ns, className).Where(i => selectors.All(s =>
            i.Get(s.Name) switch
            {
                null => false,
                Value.ReferenceValue reference => IsPathOf(s.Value, reference.Reference),
                var value => TextOf(value) is { } text && AsciiCase.Equals(text, s.Value),
            }));

    /// <summary>
    /// With selectors that match several instances, taking the first would read, change or delete one that the client did
    /// not mean.
    /// </summary>
    private Instance? FindOneLocked(string ns, string className, IReadOnlyList<(string Name, string Value)> selectors)
    {
        Instance? found = null;
        foreach (var instance in Matching(ns, className, selectors))
        {
            found = found is null
                ? instance
                : throw Faults.Sender("w:InvalidSelectors", "the selectors match more than one instance");
        }

        return found;
    }

    private IEnumerable<string> Namespaces() =>
    [
        .. _instances.Keys,
        .. _names.Select(k => k.Namespace),
        .. _methods.Keys.Select(k => k.Namespace),
        .. _instances.SelectMany(e => e.Value
            .Where(i => IsNamespaceClass(i.ClassName ?? "") && i.Text("Name") is not null)
            .Select(i => $"{e.Key}/{Normalize(i.Text("Name")!)}")),
    ];

    private List<string> ClassesInLocked(string ns)
    {
        var space = Normalize(ns);
        return [.. _classes.Where(c => c.Key.Namespace == space).Select(c => c.Value)];
    }

    private List<string> DescendantsLocked(string ns, string className)
    {
        var children = ClassesInLocked(ns)
            .Select(xml => ClassSchema.FromElement(Xml.Parse(xml)))
            .Where(schema => schema.Superclass is not null)
            .ToLookup(schema => AsciiCase.ToLower(schema.Superclass!), schema => AsciiCase.ToLower(schema.Name));
        var found = new List<string> { AsciiCase.ToLower(className) };
        var seen = new HashSet<string>(found);
        for (var i = 0; i < found.Count; i++)
        {
            found.AddRange(children[found[i]].Where(seen.Add));
        }

        found.RemoveAt(0);
        return found;
    }
}

/// <summary>The data of a <see cref="Repository"/>, without its methods and pending events.</summary>
internal sealed record RepositorySnapshot(
    Dictionary<string, List<Instance>> Instances,
    Dictionary<(string Namespace, string Class), string[]> Keys,
    Dictionary<(string Namespace, string Class), string> Classes,
    HashSet<(string Namespace, string Class)> Names);
