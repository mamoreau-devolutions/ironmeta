using System.Collections;
using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Interfaces.TaskScheduler;

/// <summary>
/// A part of the definition of a task: a view of an XML element. Its properties read and write child elements, and are
/// null without them; everything else in the XML stays as it is.
/// </summary>
/// <remarks>
/// A property whose element holds no valid value throws a <see cref="WireFormatException"/> when it is read, so that
/// such a task can still be read, changed and written. <see cref="Xml"/> gives access to what has no property.
/// </remarks>
public abstract class TaskElement
{
    /// <summary>The XML namespace of tasks.</summary>
    public static readonly XNamespace Namespace = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    private readonly XElement? _element;
    private readonly TaskElement? _parent;
    private readonly string _name;

    /// <summary>A view of an element that exists.</summary>
    private protected TaskElement(XElement element) => (_element, _name) = (element, element.Name.LocalName);

    /// <summary>A view of the child <paramref name="name"/>, which setting a property creates.</summary>
    private protected TaskElement(TaskElement parent, string name) => (_parent, _name) = (parent, name);

    /// <summary>The element; null if it is optional and absent.</summary>
    public XElement? Xml => _element ?? _parent!.Child(_name);

    /// <summary>The children that the model knows, in the order of the schema.</summary>
    private protected abstract IReadOnlyList<string> ChildOrder { get; }

    internal XElement GetOrCreateXml() => Xml ?? _parent!.GetOrAddChild(_name);

    private protected static XElement NewElement(string name) => new(Namespace + name);

    private protected XElement? Child(string name) => Xml?.Element(Namespace + name);

    private protected XElement GetOrAddChild(string name)
    {
        var element = GetOrCreateXml();
        if (element.Element(Namespace + name) is { } child)
        {
            return child;
        }

        child = NewElement(name);

        // In front of the first child that the schema puts after it.
        var order = ChildOrder;
        var position = IndexOf(order, name);
        foreach (var other in element.Elements())
        {
            if (other.Name.Namespace == Namespace && IndexOf(order, other.Name.LocalName) > position)
            {
                other.AddBeforeSelf(child);
                return child;
            }
        }

        element.Add(child);
        return child;
    }

    private protected string? GetText(string name) => Child(name)?.Value;

    private protected void SetText(string name, string? value)
    {
        if (value is null)
        {
            Xml?.Elements(Namespace + name).Remove();
        }
        else
        {
            // Checked before the element is created.
            value = VerifyText(value);
            GetOrAddChild(name).Value = value;
        }
    }

    private protected string? GetAttribute(string name) => Xml?.Attribute(name)?.Value;

    private protected void SetAttribute(string name, string? value)
    {
        if (value is not null)
        {
            value = VerifyText(value);
            GetOrCreateXml().SetAttributeValue(name, value);
        }
        else
        {
            Xml?.SetAttributeValue(name, null);
        }
    }

    private protected bool? GetBoolean(string name) => GetValue(name, XmlConvert.ToBoolean);

    private protected void SetBoolean(string name, bool? value) =>
        SetText(name, value is { } v ? XmlConvert.ToString(v) : null);

    private protected int? GetInt32(string name) => GetValue(name, XmlConvert.ToInt32);

    private protected void SetInt32(string name, int? value) =>
        SetText(name, value?.ToString(CultureInfo.InvariantCulture));

    private protected Guid? GetGuid(string name) => GetValue(name, Guid.Parse);

    private protected void SetGuid(string name, Guid? value) => SetText(name, value?.ToString("B"));

    /// <summary>An <c>xs:duration</c>, whose months are 30 days and years 365.</summary>
    private protected TimeSpan? GetDuration(string name) => GetValue(name, XmlConvert.ToTimeSpan);

    private protected void SetDuration(string name, TimeSpan? value)
    {
        if (value is { } duration)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(duration, TimeSpan.Zero, nameof(value));
            SetText(name, XmlConvert.ToString(duration));
        }
        else
        {
            SetText(name, null);
        }
    }

    /// <summary>
    /// An <c>xs:dateTime</c>: of the kind <see cref="DateTimeKind.Unspecified"/> without a time zone, which is the
    /// local time of the server, <see cref="DateTimeKind.Utc"/> with <c>Z</c>, and otherwise converted to the local
    /// time of this computer.
    /// </summary>
    private protected DateTime? GetDateTime(string name) =>
        GetValue(name, text => XmlConvert.ToDateTime(text, XmlDateTimeSerializationMode.RoundtripKind));

    private protected void SetDateTime(string name, DateTime? value) =>
        SetText(name, value is { } v ? XmlConvert.ToString(v, XmlDateTimeSerializationMode.RoundtripKind) : null);

    /// <summary>A value whose text is the name of a member of <typeparamref name="T"/>.</summary>
    private protected T? GetEnum<T>(string name)
        where T : struct, Enum => GetValue(name, ParseName<T>);

    private protected void SetEnum<T>(string name, T? value)
        where T : struct, Enum
    {
        if (value is { } member && !Enum.IsDefined(member))
        {
            throw new ArgumentOutOfRangeException(nameof(value));
        }

        SetText(name, value?.ToString());
    }

    /// <summary>The flags of the empty elements in the child <paramref name="name"/>, one for each bit.</summary>
    private protected uint? GetFlags(string name, IReadOnlyList<string> bits)
    {
        if (Child(name) is not { } container)
        {
            return null;
        }

        var flags = 0u;
        for (var i = 0; i < bits.Count; i++)
        {
            if (container.Element(Namespace + bits[i]) is not null)
            {
                flags |= 1u << i;
            }
        }

        return flags;
    }

    private protected void SetFlags(string name, IReadOnlyList<string> bits, uint? value)
    {
        if (value is not { } flags)
        {
            SetText(name, null);
            return;
        }

        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(flags, 1u << bits.Count, nameof(value));
        var container = GetOrAddChild(name);
        for (var i = 0; i < bits.Count; i++)
        {
            container.Elements(Namespace + bits[i]).Remove();
        }

        for (var i = 0; i < bits.Count; i++)
        {
            if ((flags & (1u << i)) != 0)
            {
                container.Add(NewElement(bits[i]));
            }
        }
    }

    private protected static T Convert<T>(string name, string text, Func<string, T> convert)
    {
        try
        {
            return convert(text.Trim());
        }
        catch (Exception e) when (e is FormatException or OverflowException or ArgumentException)
        {
            // Without the text, which may be anything.
            throw new WireFormatException($"the {name} of the task is not valid");
        }
    }

    /// <summary>Refuses, as a mistake of the caller, what XML cannot hold.</summary>
    private protected static string VerifyText(string text)
    {
        try
        {
            return XmlConvert.VerifyXmlChars(text);
        }
        catch (XmlException)
        {
            throw new ArgumentException("the text has a character that XML does not allow");
        }
    }

    private static T ParseName<T>(string text)
        where T : struct, Enum =>
        Enum.TryParse<T>(text, out var value) && value.ToString() == text ? value : throw new FormatException();

    private static int IndexOf(IReadOnlyList<string> names, string name)
    {
        for (var i = 0; i < names.Count; i++)
        {
            if (names[i] == name)
            {
                return i;
            }
        }

        return -1;
    }

    private T? GetValue<T>(string name, Func<string, T> convert)
        where T : struct => GetText(name) is { } text ? Convert(name, text, convert) : null;
}

/// <summary>An optional part, which exists once one of its properties is set.</summary>
public abstract class TaskSection : TaskElement
{
    private protected TaskSection(TaskElement parent, string name)
        : base(parent, name)
    {
    }

    /// <summary>Whether the task has this part.</summary>
    public bool Exists => Xml is not null;

    /// <summary>Removes the part, with all it holds.</summary>
    public void Remove() => Xml?.Remove();
}

/// <summary>The triggers, the principals or the actions of a task, in order.</summary>
public sealed class TaskElementCollection<T> : IReadOnlyList<T>
    where T : TaskElement
{
    private readonly Func<XElement?> _find;
    private readonly Func<XElement> _create;
    private readonly Func<XElement, T> _view;

    internal TaskElementCollection(Func<XElement?> find, Func<XElement> create, Func<XElement, T> view) =>
        (_find, _create, _view) = (find, create, view);

    public int Count => _find()?.Elements().Count() ?? 0;

    public T this[int index]
    {
        get
        {
            ArgumentOutOfRangeException.ThrowIfNegative(index);
            return _find()?.Elements().Skip(index).FirstOrDefault() is { } element
                ? _view(element)
                : throw new ArgumentOutOfRangeException(nameof(index));
        }
    }

    /// <summary>Adds a new item at the end.</summary>
    /// <exception cref="InvalidOperationException">The item is already in a task.</exception>
    public void Add(T item)
    {
        ArgumentNullException.ThrowIfNull(item);
        var element = item.GetOrCreateXml();
        if (element.Parent is not null)
        {
            throw new InvalidOperationException("the item is already in a task");
        }

        _create().Add(element);
    }

    /// <summary>Removes an item; returns whether it was there.</summary>
    public bool Remove(T item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (item.Xml is not { Parent: { } parent } element || parent != _find())
        {
            return false;
        }

        element.Remove();
        return true;
    }

    public void Clear() => _find()?.Elements().Remove();

    /// <summary>Enumerates the items there are now: they may be removed meanwhile.</summary>
    public IEnumerator<T> GetEnumerator() =>
        (_find()?.Elements().ToList() ?? []).Select(_view).GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
