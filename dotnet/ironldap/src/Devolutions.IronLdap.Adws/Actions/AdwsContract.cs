using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <summary>A type of the custom actions (MS-ADCAP): an element that has one for each field.</summary>
public abstract class AdwsContract
{
    /// <summary>The namespace of the custom actions.</summary>
    public static readonly XNamespace Namespace = "http://schemas.microsoft.com/2008/1/ActiveDirectory/CustomActions";

    private protected AdwsContract()
    {
    }

    /// <summary>The name of the element, alone or in an array.</summary>
    internal abstract string ElementName { get; }

    /// <summary>Reads each field, or writes it, in the order of the protocol.</summary>
    internal abstract void Exchange(AdwsFields fields);

    internal static T Read<T>(XElement element)
        where T : AdwsContract, new()
    {
        var value = new T();
        value.Exchange(new AdwsFields(element, isWriting: false));
        return value;
    }

    internal XElement Write(string? name = null)
    {
        var element = new XElement(Namespace + (name ?? ElementName));
        Exchange(new AdwsFields(element, isWriting: true));
        return element;
    }
}

/// <summary>
/// The fields of an element. Each method gives the value that was read, or writes <c>value</c> and gives it back. A field that
/// is absent or null reads as the default.
/// </summary>
internal sealed class AdwsFields(XElement element, bool isWriting)
{
    private static readonly XNamespace Arrays = "http://schemas.microsoft.com/2003/10/Serialization/Arrays";
    private static readonly XName Nil = XNamespace.Get("http://www.w3.org/2001/XMLSchema-instance") + "nil";

    public static bool IsNull(XElement element) => element.Attribute(Nil)?.Value.Trim() is "true" or "1";

    /// <summary>The child of that name, unless it is null.</summary>
    public static XElement? Find(XElement element, string name) =>
        element.Element(AdwsContract.Namespace + name) is { } child && !IsNull(child) ? child : null;

    public static XElement ToElement(string name, object? content) =>
        new(AdwsContract.Namespace + name, content ?? new XAttribute(Nil, "true"));

    public static XElement ToElement(string name, IEnumerable<string> texts) =>
        ToElement(name, texts.Select(text => new XElement(Arrays + "string", text)));

    [return: NotNullIfNotNull(nameof(value))]
    public string? Text(string name, string? value)
    {
        if (isWriting)
        {
            Add(name, value);
            return value;
        }

        return Find(element, name)?.Value ?? (value is null ? null : "");
    }

    public int? Number(string name, int? value) => Convert(
        name,
        value,
        text => int.Parse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture),
        number => number.ToString(CultureInfo.InvariantCulture));

    public int Number(string name, int value) => Number(name, (int?)value) ?? 0;

    public bool Flag(string name, bool value) =>
        Convert(name, value, XmlConvert.ToBoolean, XmlConvert.ToString) ?? false;

    public TimeSpan? Duration(string name, TimeSpan? value) =>
        Convert(name, value, XmlConvert.ToTimeSpan, XmlConvert.ToString);

    public byte[]? Bytes(string name, byte[]? value)
    {
        if (isWriting)
        {
            Add(name, value is null ? null : System.Convert.ToBase64String(value));
            return value;
        }

        return Find(element, name) is { } child ? Parse(child, System.Convert.FromBase64String) : null;
    }

    /// <summary>A value of an enumeration, whose <paramref name="names"/> are in its order.</summary>
    public int Choice(string name, int value, IReadOnlyList<string> names, bool isRequired = false)
    {
        if (isWriting)
        {
            Add(name, names[value]);
            return value;
        }

        return Find(element, name) is { } child ? IndexOf(child, names)
            : isRequired ? throw new WireFormatException($"the message has no {name}")
            : 0;
    }

    public IReadOnlyList<string> Texts(string name, IReadOnlyList<string> value)
    {
        if (isWriting)
        {
            element.Add(ToElement(name, value));
            return value;
        }

        return Texts(element, name);
    }

    public static IReadOnlyList<string> Texts(XElement element, string name) =>
        [.. Find(element, name)?.Elements(Arrays + "string").Select(e => e.Value) ?? []];

    /// <summary>Values of an enumeration, each in an element <paramref name="item"/>.</summary>
    public IReadOnlyList<T> Choices<T>(
        string name,
        string item,
        IReadOnlyList<T> value,
        IReadOnlyList<string> names,
        Func<int, T> toValue,
        Func<T, int> toIndex)
    {
        if (isWriting)
        {
            element.Add(ToElement(name, value.Select(one => ToElement(item, names[toIndex(one)]))));
            return value;
        }

        var items = Find(element, name)?.Elements(AdwsContract.Namespace + item) ?? [];
        return [.. items.Select(one => toValue(IndexOf(one, names)))];
    }

    public IReadOnlyList<T> List<T>(string name, IReadOnlyList<T> value)
        where T : AdwsContract, new()
    {
        if (isWriting)
        {
            element.Add(ToElement(name, value.Select(one => one.Write())));
            return value;
        }

        var items = Find(element, name)?.Elements(AdwsContract.Namespace + new T().ElementName) ?? [];
        return [.. items.Where(item => !IsNull(item)).Select(AdwsContract.Read<T>)];
    }

    public T One<T>(string name, T value)
        where T : AdwsContract, new()
    {
        if (isWriting)
        {
            element.Add(value.Write(name));
            return value;
        }

        return AdwsContract.Read<T>(
            Find(element, name) ?? throw new WireFormatException($"the message has no {name}"));
    }

    private static int IndexOf(XElement child, IReadOnlyList<string> names)
    {
        var text = child.Value.Trim();
        for (var i = 0; i < names.Count; i++)
        {
            if (names[i] == text)
            {
                return i;
            }
        }

        throw new WireFormatException($"{child.Name.LocalName} has no valid value");
    }

    private static T Parse<T>(XElement child, Func<string, T> parse)
    {
        try
        {
            return parse(child.Value.Trim());
        }
        catch (Exception e) when (e is FormatException or OverflowException)
        {
            throw new WireFormatException($"{child.Name.LocalName} has no valid value", e);
        }
    }

    private T? Convert<T>(string name, T? value, Func<string, T> parse, Func<T, string> format)
        where T : struct
    {
        if (isWriting)
        {
            Add(name, value is { } known ? format(known) : null);
            return value;
        }

        return Find(element, name) is { } child ? Parse(child, parse) : null;
    }

    private void Add(string name, string? text) => element.Add(ToElement(name, text));
}
