using System.Collections;

namespace Devolutions.IronPosh.Psrp;

/// <summary>The kinds of <see cref="PsCollection"/> (MS-PSRP 2.2.5.2.6).</summary>
public enum PsCollectionKind
{
    /// <summary><c>LST</c>: arrays and lists.</summary>
    List,

    /// <summary><c>STK</c>.</summary>
    Stack,

    /// <summary><c>QUE</c>.</summary>
    Queue,

    /// <summary><c>IE</c>: other enumerable objects. PowerShell sends it, MS-PSRP does not describe it.</summary>
    Enumerable,
}

/// <summary>An array, a list, or another sequence of values.</summary>
public sealed class PsCollection : PsObject, IReadOnlyList<PsValue>
{
    private static readonly string[] ArrayListTypes = ["System.Collections.ArrayList", "System.Object"];
    private static readonly string[] ArrayTypes = ["System.Object[]", "System.Array", "System.Object"];

    private readonly List<PsValue> _items = [];

    public PsCollectionKind Kind { get; init; }

    public int Count => _items.Count;

    public PsValue this[int index] => _items[index];

    public void Add(PsValue value)
    {
        ArgumentNullException.ThrowIfNull(value);
        _items.Add(value);
    }

    /// <summary>An array of any values (<c>object[]</c>).</summary>
    public static PsCollection Array(params IEnumerable<PsValue> items) => Create(ArrayTypes, items);

    /// <summary>An <c>ArrayList</c>, which PowerShell uses in its own messages.</summary>
    public static PsCollection ArrayList(params IEnumerable<PsValue> items) => Create(ArrayListTypes, items);

    /// <summary>A list of the type names given.</summary>
    public static PsCollection Create(IReadOnlyList<string> typeNames, IEnumerable<PsValue> items)
    {
        var result = new PsCollection { TypeNames = typeNames };
        foreach (var item in items)
        {
            result.Add(item);
        }

        return result;
    }

    internal static PsCollection From(IEnumerable items)
    {
        var result = new PsCollection { TypeNames = ArrayTypes };
        foreach (var item in items)
        {
            result.Add(From(item));
        }

        return result;
    }

    public List<PsValue>.Enumerator GetEnumerator() => _items.GetEnumerator();

    IEnumerator<PsValue> IEnumerable<PsValue>.GetEnumerator() => GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>The texts of the items, separated by spaces as PowerShell does in a string.</summary>
    public override string ToString() => DisplayText ?? string.Join(' ', _items.Select(ShortText));
}
