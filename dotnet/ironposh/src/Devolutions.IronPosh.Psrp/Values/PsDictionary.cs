using System.Collections;
using System.Diagnostics.CodeAnalysis;

namespace Devolutions.IronPosh.Psrp;

/// <summary>A dictionary (<c>DCT</c>), in the order its entries came in. Keys that are strings are found in any case.</summary>
public sealed class PsDictionary : PsObject, IReadOnlyCollection<KeyValuePair<PsValue, PsValue>>
{
    private static readonly string[] HashtableTypes = ["System.Collections.Hashtable", "System.Object"];

    private static readonly string[] PrimitiveDictionaryTypes =
        ["System.Management.Automation.PSPrimitiveDictionary", "System.Collections.Hashtable", "System.Object"];

    private readonly List<KeyValuePair<PsValue, PsValue>> _entries = [];
    private readonly Dictionary<PsValue, int> _keys = new(KeyComparer.Instance);

    public int Count => _entries.Count;

    /// <summary>The value of a key that is a string, or a property of that name; null when there is neither.</summary>
    public override PsValue? this[string name] => TryGetValue(name, out var value) ? value : base[name];

    /// <summary>The value of a key; null when it is not there.</summary>
    public PsValue? this[PsValue key] => TryGetValue(key, out var value) ? value : null;

    public bool TryGetValue(PsValue key, [NotNullWhen(true)] out PsValue? value)
    {
        ArgumentNullException.ThrowIfNull(key);
        var found = _keys.TryGetValue(key, out var index);
        value = found ? _entries[index].Value : null;
        return found;
    }

    /// <summary>Adds an entry, or replaces the one of this key.</summary>
    public void Set(PsValue key, PsValue value)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(value);
        if (_keys.TryGetValue(key, out var index))
        {
            _entries[index] = new(key, value);
            return;
        }

        _keys.Add(key, _entries.Count);
        _entries.Add(new(key, value));
    }

    /// <summary>For collection initializers: as <see cref="Set"/>.</summary>
    public void Add(PsValue key, PsValue value) => Set(key, value);

    /// <summary>An empty <c>Hashtable</c>, as <c>@{}</c> makes.</summary>
    public static PsDictionary Hashtable() => new() { TypeNames = HashtableTypes };

    /// <summary>An empty <c>PSPrimitiveDictionary</c>, which the arguments of a session are.</summary>
    public static PsDictionary PrimitiveDictionary() => new() { TypeNames = PrimitiveDictionaryTypes };

    internal static PsDictionary From(IDictionary dictionary)
    {
        var result = Hashtable();
        foreach (DictionaryEntry entry in dictionary)
        {
            result.Set(From(entry.Key), From(entry.Value));
        }

        return result;
    }

    public List<KeyValuePair<PsValue, PsValue>>.Enumerator GetEnumerator() => _entries.GetEnumerator();

    IEnumerator<KeyValuePair<PsValue, PsValue>> IEnumerable<KeyValuePair<PsValue, PsValue>>.GetEnumerator() =>
        GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    public override string ToString() => DisplayText ?? (TypeNames.Count > 0 ? TypeNames[0] : HashtableTypes[0]);

    /// <summary>Strings in any case, other primitives by value, objects by reference.</summary>
    private sealed class KeyComparer : IEqualityComparer<PsValue>
    {
        public static readonly KeyComparer Instance = new();

        public bool Equals(PsValue? x, PsValue? y) => Text(x) is { } left && Text(y) is { } right
            ? string.Equals(left, right, StringComparison.OrdinalIgnoreCase)
            : object.Equals(x, y);

        public int GetHashCode(PsValue key) =>
            Text(key) is { } text ? StringComparer.OrdinalIgnoreCase.GetHashCode(text) : key.GetHashCode();

        private static string? Text(PsValue? key) => key is PsPrimitive { Kind: PsPrimitiveKind.String } p ? p.Text : null;
    }
}
