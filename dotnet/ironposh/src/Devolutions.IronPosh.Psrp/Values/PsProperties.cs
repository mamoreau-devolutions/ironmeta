using System.Collections;
using System.Diagnostics.CodeAnalysis;

namespace Devolutions.IronPosh.Psrp;

/// <summary>A property of a <see cref="PsObject"/>.</summary>
/// <param name="Name">The name.</param>
/// <param name="Value">The value.</param>
/// <param name="IsAdapted">
/// Whether the property is one of the .NET object itself (<c>Props</c>), and not one that PowerShell added (<c>MS</c>).
/// </param>
public readonly record struct PsProperty(string Name, PsValue Value, bool IsAdapted = false);

/// <summary>
/// The properties of a <see cref="PsObject"/>, in the order they came in. Names are found in any case, as in PowerShell;
/// the exact one wins when several differ only by it.
/// </summary>
public sealed class PsProperties : IReadOnlyCollection<PsProperty>
{
    private readonly List<PsProperty> _properties = [];

    /// <summary>The first property with each name.</summary>
    private readonly Dictionary<string, int> _names = new(StringComparer.Ordinal);

    private readonly Dictionary<string, int> _anyCase = new(StringComparer.OrdinalIgnoreCase);

    public int Count => _properties.Count;

    /// <summary>A property's value; null when there is none.</summary>
    public PsValue? this[string name] => TryGetValue(name, out var value) ? value : null;

    public bool TryGetValue(string name, [NotNullWhen(true)] out PsValue? value)
    {
        if (_names.TryGetValue(name, out var index) || _anyCase.TryGetValue(name, out index))
        {
            value = _properties[index].Value;
            return true;
        }

        value = null;
        return false;
    }

    public bool Contains(string name) => _anyCase.ContainsKey(name);

    /// <summary>Adds an extended property, or replaces the one with exactly this name.</summary>
    public void Set(string name, PsValue value) => Set(new PsProperty(name, value));

    /// <summary>Adds an adapted property, or replaces the one with exactly this name.</summary>
    public void SetAdapted(string name, PsValue value) => Set(new PsProperty(name, value, IsAdapted: true));

    /// <summary>Adds a property, or replaces the one with exactly this name.</summary>
    public void Set(PsProperty property)
    {
        ArgumentNullException.ThrowIfNull(property.Name);
        ArgumentNullException.ThrowIfNull(property.Value);
        if (_names.TryGetValue(property.Name, out var index))
        {
            _properties[index] = property;
            return;
        }

        _names.Add(property.Name, _properties.Count);
        _anyCase.TryAdd(property.Name, _properties.Count);
        _properties.Add(property);
    }

    public List<PsProperty>.Enumerator GetEnumerator() => _properties.GetEnumerator();

    IEnumerator<PsProperty> IEnumerable<PsProperty>.GetEnumerator() => GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
