using System.Text;

namespace Devolutions.IronPosh.Psrp;

/// <summary>
/// An object (MS-PSRP 2.2.5.2): the names of its types, its text, the primitive it wraps if any, and its properties.
/// </summary>
public class PsObject : PsValue
{
    /// <summary>
    /// The type names, from the most to the least specific; empty when none was sent. Names of deserialized objects start
    /// with <c>Deserialized.</c> only on the side that PowerShell itself deserializes.
    /// </summary>
    public IReadOnlyList<string> TypeNames { get; set; } = [];

    /// <summary>What <c>ToString()</c> gave on the other side, when it was sent.</summary>
    public string? DisplayText { get; set; }

    /// <summary>
    /// The primitive or the secure string of which this is an extended form, such as a string with notes, or the value of
    /// an enumeration.
    /// </summary>
    /// <exception cref="ArgumentException">The value is an object.</exception>
    public PsValue? BaseValue
    {
        get;
        set => field = value is PsObject
            ? throw new ArgumentException("an object cannot wrap another one", nameof(value))
            : value;
    }

    public PsProperties Properties { get; } = [];

    /// <inheritdoc/>
    public override PsValue? this[string name] => Properties[name];

    /// <summary>Whether this is the value of an enumeration: <see cref="PsValue.AsInt32"/> gives it.</summary>
    public bool IsEnum => TypeNames.Contains("System.Enum") && BaseValue is not null;

    /// <summary>Whether the object, before it was serialized, had the type of this full name, or derived from it.</summary>
    public bool Is(string typeName) => TypeNames.Contains(typeName);

    /// <summary>An object with extended properties only, which is what most messages are made of.</summary>
    public static PsObject Create(params ReadOnlySpan<(string Name, PsValue Value)> properties)
    {
        var result = new PsObject();
        foreach (var (name, value) in properties)
        {
            result.Properties.Set(name, value);
        }

        return result;
    }

    /// <summary>The value of an enumeration.</summary>
    /// <param name="typeName">The full name of the enumeration.</param>
    /// <param name="value">The number.</param>
    /// <param name="name">The name of the value.</param>
    public static PsObject Enum(string typeName, int value, string name) => new()
    {
        TypeNames = [typeName, "System.Enum", "System.ValueType", "System.Object"],
        DisplayText = name,
        BaseValue = value,
    };

    /// <summary>
    /// The text PowerShell would show in a string: <see cref="DisplayText"/>, otherwise the wrapped value, otherwise the
    /// properties as in <c>@{Name=value; ...}</c>.
    /// </summary>
    public override string ToString()
    {
        if (DisplayText is not null)
        {
            return DisplayText;
        }

        if (BaseValue is not null)
        {
            return BaseValue.ToString()!;
        }

        if (Properties.Count == 0)
        {
            return TypeNames.Count > 0 ? TypeNames[0] : "";
        }

        var text = new StringBuilder("@{");
        foreach (var property in Properties)
        {
            text.Append(text.Length > 2 ? "; " : "").Append(property.Name).Append('=').Append(ShortText(property.Value));
        }

        return text.Append('}').ToString();
    }

    /// <summary>
    /// The text of a value inside another one. Never that of what it holds in turn: objects may refer to each other.
    /// </summary>
    private protected static string ShortText(PsValue value) => value is PsObject o
        ? o.DisplayText ?? o.BaseValue?.ToString() ?? (o.TypeNames.Count > 0 ? o.TypeNames[0] : "")
        : value.ToString()!;
}
