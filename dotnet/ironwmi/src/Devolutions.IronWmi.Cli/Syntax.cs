using System.Globalization;
using System.Text;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi.Cli;

/// <summary>Object paths and values, as the command line and the output have them.</summary>
internal static class Syntax
{
    /// <summary>
    /// The class of an object path and its keys, as text: <c>Class.Key="value",Other=5</c>, <c>Class=@</c> or
    /// <c>Class</c>.
    /// </summary>
    /// <exception cref="FormatException">The keys are malformed.</exception>
    public static (string Class, List<(string Name, string Value)> Keys) ParsePath(string path)
    {
        var parts = PathParts.Parse(path) ?? throw new FormatException($"{path} is not an object path");
        return (parts.Class, [.. parts.Keys]);
    }

    /// <summary>
    /// A <c>name=value</c> argument: an integer, <c>true</c> or <c>false</c>, or text (in quotes to force text), or an array
    /// of them, <c>@(1,2)</c>. The clients convert
    /// integers and text to the type of the parameter.
    /// </summary>
    /// <exception cref="FormatException">There is no <c>=</c>.</exception>
    public static (string Name, CimValue Value) ParseValue(string argument)
    {
        if (argument.Split('=', 2) is not [var name, var text])
        {
            throw new FormatException($"expected name=value, got {argument}");
        }

        return (name, text.StartsWith("@(", StringComparison.Ordinal) && text.EndsWith(')')
            ? new CimValue.Array([.. SplitItems(text[2..^1]).Select(ParseScalar)])
            : ParseScalar(text));
    }

    /// <summary>The items between the parentheses of an array: a comma in quotes does not end an item.</summary>
    private static IEnumerable<string> SplitItems(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            yield break;
        }

        var (start, quote) = (0, '\0');
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (quote != '\0')
            {
                quote = c == quote ? '\0' : quote;
            }
            else if (c is '\'' or '"' && string.IsNullOrWhiteSpace(text[start..i]))
            {
                quote = c;
            }
            else if (c == ',')
            {
                yield return text[start..i].Trim();
                start = i + 1;
            }
        }

        yield return text[start..].Trim();
    }

    private static CimValue ParseScalar(string text) => text switch
    {
        ['\'', .. var quoted, '\''] => new CimValue.String(quoted),
        ['"', .. var quoted, '"'] => new CimValue.String(quoted),
        _ when long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number) =>
            new CimValue.Sint64(number),
        _ when ulong.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var number) =>
            new CimValue.Uint64(number),
        _ when EqualsIgnoreCase(text, "true") => new CimValue.Boolean(true),
        _ when EqualsIgnoreCase(text, "false") => new CimValue.Boolean(false),
        _ => new CimValue.String(text),
    };

    /// <summary>A value as the output has it.</summary>
    public static string Show(CimValue? value) => value switch
    {
        null or CimValue.Null => "NULL",
        CimValue.Array array => $"{{{string.Join(", ", array.Items.Select(Show))}}}",
        CimValue.Object embedded => embedded.Value.AsInstance() is { } instance
            ? $"<instance of {instance.ClassName}>"
            : "<class>",
        CimValue.Char16 { Value: var c } when char.IsSurrogate((char)c) => c.ToString(CultureInfo.InvariantCulture),
        _ => value.AsString() ?? Show(Value.FromCim(value) ?? Value.Null),
    };

    /// <inheritdoc cref="Show(CimValue?)"/>
    public static string Show(Value value) => value switch
    {
        Value.TextValue text => text.Content,
        Value.DateTimeValue time => time.Content,
        Value.IntervalValue interval => interval.Content,
        Value.ReferenceValue reference => reference.Reference.ToPath(),
        Value.InstanceValue embedded => $"<instance of {embedded.Instance.ClassName ?? "?"}>",
        Value.ArrayValue array => $"{{{string.Join(", ", array.Items.Select(Show))}}}",
        _ => "NULL",
    };

    /// <summary>
    /// The type of a property or a parameter as MOF writes it: <c>uint32</c>, <c>string[]</c>, <c>Win32_Process ref</c>, or
    /// the class of an embedded instance.
    /// </summary>
    public static string Show(PropertySchema property)
    {
        var name = property switch
        {
            { Type.Base: CimBaseType.Reference, Class: { } target } => $"{target} ref",
            { Type.Base: CimBaseType.Object, Class: { } target } => target,
            { Embedded: true, Class: { } target } => target,
            _ => null,
        };
        return name is null ? Schema.CimTypeName(property.Type) : property.Type.IsArray ? name + "[]" : name;
    }

    /// <summary>
    /// The object path of an instance from the keys of its class: <c>Class.Key="value"</c>, or <c>Class=@</c> for a class
    /// without keys; null when a key has no value.
    /// </summary>
    public static string? InstancePath(string className, IReadOnlyList<string> keys, Instance instance)
    {
        var selectors = new List<(string Name, string Value)>(keys.Count);
        foreach (var key in keys)
        {
            var value = instance.Get(key) is Value.ReferenceValue reference
                ? reference.Reference.ToPath()
                : instance.Text(key);
            if (value is null)
            {
                return null;
            }

            selectors.Add((key, value));
        }

        // The class name is all that a path takes from the resource URI.
        return new Reference { ResourceUri = className, Selectors = selectors }.ToPath();
    }

    /// <summary>Whether two names are the same but for the case of ASCII letters.</summary>
    public static bool EqualsIgnoreCase(string a, string b) => ToLower(a) == ToLower(b);

    /// <summary>With ASCII letters only in lower case, by which classes and properties are sorted.</summary>
    public static string ToLower(string name) =>
        string.Concat(name.Select(c => char.IsAsciiLetterUpper(c) ? char.ToLowerInvariant(c) : c));
}
