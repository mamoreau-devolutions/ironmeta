using System.Collections;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi;

/// <summary>Where the objects of a client are.</summary>
internal sealed record WmiHome
{
    public WmiHome(string serverName, string ns) => (ServerName, Namespace) = (serverName, ns.Replace('/', '\\'));

    public string ServerName { get; }

    public string Namespace { get; }

    /// <summary>A path without its namespace, which must be this one.</summary>
    /// <exception cref="ArgumentException">It is another.</exception>
    public string Within(string path) =>
        PathParts.Parse(path)?.Namespace is { } own && !own.Equals(Namespace, StringComparison.OrdinalIgnoreCase)
            ? throw new ArgumentException($"the object is in {own}, and the client in {Namespace}", nameof(path))
            : PathParts.Relative(path);
}

/// <summary>
/// The properties of an instance as .NET values, the same over DCOM and WinRM. Names are compared without case.
/// </summary>
/// <remarks>
/// Integers, <see cref="bool"/>, <see cref="char"/>, <see cref="float"/>, <see cref="double"/> and <see cref="string"/>,
/// which references are too, are as in <c>System.Management</c>. A date is a <see cref="DateTimeOffset"/> and an interval a
/// <see cref="TimeSpan"/>, or the string itself when it is incomplete (with asterisks) or invalid. An embedded instance is
/// a <see cref="WmiRow"/>. An array is an array of one of these types, also when it is empty.
/// <para/>
/// <see cref="Path"/> names the object in other calls. A query that gives rows gives their keys with the properties that it
/// selects.
/// </remarks>
public sealed class WmiRow : IReadOnlyDictionary<string, object?>
{
    private readonly Dictionary<string, object?> _values = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _names = [];

    private WmiRow(string className, IEnumerable<(string Name, CimValue? Value)> properties)
        : this(className, properties.Select(p => (p.Name, p.Value is null ? null : ToObject(p.Value))))
    {
    }

    /// <summary>The instance as WinRM gives it: see <see cref="WmiClient.QueryRowsAsync"/>.</summary>
    internal static WmiRow Portable(InstanceType instance, WmiHome home, string? path = null)
    {
        return new(
            instance.ClassName,
            instance.Properties().Select(p => (p.Name, p.Value is null ? null : ToPortable(p.Value))),
            home,
            path);

        object? ToPortable(CimValue value) => value switch
        {
            CimValue.Reference v => RelativePath(v.Value, home.Namespace),
            CimValue.Object v when v.Value.AsInstance() is { } embedded => Portable(embedded, home),
            CimValue.Array { Items.Count: 0 } => null,
            CimValue.Array { ElementType: CimBaseType.String or CimBaseType.Reference } v =>
                Typed<string>([.. v.Items.Select(ToPortable)]),
            CimValue.Array v => TypedArray([.. v.Items.Select(ToPortable)]),
            _ => ToObject(value),
        };
    }

    /// <summary>
    /// <see cref="Portable"/> for an object of the namespace: with its path, or <paramref name="path"/> when it does not have
    /// what makes it.
    /// </summary>
    internal static WmiRow Located(InstanceType instance, WmiHome home, string? path = null) => Portable(
        instance,
        home,
        (instance.RelativePath() ?? path) is { } own ? ObjectPath(own, home.Namespace, k => IsReference(instance.Class, k)) : null);

    internal static bool IsReference(ClassPart part, string property) =>
        part.Property(property)?.CimType.Base == CimBaseType.Reference;

    /// <summary>
    /// The path of an instance as <see cref="Path"/> has it, in <paramref name="ns"/> when it names none; null when it is not
    /// valid.
    /// </summary>
    internal static string? ObjectPath(string path, string ns, Func<string, bool> isReference)
    {
        if (PathParts.Parse(path) is not { } parts)
        {
            return null;
        }

        ns = ns.Replace('/', '\\');
        var own = parts.Namespace is { } other && !other.Equals(ns, StringComparison.OrdinalIgnoreCase) ? other : ns;
        var keys = parts.Keys
            .Select(k => (k.Name, Value: isReference(k.Name) ? RelativePath(k.Value, own) : k.Value))
            .OrderBy(k => k.Name, StringComparer.OrdinalIgnoreCase);
        return $"{own}:{InstancePath(parts.Class, [.. keys])}";
    }

    /// <summary>The path of an instance without its namespace, with all the keys in quotes.</summary>
    internal static string InstancePath(string className, IReadOnlyList<(string Name, string Value)> keys)
    {
        return keys.Count == 0
            ? $"{className}=@"
            : className + string.Concat(keys.Select((k, i) =>
                $"{(k.Name.Length == 0 ? "" : i == 0 ? "." : ",")}{k.Name}=\"{Quote(k.Value)}\""));

        static string Quote(string text) =>
            text.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);
    }

    /// <summary>
    /// An object path without the server, nor the namespace when it is <paramref name="ns"/>, and with its keys in quotes.
    /// </summary>
    internal static string RelativePath(string path, string ns)
    {
        // Key values follow the first `=`; a namespace path ends at the last colon before them.
        var equals = path.IndexOf('=', StringComparison.Ordinal);
        var colon = path.LastIndexOf(':', equals < 0 ? path.Length - 1 : equals);
        var (home, relative) = colon < 0 ? ("", path) : (path[..colon].Replace('/', '\\'), path[(colon + 1)..]);
        if (home.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var server = home.IndexOf('\\', 2);
            home = server < 0 ? "" : home[(server + 1)..];
        }

        var isHere = home.Length == 0 || home.Equals(ns.Replace('/', '\\'), StringComparison.OrdinalIgnoreCase);
        var result = new StringBuilder(isHere ? "" : $"{home}:");
        var (isQuoted, start) = (false, -1);
        for (var i = 0; i < relative.Length; i++)
        {
            var c = relative[i];
            if (start == i && c is not ('"' or '@'))
            {
                var end = relative.IndexOf(',', i);
                end = end < 0 ? relative.Length : end;
                result.Append('"').Append(relative, i, end - i).Append('"');
                (start, i) = (-1, end - 1);
                continue;
            }

            result.Append(c);
            if (isQuoted && c == '\\' && i + 1 < relative.Length)
            {
                result.Append(relative[++i]);
            }
            else if (c == '"')
            {
                isQuoted = !isQuoted;
            }
            else if (c == '=' && !isQuoted)
            {
                start = i + 1;
            }
        }

        return result.ToString();
    }

    /// <param name="className">The class.</param>
    /// <param name="properties">The values, of the types above.</param>
    /// <param name="home">Where the object is.</param>
    /// <param name="path">Its path.</param>
    internal WmiRow(
        string className, IEnumerable<(string Name, object? Value)> properties, WmiHome? home = null, string? path = null)
    {
        ClassName = className;
        ServerName = home?.ServerName;
        Namespace = home?.Namespace;
        Path = path;
        foreach (var (name, value) in properties)
        {
            if (_values.TryAdd(name, value))
            {
                _names.Add(name);
            }
        }
    }

    /// <summary>The class of the object, which may derive from that of the query.</summary>
    public string ClassName { get; }

    /// <summary>
    /// The name of the server, as the options of the client have it; null for a row that comes from <c>From</c>.
    /// </summary>
    public string? ServerName { get; }

    /// <summary>
    /// The namespace that the object comes from, such as <c>root\cimv2</c>; null for a row that comes from <c>From</c>.
    /// </summary>
    public string? Namespace { get; }

    /// <summary>
    /// The path of the object, with its namespace: <c>root\cimv2:Win32_Service.Name="W32Time"</c>. Its keys are in quotes, in the
    /// order of their names. Null for what is not in the namespace (an event, an embedded object, the output of a method), and
    /// for a row that comes from <c>From</c>.
    /// </summary>
    public string? Path { get; }

    public int Count => _names.Count;

    /// <summary>The names, in the order of the server.</summary>
    public IEnumerable<string> Keys => _names;

    public IEnumerable<object?> Values => _names.Select(n => _values[n]);

    /// <exception cref="KeyNotFoundException">There is no such property; one without value is null.</exception>
    public object? this[string key] => _values[key];

    public static WmiRow From(InstanceType instance)
    {
        ArgumentNullException.ThrowIfNull(instance);
        return new(instance.ClassName, instance.Properties());
    }

    public static WmiRow From(TypedInstance instance)
    {
        ArgumentNullException.ThrowIfNull(instance);
        return new(instance.ClassName, instance.Properties);
    }

    /// <summary>
    /// A CIM date (<c>20261220084529.557429-300</c>: the offset is in minutes) as a <see cref="DateTimeOffset"/>, or an
    /// interval (<c>00000001020304.000005:000</c>, or <c>P1DT2H3M4.000005S</c> as WinRM writes it) as a <see cref="TimeSpan"/>;
    /// null when it is neither.
    /// </summary>
    public static object? ParseDate(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.StartsWith('P'))
        {
            return ParseDuration(value.AsSpan(1));
        }

        if (value.Length != 25 || value[14] != '.' || !Digits(value, 0, 14, out _) || !Digits(value, 15, 6, out var micros)
            || !Digits(value, 22, 3, out var offset))
        {
            return null;
        }

        var ticks = micros * TimeSpan.TicksPerMicrosecond;
        _ = Digits(value, 8, 2, out var hours);
        _ = Digits(value, 10, 2, out var minutes);
        _ = Digits(value, 12, 2, out var seconds);
        if (hours > 23 || minutes > 59 || seconds > 59)
        {
            return null;
        }

        if (value[21] == ':')
        {
            _ = Digits(value, 0, 8, out var days);
            var interval = (days * TimeSpan.TicksPerDay) + (hours * TimeSpan.TicksPerHour)
                + (minutes * TimeSpan.TicksPerMinute) + (seconds * TimeSpan.TicksPerSecond) + ticks;
            return days <= TimeSpan.MaxValue.Days - 1 ? new TimeSpan(interval) : null;
        }

        if (value[21] is not ('+' or '-') || offset > 14 * 60 || !DateTime.TryParseExact(
            value.AsSpan(0, 14), "yyyyMMddHHmmss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date))
        {
            return null;
        }

        try
        {
            return new DateTimeOffset(date.AddTicks(ticks), TimeSpan.FromMinutes((double)(value[21] == '-' ? -offset : offset)));
        }
        catch (ArgumentException)
        {
            // Out of the range of dates once in UTC.
            return null;
        }
    }

    public bool ContainsKey(string key) => _values.ContainsKey(key);

    public bool TryGetValue(string key, [MaybeNullWhen(false)] out object? value) => _values.TryGetValue(key, out value);

    /// <summary>The property as text, in the invariant culture; null without value or property.</summary>
    public string? GetString(string name) => _values.GetValueOrDefault(name) switch
    {
        string text => text,
        DateTimeOffset date => date.ToString("O", CultureInfo.InvariantCulture),
        IFormattable value => value.ToString(null, CultureInfo.InvariantCulture),
        bool or char => string.Create(CultureInfo.InvariantCulture, $"{_values[name]}"),
        _ => null,
    };

    /// <summary>
    /// The property as a <typeparamref name="T"/>, or null without value or property. Numbers convert to a type that holds
    /// them.
    /// </summary>
    /// <exception cref="InvalidCastException">It is of another type.</exception>
    /// <exception cref="OverflowException">It does not fit.</exception>
    public T? GetValue<T>(string name)
        where T : struct => _values.GetValueOrDefault(name) switch
        {
            null => null,
            T value => value,
            IConvertible number and not (string or bool or char) when IsNumber(typeof(T)) =>
                (T)Convert.ChangeType(number, typeof(T), CultureInfo.InvariantCulture),
            var other => throw new InvalidCastException($"{name} is a {other.GetType().Name}, not a {typeof(T).Name}"),
        };

    /// <summary>The items of an array; none without value or property.</summary>
    /// <exception cref="InvalidCastException">It is no array, or of another type.</exception>
    public IReadOnlyList<T> GetArray<T>(string name) => _values.GetValueOrDefault(name) switch
    {
        null or Array { Length: 0 } => [],
        T[] items => items,
        var other => throw new InvalidCastException($"{name} is a {other.GetType().Name}, not a {typeof(T).Name}[]"),
    };

    /// <summary>The embedded instance, or null without value or property.</summary>
    /// <exception cref="InvalidCastException">It is of another type.</exception>
    public WmiRow? GetObject(string name) => (WmiRow?)_values.GetValueOrDefault(name);

    /// <summary>
    /// The path in a property that is a reference, with its namespace when the row has one; null without value or property.
    /// </summary>
    /// <exception cref="InvalidCastException">It is of another type.</exception>
    public string? GetReference(string name)
    {
        var path = (string?)_values.GetValueOrDefault(name);
        return path is not null && Namespace is { } ns && PathParts.Parse(path) is { Namespace: null } ? $"{ns}:{path}" : path;
    }

    public IEnumerator<KeyValuePair<string, object?>> GetEnumerator() =>
        _names.Select(n => KeyValuePair.Create(n, _values[n])).GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    private static bool IsNumber(Type type) => Type.GetTypeCode(type) is >= TypeCode.SByte and <= TypeCode.Decimal
        && !type.IsEnum;

    /// <summary>
    /// What follows the <c>P</c> of an <c>xs:duration</c>; null when it is not valid, too long, or has years or months, whose
    /// length varies.
    /// </summary>
    private static TimeSpan? ParseDuration(ReadOnlySpan<char> text)
    {
        // The parts in order, those before the T first.
        const string units = "YMDHMS";
        var (next, isTime, ticks) = (0, false, 0m);
        if (text.IsEmpty)
        {
            return null;
        }

        while (!text.IsEmpty)
        {
            if (text[0] == 'T' && !isTime && text.Length > 1)
            {
                (next, isTime) = (3, true);
                text = text[1..];
                continue;
            }

            var length = text.IndexOfAnyExcept("0123456789.");
            var unit = length < 1 ? -1 : units.AsSpan(0, isTime ? 6 : 3)[next..].IndexOf(text[length]);

            // 15 digits are more than the days, or the ticks of a second, can have.
            if (unit < 0 || length > 15 || !decimal.TryParse(
                text[..length],
                next + unit == 5 ? NumberStyles.AllowDecimalPoint : NumberStyles.None,
                CultureInfo.InvariantCulture,
                out var count))
            {
                return null;
            }

            unit += next;
            if (unit < 2 && count != 0)
            {
                return null;
            }

            ticks += decimal.Truncate(count * unit switch
            {
                2 => TimeSpan.TicksPerDay,
                3 => TimeSpan.TicksPerHour,
                4 => TimeSpan.TicksPerMinute,
                5 => TimeSpan.TicksPerSecond,
                _ => 0,
            });
            next = unit + 1;
            text = text[(length + 1)..];
        }

        return ticks <= TimeSpan.MaxValue.Ticks ? new TimeSpan((long)ticks) : null;
    }

    private static bool Digits(string text, int start, int length, out long value)
    {
        value = 0;
        foreach (var c in text.AsSpan(start, length))
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }

            value = (value * 10) + (c - '0');
        }

        return true;
    }

    internal static object? ToObject(CimValue value) => value switch
    {
        CimValue.Sint8 v => v.Value,
        CimValue.Uint8 v => v.Value,
        CimValue.Sint16 v => v.Value,
        CimValue.Uint16 v => v.Value,
        CimValue.Sint32 v => v.Value,
        CimValue.Uint32 v => v.Value,
        CimValue.Sint64 v => v.Value,
        CimValue.Uint64 v => v.Value,
        CimValue.Real32 v => v.Value,
        CimValue.Real64 v => v.Value,
        CimValue.Boolean v => v.Value,
        CimValue.String v => v.Value,
        CimValue.Reference v => v.Value,
        CimValue.Char16 v => (char)v.Value,
        CimValue.DateTime v => ParseDate(v.Value) ?? v.Value,
        CimValue.Object v => v.Value.AsInstance() is { } instance
            ? From(instance)
            : new WmiRow(v.Value.AsClass()?.Name ?? "", Array.Empty<(string, object?)>()),
        CimValue.Array { Items.Count: 0, ElementType: { } type } => Empty(type),
        CimValue.Array { ElementType: CimBaseType.String or CimBaseType.Reference } v => Typed<string>([.. v.Items.Select(ToObject)]),
        CimValue.Array v => TypedArray([.. v.Items.Select(ToObject)]),
        _ => null,
    };

    /// <summary>An array without items does not tell its type: <c>(string[])row["Names"]</c> has to work all the same.</summary>
    private static Array Empty(CimBaseType type) => type switch
    {
        CimBaseType.Sint8 => Array.Empty<sbyte>(),
        CimBaseType.Uint8 => Array.Empty<byte>(),
        CimBaseType.Sint16 => Array.Empty<short>(),
        CimBaseType.Uint16 => Array.Empty<ushort>(),
        CimBaseType.Sint32 => Array.Empty<int>(),
        CimBaseType.Uint32 => Array.Empty<uint>(),
        CimBaseType.Sint64 => Array.Empty<long>(),
        CimBaseType.Uint64 => Array.Empty<ulong>(),
        CimBaseType.Real32 => Array.Empty<float>(),
        CimBaseType.Real64 => Array.Empty<double>(),
        CimBaseType.Boolean => Array.Empty<bool>(),
        CimBaseType.Char16 => Array.Empty<char>(),
        CimBaseType.String or CimBaseType.Reference => Array.Empty<string>(),
        CimBaseType.DateTime => Array.Empty<DateTimeOffset>(),
        CimBaseType.Object => Array.Empty<WmiRow>(),
        _ => Array.Empty<object>(),
    };

    private static Array TypedArray(object?[] values) => values.FirstOrDefault(v => v is not null) switch
    {
        sbyte => Typed<sbyte>(values),
        byte => Typed<byte>(values),
        short => Typed<short>(values),
        ushort => Typed<ushort>(values),
        int => Typed<int>(values),
        uint => Typed<uint>(values),
        long => Typed<long>(values),
        ulong => Typed<ulong>(values),
        float => Typed<float>(values),
        double => Typed<double>(values),
        bool => Typed<bool>(values),
        char => Typed<char>(values),
        string => Typed<string>(values),
        DateTimeOffset => Typed<DateTimeOffset>(values),
        TimeSpan => Typed<TimeSpan>(values),
        WmiRow => Typed<WmiRow>(values),
        _ => values,
    };

    /// <summary>
    /// As an array of the type, unless an item is of another: a date that is not valid or has no value, in an array of dates.
    /// </summary>
    private static Array Typed<T>(object?[] values) => values.All(v => v is T || (v is null && default(T) is null)) ? values.Cast<T>().ToArray() : values;
}
