using System.Globalization;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi.SqlServer;

/// <summary>A method to call on an instance, whatever the transport.</summary>
/// <param name="className">The class.</param>
/// <param name="method">The method.</param>
/// <param name="keys">All the keys of the instance, as a string, a uint or a bool: WinRM finds it by them.</param>
internal sealed class MethodCall(string className, string method, params (string Name, object Value)[] keys)
{
    public string ClassName => className;

    public string Method => method;

    /// <summary>They may be passwords: <see cref="ToString"/> leaves them out.</summary>
    public List<(string Name, CimValue Value)> Arguments { get; } = [];

    /// <summary>The path of the instance, for DCOM.</summary>
    public string Path
    {
        get
        {
            var path = new ObjectPath(className);
            foreach (var (name, value) in keys)
            {
                path.Key(name, ToCim(value));
            }

            return path.ToPath() ?? throw new ArgumentException($"a key of {className} has no path");
        }
    }

    /// <summary>The selectors of the instance, for WinRM.</summary>
    public IReadOnlyList<(string Name, string Value)> Selectors =>
    [
        .. keys.Select(k => (k.Name, k.Value switch
        {
            bool value => value ? "true" : "false",
            var value => Convert.ToString(value, CultureInfo.InvariantCulture)!,
        })),
    ];

    public MethodCall With(string name, object value)
    {
        Arguments.Add((name, ToCim(value)));
        return this;
    }

    public override string ToString() => $"{className}.{method}";

    private static CimValue ToCim(object value) => value switch
    {
        string text => new CimValue.String(text),
        bool flag => new CimValue.Boolean(flag),
        uint number => new CimValue.Uint32(number),
        _ => throw new ArgumentException($"a value of type {value.GetType()}", nameof(value)),
    };
}
