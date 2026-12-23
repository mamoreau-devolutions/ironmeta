using System.Globalization;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi.SqlServer;

/// <summary>Reads the rows of SQL Server's classes, and writes the queries for them.</summary>
internal static class Rows
{
    private const string NamespacePrefix = "ComputerManagement";

    public static string Required(this WmiRow row, string name) => row.GetString(name) ?? throw Missing(row, name);

    public static uint RequiredNumber(this WmiRow row, string name) => row.GetValue<uint>(name) ?? throw Missing(row, name);

    public static string Text(this WmiRow row, string name) => row.GetString(name) ?? "";

    public static uint Number(this WmiRow row, string name) => row.GetValue<uint>(name) ?? 0;

    public static bool Flag(this WmiRow row, string name) => row.GetValue<bool>(name) ?? false;

    public static bool Is(this WmiRow row, string name, string value) =>
        row.Text(name).Equals(value, StringComparison.OrdinalIgnoreCase);

    public static object? Value(this WmiRow row, SqlPropertyKind kind, string text, string number) => kind switch
    {
        SqlPropertyKind.Text => row.GetString(text),
        SqlPropertyKind.Flag => row.GetValue<uint>(number) is { } value ? value != 0 : null,
        _ => row.GetValue<uint>(number),
    };

    public static SqlProtocolProperty? Named(this IReadOnlyList<SqlProtocolProperty> properties, string name) =>
        properties.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>The instances of a class whose properties are the texts of the conditions.</summary>
    public static string Select(string className, params ReadOnlySpan<(string Name, string Value)> conditions)
    {
        var wql = new StringBuilder("SELECT * FROM ").Append(className);
        var next = " WHERE ";
        foreach (var (name, value) in conditions)
        {
            wql.Append(next).Append(name).Append(" = '");
            foreach (var c in value)
            {
                if (c is '\\' or '\'')
                {
                    wql.Append('\\');
                }

                wql.Append(c);
            }

            wql.Append('\'');
            next = " AND ";
        }

        return wql.ToString();
    }

    /// <summary>
    /// The versions of SQL Server that the names of the namespaces have, the newest first. <c>ComputerManagement</c> alone is
    /// that of SQL Server 2005, version 9.
    /// </summary>
    public static IReadOnlyList<(int Version, string Name)> Versions(IEnumerable<string> names)
    {
        var versions = new List<(int Version, string Name)>();
        foreach (var name in names.Where(n => n.StartsWith(NamespacePrefix, StringComparison.OrdinalIgnoreCase)))
        {
            var digits = name.AsSpan(NamespacePrefix.Length);
            if (digits.IsEmpty)
            {
                versions.Add((9, name));
            }
            else if (int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var version))
            {
                versions.Add((version, name));
            }
        }

        return [.. versions.OrderByDescending(v => v.Version)];
    }

    private static WireFormatException Missing(WmiRow row, string name) => new($"a {row.ClassName} without {name}");
}
