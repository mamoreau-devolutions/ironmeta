namespace Devolutions.IronSql.Pdu;

/// <summary>A row of a result set.</summary>
public sealed class SqlRow(IReadOnlyList<ColumnMetadata> columns, SqlValue[] values)
{
    public IReadOnlyList<ColumnMetadata> Columns { get; } = columns;

    public IReadOnlyList<SqlValue> Values => values;

    public SqlValue this[int ordinal] => values[ordinal];

    /// <summary>A value by the name of its column, as <see cref="FindColumn"/> finds it.</summary>
    /// <exception cref="ArgumentException">There is no such column.</exception>
    public SqlValue this[string name] => values[GetOrdinal(name)];

    /// <summary>
    /// A value as a .NET type (see <see cref="SqlConvert.To{T}"/>). Use <c>T?</c> or a reference type where it may be NULL.
    /// </summary>
    public T Get<T>(int ordinal) => SqlConvert.To<T>(values[ordinal]);

    /// <inheritdoc cref="Get{T}(int)"/>
    public T Get<T>(string name) => SqlConvert.To<T>(this[name]);

    /// <summary>
    /// The first column of that name; or, when there is none, the first whose name differs only in case. -1 when there is
    /// neither.
    /// </summary>
    public static int FindColumn(IReadOnlyList<ColumnMetadata> columns, string name)
    {
        var similar = -1;
        for (var i = 0; i < columns.Count; i++)
        {
            if (columns[i].Name == name)
            {
                return i;
            }

            if (similar < 0 && string.Equals(columns[i].Name, name, StringComparison.OrdinalIgnoreCase))
            {
                similar = i;
            }
        }

        return similar;
    }

    private int GetOrdinal(string name)
    {
        var ordinal = FindColumn(Columns, name);
        return ordinal >= 0 ? ordinal : throw new ArgumentException($"no column named '{name}'", nameof(name));
    }
}
