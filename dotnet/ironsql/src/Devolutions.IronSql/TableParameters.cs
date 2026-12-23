using System.Data;
using System.Data.Common;
using System.Data.SqlTypes;
using System.Text;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>Table-valued parameters, from a <see cref="DataTable"/> or a reader.</summary>
internal static class TableParameters
{
    private static readonly (Type Type, SqlDbType Kind)[] SqlTypes =
    [
        (typeof(SqlString), SqlDbType.NVarChar), (typeof(SqlChars), SqlDbType.NVarChar), (typeof(SqlInt32), SqlDbType.Int),
        (typeof(SqlInt64), SqlDbType.BigInt), (typeof(SqlInt16), SqlDbType.SmallInt), (typeof(SqlByte), SqlDbType.TinyInt),
        (typeof(SqlBoolean), SqlDbType.Bit), (typeof(SqlDecimal), SqlDbType.Decimal), (typeof(SqlMoney), SqlDbType.Money),
        (typeof(SqlSingle), SqlDbType.Real), (typeof(SqlDouble), SqlDbType.Float), (typeof(SqlGuid), SqlDbType.UniqueIdentifier),
        (typeof(SqlDateTime), SqlDbType.DateTime), (typeof(SqlBinary), SqlDbType.VarBinary),
        (typeof(SqlBytes), SqlDbType.VarBinary), (typeof(SqlXml), SqlDbType.Xml),
    ];

    public static TableValuedParameter Create(SqlParameter parameter)
    {
        if (parameter.TypeName.Length == 0)
        {
            throw new ArgumentException(
                $"The table type parameter '{parameter.ParameterName}' must have a valid type name.");
        }

        var (types, rows) = parameter.Value switch
        {
            DataTable table => (
                table.Columns.Cast<DataColumn>().Select(column => column.DataType).ToArray(),
                table.Rows.Cast<DataRow>()
                    .Where(row => row.RowState != DataRowState.Deleted)
                    .Select(row => row.ItemArray)
                    .ToList()),
            DbDataReader reader => (
                Enumerable.Range(0, reader.FieldCount).Select(reader.GetFieldType).ToArray(),
                Read(reader)),
            null => ([], []),
            DBNull => throw new NotSupportedException("a table-valued parameter cannot be NULL: null is an empty table"),
            _ => throw new ArgumentException("a table-valued parameter takes a DataTable or a DbDataReader"),
        };

        var values = new List<SqlValue[]>(rows.Count);
        var kinds = types.Select((type, i) => Kind(type, i, rows)).ToArray();
        foreach (var row in rows)
        {
            values.Add([.. row.Select((value, i) => ClrTypes.ToSqlValue(value, kinds[i]))]);
        }

        var columns = kinds.Select((kind, i) => new TvpColumn(ColumnType(kind, values, i))).ToArray();
        var name = SplitName(parameter.TypeName);
        if (name.Count > 2)
        {
            throw new ArgumentException($"the name of the type, {parameter.TypeName}, has more than two parts");
        }

        return new TableValuedParameter(name[^1], columns)
        {
            Schema = name.Count == 2 ? name[0] : "",
            Rows = [.. values.Select(row => row.Select((value, i) => ClrTypes.Fit(value, columns[i].Type)).ToArray())],
        };
    }

    /// <summary>The parts of a name, which may be quoted: <c>dbo.[a.b]</c> has two.</summary>
    private static List<string> SplitName(string name)
    {
        var parts = new List<string>();
        var part = new StringBuilder();
        var closing = '\0';
        for (var i = 0; i < name.Length; i++)
        {
            var character = name[i];
            if (closing != '\0')
            {
                if (character != closing)
                {
                    part.Append(character);
                }
                else if (i + 1 < name.Length && name[i + 1] == closing)
                {
                    // Doubled, it is part of the name.
                    part.Append(character);
                    i++;
                }
                else
                {
                    closing = '\0';
                }
            }
            else if (character == '.')
            {
                parts.Add(part.ToString());
                part.Clear();
            }
            else if (part.Length == 0 && character is ('[' or '"'))
            {
                closing = character == '[' ? ']' : '"';
            }
            else
            {
                part.Append(character);
            }
        }

        parts.Add(part.ToString());
        return parts;
    }

    private static SqlDbType Kind(Type type, int column, List<object?[]> rows)
    {
        if (type == typeof(object))
        {
            return ClrTypes.FromValue(rows.Select(row => row[column]).FirstOrDefault(value => value is not (null or DBNull)));
        }

        if (Array.Find(SqlTypes, pair => pair.Type == type) is { Type: not null } known)
        {
            return known.Kind;
        }

        // One value of the type tells, and value types have a default one.
        return type switch
        {
            _ when type.IsEnum => Kind(Enum.GetUnderlyingType(type), column, rows),
            _ when type == typeof(string) || type == typeof(char[]) => SqlDbType.NVarChar,
            _ when type == typeof(byte[]) => SqlDbType.VarBinary,
            _ when type == typeof(DateTime) => SqlDbType.DateTime2,
            _ => ClrTypes.FromValue(Default(type)),
        };
    }

    private static object? Default(Type type)
    {
        object[] values =
        [
            false, (byte)0, (sbyte)0, (short)0, (ushort)0, 0, 0u, 0L, 0ul, 0f, 0d, 0m, Guid.Empty, 'a', TimeSpan.Zero,
            default(DateTimeOffset), default(DateOnly), default(TimeOnly),
        ];
        return Array.Find(values, value => value.GetType() == type)
            ?? throw new ArgumentException($"a table-valued parameter cannot have a column of {type.Name}");
    }

    /// <summary>The type that holds every value of a column.</summary>
    private static TypeInfo ColumnType(SqlDbType kind, List<SqlValue[]> rows, int column)
    {
        byte scale = 0;
        var size = 0;
        foreach (var value in rows.Select(row => row[column]))
        {
            switch (value.Kind)
            {
                case SqlValueKind.Decimal:
                    scale = Math.Max(scale, value.AsDecimal().Scale);
                    break;
                case SqlValueKind.String when value.AsString().Length > 4000:
                case SqlValueKind.Binary when value.AsBinary().Length > 8000:
                    size = -1;
                    break;
            }
        }

        var precision = kind == SqlDbType.Decimal ? TdsDecimal.MaxPrecision : (byte)0;
        return ClrTypes.ToTypeInfo(kind, size, precision, scale, SqlValue.Null, Collation.Default);
    }

    private static List<object?[]> Read(DbDataReader reader)
    {
        var rows = new List<object?[]>();
        while (reader.Read())
        {
            var values = new object?[reader.FieldCount];
            reader.GetValues(values!);
            rows.Add(values);
        }

        return rows;
    }
}
