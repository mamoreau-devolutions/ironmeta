using System.Data;
using System.Data.Common;

namespace Devolutions.IronSql;

/// <summary>The collections of <see cref="SqlConnection.GetSchema()"/>.</summary>
internal static class SchemaCollections
{
    /// <summary>
    /// For each collection, a query, with the parameters that restrict it, <c>@r0</c>, <c>@r1</c>..., and how many parts the
    /// name of an item has.
    /// </summary>
    private static readonly (string Name, string Query, int Restrictions, int NameParts)[] Queries =
    [
        ("Databases",
            """
            SELECT name AS database_name, dbid, crdate AS create_date FROM master..sysdatabases
            WHERE (name = @r0 OR @r0 IS NULL)
            """,
            1,
            1),
        ("Tables",
            """
            SELECT TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE FROM INFORMATION_SCHEMA.TABLES
            WHERE (TABLE_CATALOG = @r0 OR @r0 IS NULL) AND (TABLE_SCHEMA = @r1 OR @r1 IS NULL)
              AND (TABLE_NAME = @r2 OR @r2 IS NULL) AND (TABLE_TYPE = @r3 OR @r3 IS NULL)
            """,
            4,
            3),
        ("Columns",
            """
            SELECT TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, ORDINAL_POSITION, COLUMN_DEFAULT, IS_NULLABLE,
              DATA_TYPE, CHARACTER_MAXIMUM_LENGTH, CHARACTER_OCTET_LENGTH, NUMERIC_PRECISION, NUMERIC_PRECISION_RADIX,
              NUMERIC_SCALE, DATETIME_PRECISION, CHARACTER_SET_CATALOG, CHARACTER_SET_SCHEMA, CHARACTER_SET_NAME,
              COLLATION_CATALOG FROM INFORMATION_SCHEMA.COLUMNS
            WHERE (TABLE_CATALOG = @r0 OR @r0 IS NULL) AND (TABLE_SCHEMA = @r1 OR @r1 IS NULL)
              AND (TABLE_NAME = @r2 OR @r2 IS NULL) AND (COLUMN_NAME = @r3 OR @r3 IS NULL)
            ORDER BY TABLE_CATALOG, TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION
            """,
            4,
            4),
    ];

    public static DataTable Get(SqlConnection connection, string name, string?[] restrictions)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        _ = connection.OpenClient;
        if (name.Equals(DbMetaDataCollectionNames.MetaDataCollections, StringComparison.OrdinalIgnoreCase))
        {
            var collections = new DataTable(DbMetaDataCollectionNames.MetaDataCollections);
            collections.Columns.Add("CollectionName", typeof(string));
            collections.Columns.Add("NumberOfRestrictions", typeof(int));
            collections.Columns.Add("NumberOfIdentifierParts", typeof(int));
            collections.Rows.Add(DbMetaDataCollectionNames.MetaDataCollections, 0, 0);
            foreach (var query in Queries)
            {
                collections.Rows.Add(query.Name, query.Restrictions, query.NameParts);
            }

            return collections;
        }

        var found = Array.Find(Queries, query => query.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (found.Name is null)
        {
            throw new ArgumentException($"The requested collection ({name}) is not defined.", nameof(name));
        }

        if (restrictions.Length > found.Restrictions)
        {
            throw new ArgumentException(
                $"More restrictions were provided than the requested schema ('{name}') supports.",
                nameof(restrictions));
        }

        using var command = connection.CreateCommand();
#pragma warning disable CA2100 // One of the queries above.
        command.CommandText = found.Query;
#pragma warning restore CA2100
        command.Transaction = connection.PendingTransaction;
        for (var i = 0; i < found.Restrictions; i++)
        {
            command.Parameters.Add($"@r{i}", SqlDbType.NVarChar, 128).Value =
                i < restrictions.Length && restrictions[i] is { } restriction ? restriction : DBNull.Value;
        }

        using var reader = command.ExecuteReader();
        var table = new DataTable(found.Name) { Locale = System.Globalization.CultureInfo.InvariantCulture };
        for (var i = 0; i < reader.FieldCount; i++)
        {
            table.Columns.Add(new DataColumn(reader.GetName(i), reader.GetFieldType(i)));
        }

        // DataTable.Load is not safe for trimming, for the sake of expressions that are not used here.
        var values = new object[reader.FieldCount];
        while (reader.Read())
        {
            reader.GetValues(values);
            table.Rows.Add(values);
        }

        return table;
    }
}
