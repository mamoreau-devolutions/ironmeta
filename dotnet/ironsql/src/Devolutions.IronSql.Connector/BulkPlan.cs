using System.Globalization;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Connector;

/// <summary>The options of a bulk insert.</summary>
public sealed record BulkOptions
{
    /// <summary>
    /// The destination columns, in the order of the values of the rows. By default, every column that takes values, in the
    /// order of the table: identity, computed and <c>rowversion</c> columns are left out.
    /// </summary>
    public IReadOnlyList<string>? Columns { get; init; }

    /// <summary>
    /// Sends the values of identity columns instead of letting the server generate them. It only puts them in the list of
    /// columns, which is how SQL Server keeps the values: <c>INSERT BULK</c> has no hint for it.
    /// </summary>
    public bool KeepIdentity { get; init; }

    /// <summary>Keeps NULLs instead of the defaults of the columns.</summary>
    public bool KeepNulls { get; init; }

    public bool TableLock { get; init; }

    public bool CheckConstraints { get; init; }

    public bool FireTriggers { get; init; }

    /// <summary>The order the rows come in, when it is that of the clustered index.</summary>
    public IReadOnlyList<(string Column, bool Descending)> Order { get; init; } = [];

    /// <summary>How many rows there are, about.</summary>
    public int? RowsPerBatch { get; init; }

    /// <summary>How much data there is, about.</summary>
    public int? KilobytesPerBatch { get; init; }

    /// <summary>The <c>WITH (...)</c> clause of <c>INSERT BULK</c>; empty without hints.</summary>
    internal string Hints()
    {
        var hints = new List<string>();
        Add(KeepNulls, "KEEP_NULLS");
        Add(TableLock, "TABLOCK");
        Add(CheckConstraints, "CHECK_CONSTRAINTS");
        Add(FireTriggers, "FIRE_TRIGGERS");
        Add(RowsPerBatch is not null, string.Create(CultureInfo.InvariantCulture, $"ROWS_PER_BATCH = {RowsPerBatch}"));
        Add(
            KilobytesPerBatch is not null,
            string.Create(CultureInfo.InvariantCulture, $"KILOBYTES_PER_BATCH = {KilobytesPerBatch}"));
        var order = Order.Select(o => $"{BulkPlan.QuoteName(o.Column)} {(o.Descending ? "DESC" : "ASC")}");
        Add(Order.Count != 0, $"ORDER({string.Join(", ", order)})");
        return hints.Count == 0 ? "" : $" WITH ({string.Join(", ", hints)})";

        void Add(bool when, string hint)
        {
            if (when)
            {
                hints.Add(hint);
            }
        }
    }
}

/// <summary>What a bulk insert sends before its rows (<c>INSERT BULK</c>, [MS-TDS] 2.2.6.1).</summary>
/// <param name="Columns">The destination columns, in the order of the values of the rows.</param>
/// <param name="Statement">The <c>INSERT BULK</c> statement, to send as a batch.</param>
public sealed record BulkPlan(IReadOnlyList<ColumnMetadata> Columns, string Statement)
{
    private const uint RowVersionUserType = 80;

    /// <summary>
    /// Chooses among the columns of <paramref name="table"/>, described by <c>SELECT TOP 0 * FROM table</c>.
    /// </summary>
    /// <param name="table">The name of the table, quoted as needed: it goes into the statement as it is.</param>
    /// <exception cref="ArgumentException">A column does not exist or takes no values, or is encrypted.</exception>
    public static BulkPlan Create(string table, IReadOnlyList<ColumnMetadata> metadata, BulkOptions options)
    {
        var selected = options.Columns is null
            ? metadata.Where(TakesValues).ToArray()
            : options.Columns.Select(Find).ToArray();
        if (selected.Length == 0)
        {
            throw new ArgumentException($"{table} has no column that takes values");
        }

        if (Array.Find(selected, column => column.Crypto is not null) is { } encrypted)
        {
            throw new ArgumentException($"column {encrypted.Name} of {table} is encrypted, which a bulk insert cannot write");
        }

        var types = selected.Select(column => SentType(column.Type)).ToArray();
        var columns = selected
            .Select((column, i) => new ColumnMetadata(column.Name, BulkLoad.SendType(types[i])) { Flags = column.Flags })
            .ToArray();
        var declarations = selected.Select((column, i) => $"{QuoteName(column.Name)} {types[i].SqlTypeName()}");
        return new BulkPlan(columns, $"INSERT BULK {table} ({string.Join(", ", declarations)}){options.Hints()}");

        bool TakesValues(ColumnMetadata column) => (column.Flags & ColumnFlags.Computed) == 0
            && column.UserType != RowVersionUserType
            && (options.KeepIdentity || (column.Flags & ColumnFlags.Identity) == 0);

        ColumnMetadata Find(string name)
        {
            var ordinal = SqlRow.FindColumn(metadata, name);
            if (ordinal < 0)
            {
                throw new ArgumentException($"{table} has no column {name}");
            }

            return TakesValues(metadata[ordinal])
                ? metadata[ordinal]
                : throw new ArgumentException($"column {name} of {table} cannot be inserted");
        }
    }

    /// <summary>Quotes an identifier with brackets.</summary>
    public static string QuoteName(string name) => $"[{name.Replace("]", "]]", StringComparison.Ordinal)}]";

    /// <summary>The type a column is declared with in <c>INSERT BULK</c> and sent as.</summary>
    /// <remarks>
    /// Character data goes as Unicode, which the server converts to the collation of the column. In a <c>varchar</c>
    /// declared without a collation, SQL Server takes the bytes for the code page of the database, whatever the metadata
    /// of the stream says, and that metadata does not name the collation to declare. <c>text</c>, <c>ntext</c> and
    /// <c>image</c> go as the <c>max</c> types that replace them.
    /// </remarks>
    internal static TypeInfo SentType(TypeInfo type)
    {
        // A character takes a byte at least, so there are no more characters than bytes.
        return (type.Type, type.Length.Kind, type.Length.Value) switch
        {
            (DataType.Char or DataType.VarChar, _, var size) => Unicode(TypeLength.UShort((ushort)(size * 2))),
            (DataType.BigChar or DataType.BigVarChar, LengthKind.UShort, var size) when size <= 4000 =>
                Unicode(TypeLength.UShort((ushort)(size * 2))),
            (DataType.BigChar or DataType.BigVarChar or DataType.Text or DataType.NText, _, _) => Unicode(TypeLength.Plp),
            (DataType.Image, _, _) => new TypeInfo(DataType.BigVarBinary, TypeLength.Plp),
            _ => type,
        };

        TypeInfo Unicode(TypeLength length) =>
            new(DataType.NVarChar, length) { Collation = type.Collation ?? Collation.Default };
    }
}
