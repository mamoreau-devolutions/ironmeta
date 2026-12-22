using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>A column of a table-valued parameter.</summary>
/// <param name="IsDefault">The column takes its default: no data is sent for it.</param>
public sealed record TvpColumn(TypeInfo Type, bool IsNullable = true, bool IsDefault = false);

/// <summary>How the rows are sorted, for one column.</summary>
/// <param name="Column">The ordinal of the column, from 1.</param>
public readonly record struct TvpOrder(ushort Column, bool Ascending, bool Descending, bool Unique);

/// <summary>A table-valued parameter ([MS-TDS] 2.2.5.5.5).</summary>
public sealed record TableValuedParameter(string TypeName, IReadOnlyList<TvpColumn> Columns)
{
    private const string Name = "TVP";
    private const byte End = 0x00;
    private const byte Row = 0x01;
    private const byte OrderUnique = 0x10;
    private const byte ColumnOrdering = 0x11;
    private const ushort FlagNullable = 0x0001;
    private const ushort FlagDefault = 0x0200;

    /// <summary>The most columns of a table ([MS-TDS] 2.2.5.5.5.1).</summary>
    private const int MaxColumns = 1024;

    public string DatabaseName { get; init; } = "";

    public string Schema { get; init; } = "";

    public IReadOnlyList<TvpOrder> Order { get; init; } = [];

    /// <summary>The values of columns sent as their default are ignored; they are NULL when read.</summary>
    public IReadOnlyList<SqlValue[]> Rows { get; init; } = [];

    public void Encode(WireWriter writer)
    {
        writer.WriteByte((byte)DataType.Tvp);
        writer.WriteBVarChar(DatabaseName, Name);
        writer.WriteBVarChar(Schema, Name);
        writer.WriteBVarChar(TypeName, Name);
        if (Columns.Count > MaxColumns)
        {
            throw EncodeException.Field(Name, "Count", "too many columns");
        }

        writer.WriteUInt16LittleEndian(Columns.Count == 0 ? ushort.MaxValue : (ushort)Columns.Count);
        foreach (var column in Columns)
        {
            writer.WriteUInt32LittleEndian(0); // UserType
            writer.WriteUInt16LittleEndian(
                (ushort)((column.IsNullable ? FlagNullable : 0) | (column.IsDefault ? FlagDefault : 0)));
            column.Type.EncodeParameter(writer);
            writer.WriteByte(0); // The name must be empty.
        }

        if (Order.Count > 0)
        {
            writer.WriteByte(OrderUnique);
            writer.WriteUInt16LittleEndian(TdsStrings.ToUInt16(Order.Count, Name, "TVP_ORDER_UNIQUE"));
            foreach (var order in Order)
            {
                writer.WriteUInt16LittleEndian(order.Column);
                writer.WriteByte((byte)(
                    (order.Ascending ? 1 : 0) | (order.Descending ? 2 : 0) | (order.Unique ? 4 : 0)));
            }
        }

        writer.WriteByte(End);
        foreach (var row in Rows)
        {
            if (row.Length != Columns.Count)
            {
                throw EncodeException.Field(Name, "TVP_ROW", $"{row.Length} values for {Columns.Count} columns");
            }

            writer.WriteByte(Row);
            for (var i = 0; i < row.Length; i++)
            {
                if (!Columns[i].IsDefault)
                {
                    ValueEncoder.Encode(writer, Columns[i].Type, row[i], inRow: false);
                }
            }
        }

        writer.WriteByte(End);
    }

    /// <summary>
    /// Reads a table. <paramref name="emptyCells"/> is how many more values that take no bytes the request may hold: a row
    /// of default columns is one byte whatever their number, so that a small message could take gigabytes.
    /// </summary>
    internal static TableValuedParameter Decode(ref TdsReader reader, ref long emptyCells)
    {
        reader.Skip(1); // The type, which the caller has looked at.
        var databaseName = reader.ReadBVarChar();
        var schema = reader.ReadBVarChar();
        var typeName = reader.ReadBVarChar();
        var columns = ReadColumns(ref reader);
        var order = new List<TvpOrder>();
        while (reader.ReadByte() is not End and var token)
        {
            int count = reader.ReadUInt16();
            switch (token)
            {
                case OrderUnique:
                    for (; count > 0; count--)
                    {
                        var column = reader.ReadUInt16();
                        var flags = reader.ReadByte();
                        order.Add(new TvpOrder(column, (flags & 1) != 0, (flags & 2) != 0, (flags & 4) != 0));
                    }

                    break;
                case ColumnOrdering:
                    reader.Skip(count * 2);
                    break;
                default:
                    throw new WireFormatException($"{Name}: unknown token 0x{token:x2}");
            }
        }

        var rows = new List<SqlValue[]>();
        while (reader.ReadByte() is not End and var token)
        {
            if (token != Row)
            {
                throw new WireFormatException($"{Name}: unknown token 0x{token:x2} among the rows");
            }

            var row = new SqlValue[columns.Length];
            for (var i = 0; i < row.Length; i++)
            {
                var before = reader.Position;
                if (!columns[i].IsDefault)
                {
                    row[i] = ValueDecoder.Decode(ref reader, columns[i].Type, textPointer: false);
                }

                if (reader.Position == before && --emptyCells < 0)
                {
                    throw new WireFormatException($"{Name}: too many values of default columns");
                }
            }

            rows.Add(row);
        }

        return new TableValuedParameter(typeName, columns)
        {
            DatabaseName = databaseName,
            Schema = schema,
            Order = order,
            Rows = rows,
        };
    }

    private static TvpColumn[] ReadColumns(ref TdsReader reader)
    {
        int count = reader.ReadUInt16();
        if (count == ushort.MaxValue)
        {
            return [];
        }

        if (count > MaxColumns)
        {
            throw new WireFormatException($"{Name}: {count} columns");
        }

        var columns = new TvpColumn[count];
        for (var i = 0; i < count; i++)
        {
            reader.ReadUInt32(); // UserType
            var flags = reader.ReadUInt16();
            var type = TypeInfo.DecodeParameter(ref reader);
            reader.ReadBVarChar(); // The name, which must be empty.
            columns[i] = new TvpColumn(type, (flags & FlagNullable) != 0, (flags & FlagDefault) != 0);
        }

        return columns;
    }
}
