using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>The data of an <c>INSERT BULK</c> ([MS-TDS] 2.2.6.1): the columns, the rows, then a DONE token.</summary>
public static class BulkLoad
{
    private const string Name = "BulkLoadBCP";

    /// <param name="columnEncryption">
    /// Whether it was negotiated: SQL Server then expects a table of the keys of the encrypted columns, even empty.
    /// </param>
    public static void EncodeColumns(
        WireWriter writer,
        IReadOnlyList<ColumnMetadata> columns,
        bool columnEncryption = false)
    {
        writer.WriteByte(TokenType.ColMetaData);
        writer.WriteUInt16LittleEndian(TdsStrings.ToUInt16(columns.Count, Name, "Count"));
        if (columnEncryption)
        {
            columns = NumberKeys(columns, out var keys);
            EncryptionKeyInfo.EncodeTable(writer, keys);
        }

        foreach (var column in columns)
        {
            // The server ignores the name of the table, but wants one.
            (column with { UserType = 0, TableName = [column.Name] }).Encode(writer, columnEncryption);
        }
    }

    /// <param name="values">Of encrypted columns, the ciphertexts.</param>
    public static void EncodeRow(
        WireWriter writer,
        IReadOnlyList<ColumnMetadata> columns,
        ReadOnlySpan<SqlValue> values) =>
        RowToken.Encode(writer, columns, values, nullBitmap: false);

    public static void EncodeDone(WireWriter writer, ulong rows) =>
        new DoneToken(DoneKind.Statement, DoneStatus.Count, 0, rows).Encode(writer);

    /// <summary>
    /// The type to send values as for a column of type <paramref name="type"/>: the nullable form of fixed-length types,
    /// text for XML and binary for user-defined types.
    /// </summary>
    public static TypeInfo SendType(TypeInfo type)
    {
        TypeInfo Nullable(DataType dataType, byte size) => type with { Type = dataType, Length = TypeLength.Byte(size) };

        return type.Type switch
        {
            DataType.Int1 => Nullable(DataType.IntN, 1),
            DataType.Int2 => Nullable(DataType.IntN, 2),
            DataType.Int4 => Nullable(DataType.IntN, 4),
            DataType.Int8 => Nullable(DataType.IntN, 8),
            DataType.Bit => Nullable(DataType.BitN, 1),
            DataType.Flt4 => Nullable(DataType.FltN, 4),
            DataType.Flt8 => Nullable(DataType.FltN, 8),
            DataType.Money => Nullable(DataType.MoneyN, 8),
            DataType.Money4 => Nullable(DataType.MoneyN, 4),
            DataType.DateTime => Nullable(DataType.DateTimN, 8),
            DataType.DateTim4 => Nullable(DataType.DateTimN, 4),
            DataType.Decimal => Nullable(DataType.DecimalN, 17),
            DataType.Numeric => Nullable(DataType.NumericN, 17),
            DataType.Xml => new TypeInfo(DataType.NVarChar, TypeLength.Plp) { Collation = Collation.Default },
            DataType.Udt => new TypeInfo(DataType.BigVarBinary, TypeLength.Plp),
            _ => type,
        };
    }

    /// <summary>
    /// Points the encrypted columns to a table of only their keys, without the encrypted values of these: the server has them.
    /// </summary>
    private static ColumnMetadata[] NumberKeys(IReadOnlyList<ColumnMetadata> columns, out List<EncryptionKeyInfo> keys)
    {
        var table = new List<EncryptionKeyInfo>();
        var numbered = columns.Select(column =>
        {
            if (column.Crypto is not { } crypto)
            {
                return column;
            }

            var key = (crypto.Key ?? throw EncodeException.Field(Name, column.Name, "encrypted, without a key")) with { Values = [] };
            var ordinal = table.FindIndex(other => IsSameKey(other, key));
            if (ordinal < 0)
            {
                ordinal = table.Count;
                table.Add(key);
            }

            return column with { Crypto = crypto with { Ordinal = (ushort)ordinal } };
        }).ToArray();
        keys = table;
        return numbered;

        static bool IsSameKey(EncryptionKeyInfo a, EncryptionKeyInfo b) =>
            (a.DatabaseId, a.CekId, a.CekVersion, a.CekMetadataVersion)
            == (b.DatabaseId, b.CekId, b.CekVersion, b.CekMetadataVersion);
    }
}
