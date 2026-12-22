using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>The <c>Flags</c> of a column.</summary>
[Flags]
public enum ColumnFlags : ushort
{
    None = 0,
    Nullable = 0x0001,
    CaseSensitive = 0x0002,
    UpdateableReadWrite = 0x0004,
    UpdateableUnknown = 0x0008,
    Identity = 0x0010,
    Computed = 0x0020,
    FixedLengthClrType = 0x0100,
    SparseColumnSet = 0x0400,
    Encrypted = 0x0800,
    Hidden = 0x2000,
    Key = 0x4000,
    NullableUnknown = 0x8000,
}

/// <summary>A column of a result set (COLMETADATA, [MS-TDS] 2.2.7.4), or of the destination of a bulk load.</summary>
public sealed record ColumnMetadata(string Name, TypeInfo Type)
{
    private const string Token = "COLMETADATA";
    private const ushort NoMetadata = 0xFFFF;

    public ColumnFlags Flags { get; init; } = ColumnFlags.Nullable;

    public uint UserType { get; init; }

    /// <summary>The name of the base table, in parts, for text, ntext and image columns.</summary>
    public string[] TableName { get; init; } = [];

    /// <summary>How the column is encrypted: <see cref="Type"/> is then the ciphertext's, <c>varbinary</c>.</summary>
    public CryptoMetadata? Crypto { get; init; }

    public bool IsNullable => (Flags & ColumnFlags.Nullable) != 0;

    /// <summary>
    /// Writes a COLMETADATA token (TDS 7.2 and later). <paramref name="keys"/> is the key table, when the client
    /// negotiated column encryption.
    /// </summary>
    public static void EncodeAll(
        WireWriter writer,
        IReadOnlyList<ColumnMetadata> columns,
        IReadOnlyList<EncryptionKeyInfo>? keys = null)
    {
        writer.WriteByte(TokenType.ColMetaData);
        if (columns.Count == 0)
        {
            writer.WriteUInt16LittleEndian(NoMetadata);
            return;
        }

        if (columns.Count >= NoMetadata)
        {
            throw EncodeException.Field(Token, "Count", "too many columns");
        }

        writer.WriteUInt16LittleEndian((ushort)columns.Count);
        if (keys is not null)
        {
            EncryptionKeyInfo.EncodeTable(writer, keys);
        }

        foreach (var column in columns)
        {
            column.Encode(writer, keys is not null);
        }
    }

    /// <summary>Reads the body of a COLMETADATA token; null for <c>NoMetaData</c>.</summary>
    internal static ColumnMetadata[]? DecodeAll(ref TdsReader reader, bool wide, bool columnEncryption)
    {
        int count = reader.ReadUInt16();
        if (count == NoMetadata)
        {
            return null;
        }

        var keys = columnEncryption ? EncryptionKeyInfo.DecodeTable(ref reader) : [];
        var columns = new ColumnMetadata[count];
        for (var i = 0; i < count; i++)
        {
            var userType = wide ? reader.ReadUInt32() : reader.ReadUInt16();
            var flags = (ColumnFlags)reader.ReadUInt16();
            var encrypted = (flags & ColumnFlags.Encrypted) != 0;
            if (encrypted && !columnEncryption)
            {
                throw new WireFormatException($"{Token}: an encrypted column, without COLUMNENCRYPTION");
            }

            var type = TypeInfo.Decode(ref reader);
            var tableName = type.Type.IsTextPointerType() ? ReadTableName(ref reader) : [];
            var crypto = encrypted ? CryptoMetadata.Decode(ref reader, keys) : null;
            columns[i] = new ColumnMetadata(reader.ReadBVarChar(), type)
            {
                Flags = flags,
                UserType = userType,
                TableName = tableName,
                Crypto = crypto,
            };
        }

        return columns;
    }

    internal static string[] ReadTableName(ref TdsReader reader)
    {
        var parts = new string[reader.ReadByte()];
        for (var i = 0; i < parts.Length; i++)
        {
            parts[i] = reader.ReadUsVarChar();
        }

        return parts;
    }

    internal void Encode(WireWriter writer, bool columnEncryption)
    {
        writer.WriteUInt32LittleEndian(UserType);
        writer.WriteUInt16LittleEndian((ushort)Flags);
        Type.Encode(writer);
        if (Type.Type.IsTextPointerType())
        {
            if (TableName.Length > byte.MaxValue)
            {
                throw EncodeException.Field(Token, "TableName", "too many parts");
            }

            writer.WriteByte((byte)TableName.Length);
            foreach (var part in TableName)
            {
                writer.WriteUsVarChar(part, Token);
            }
        }

        if (columnEncryption)
        {
            Crypto?.Encode(writer, withOrdinal: true);
        }

        writer.WriteBVarChar(Name, Token);
    }
}
