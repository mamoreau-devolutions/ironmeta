namespace Devolutions.IronSql.Pdu;

/// <summary>The data type tokens ([MS-TDS] 2.2.5.4).</summary>
public enum DataType : byte
{
    // Zero-length.
    Null = 0x1F,

    // Fixed-length.
    Int1 = 0x30,
    Bit = 0x32,
    Int2 = 0x34,
    Int4 = 0x38,
    DateTim4 = 0x3A,
    Flt4 = 0x3B,
    Money = 0x3C,
    DateTime = 0x3D,
    Flt8 = 0x3E,
    Money4 = 0x7A,
    Int8 = 0x7F,

    // Variable-length, BYTELEN.
    Guid = 0x24,
    IntN = 0x26,
    Decimal = 0x37,
    Numeric = 0x3F,
    BitN = 0x68,
    DecimalN = 0x6A,
    NumericN = 0x6C,
    FltN = 0x6D,
    MoneyN = 0x6E,
    DateTimN = 0x6F,
    DateN = 0x28,
    TimeN = 0x29,
    DateTime2N = 0x2A,
    DateTimeOffsetN = 0x2B,
    Char = 0x2F,
    VarChar = 0x27,
    Binary = 0x2D,
    VarBinary = 0x25,

    // Variable-length, USHORTLEN.
    BigVarBinary = 0xA5,
    BigVarChar = 0xA7,
    BigBinary = 0xAD,
    BigChar = 0xAF,
    NVarChar = 0xE7,
    NChar = 0xEF,
    Vector = 0xF5,

    // Variable-length, LONGLEN.
    Xml = 0xF1,
    Udt = 0xF0,
    Text = 0x23,
    Image = 0x22,
    NText = 0x63,
    SsVariant = 0x62,
    Json = 0xF4,

    // Table-valued parameter (RPC only).
    Tvp = 0xF3,
}

/// <summary>What <see cref="DataType"/> tokens imply.</summary>
public static class DataTypes
{
    /// <summary>The size of a fixed-length type, in bytes; null for the others.</summary>
    public static int? FixedSize(this DataType type) => type switch
    {
        DataType.Null => 0,
        DataType.Int1 or DataType.Bit => 1,
        DataType.Int2 => 2,
        DataType.Int4 or DataType.DateTim4 or DataType.Flt4 or DataType.Money4 => 4,
        DataType.Money or DataType.DateTime or DataType.Flt8 or DataType.Int8 => 8,
        _ => null,
    };

    /// <summary>Whether TYPE_INFO holds a COLLATION.</summary>
    public static bool HasCollation(this DataType type) => type is DataType.BigChar or DataType.BigVarChar
        or DataType.Text or DataType.NText or DataType.NChar or DataType.NVarChar;

    /// <summary>Whether values carry a text pointer in ROW tokens.</summary>
    public static bool IsTextPointerType(this DataType type) =>
        type is DataType.Text or DataType.NText or DataType.Image;

    public static bool IsDecimal(this DataType type) =>
        type is DataType.Decimal or DataType.Numeric or DataType.DecimalN or DataType.NumericN;

    internal static bool IsByteLength(this DataType type) => type is DataType.Guid or DataType.IntN or DataType.Decimal
        or DataType.Numeric or DataType.BitN or DataType.DecimalN or DataType.NumericN or DataType.FltN
        or DataType.MoneyN or DataType.DateTimN or DataType.Char or DataType.VarChar or DataType.Binary
        or DataType.VarBinary;

    internal static bool IsUShortLength(this DataType type) => type is DataType.BigVarBinary or DataType.BigVarChar
        or DataType.BigBinary or DataType.BigChar or DataType.NVarChar or DataType.NChar or DataType.Vector;
}
