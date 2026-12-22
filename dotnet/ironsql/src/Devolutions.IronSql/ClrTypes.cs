using System.Data;
using System.Data.SqlTypes;
using System.Globalization;
using System.Text;
using System.Xml;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>The .NET and ADO.NET types of SQL types, as SqlClient maps them.</summary>
internal static class ClrTypes
{
    /// <summary>In <see cref="SqlDbType"/> since .NET 9 and .NET 10.</summary>
    public const SqlDbType Json = (SqlDbType)35;
    public const SqlDbType Vector = (SqlDbType)36;

    /// <summary>What a decimal that is NULL is declared with: the precision of <see cref="decimal"/>.</summary>
    private const int DefaultPrecision = 29;
    private const int MaxCharacters = 4000;
    private const int MaxBytes = 8000;
    private const uint RowVersionUserType = 80;

    private static readonly (DbType Db, SqlDbType Sql)[] DbTypes =
    [
        (DbType.AnsiString, SqlDbType.VarChar), (DbType.AnsiStringFixedLength, SqlDbType.Char),
        (DbType.Binary, SqlDbType.VarBinary), (DbType.Boolean, SqlDbType.Bit), (DbType.Byte, SqlDbType.TinyInt),
        (DbType.Currency, SqlDbType.Money), (DbType.Date, SqlDbType.Date), (DbType.DateTime, SqlDbType.DateTime),
        (DbType.DateTime2, SqlDbType.DateTime2), (DbType.DateTimeOffset, SqlDbType.DateTimeOffset),
        (DbType.Decimal, SqlDbType.Decimal), (DbType.Double, SqlDbType.Float), (DbType.Guid, SqlDbType.UniqueIdentifier),
        (DbType.Int16, SqlDbType.SmallInt), (DbType.Int32, SqlDbType.Int), (DbType.Int64, SqlDbType.BigInt),
        (DbType.Object, SqlDbType.Variant), (DbType.Single, SqlDbType.Real), (DbType.String, SqlDbType.NVarChar),
        (DbType.StringFixedLength, SqlDbType.NChar), (DbType.Time, SqlDbType.Time), (DbType.Xml, SqlDbType.Xml),
    ];

    public static SqlDbType FromDbType(DbType type) => Array.FindIndex(DbTypes, pair => pair.Db == type) is >= 0 and var i
        ? DbTypes[i].Sql
        : throw new ArgumentException($"No mapping exists from DbType {type} to a known SqlDbType.");

    public static DbType ToDbType(SqlDbType type) => type switch
    {
        SqlDbType.Binary or SqlDbType.Image or SqlDbType.Timestamp => DbType.Binary,
        SqlDbType.NText => DbType.String,
        SqlDbType.Text => DbType.AnsiString,
        SqlDbType.SmallDateTime => DbType.DateTime,
        SqlDbType.SmallMoney => DbType.Currency,
        Json or Vector => DbType.String,
        _ => Array.FindIndex(DbTypes, pair => pair.Sql == type) is >= 0 and var i ? DbTypes[i].Db : DbType.Object,
    };

    /// <summary>The type of a parameter that has none, from its value.</summary>
    public static SqlDbType FromValue(object? value) => Unwrap(value) switch
    {
        null => SqlDbType.NVarChar,
        string or char or char[] or TextReader => SqlDbType.NVarChar,
        bool => SqlDbType.Bit,
        byte => SqlDbType.TinyInt,
        sbyte or short => SqlDbType.SmallInt,
        ushort or int => SqlDbType.Int,
        uint or long => SqlDbType.BigInt,
        ulong or decimal or TdsDecimal => SqlDbType.Decimal,
        TdsMoney => SqlDbType.Money,
        float => SqlDbType.Real,
        double => SqlDbType.Float,
        DateTime => SqlDbType.DateTime,
        DateTimeOffset => SqlDbType.DateTimeOffset,
        TimeSpan or TimeOnly => SqlDbType.Time,
        DateOnly => SqlDbType.Date,
        Guid => SqlDbType.UniqueIdentifier,
        byte[] or Memory<byte> or ReadOnlyMemory<byte> or Stream => SqlDbType.VarBinary,
        XmlReader => SqlDbType.Xml,
        float[] or TdsVector => Vector,
        DataTable or System.Data.Common.DbDataReader => SqlDbType.Structured,
        var other => throw new ArgumentException(
            $"No mapping exists from object type {other.GetType().FullName} to a known managed provider native type."),
    };

    /// <summary>The TDS type to send a parameter as.</summary>
    /// <param name="size">In characters or bytes; 0 when it is not given, -1 for <c>max</c>.</param>
    public static TypeInfo ToTypeInfo(SqlDbType type, int size, byte precision, byte scale, SqlValue value, Collation collation)
    {
        string Sized(string name, int length, int max)
        {
            // Without a size it is the value's, so that the server sees the same type as from SqlClient.
            var actual = size != 0 ? size : length == 0 ? max : length;
            return actual < 0 || actual > max ? $"{name}(max)" : $"{name}({actual})";
        }

        // A type of a fixed length cannot be max.
        string Padded(string name, int length, int max) =>
            $"{name}({Math.Clamp(size != 0 ? size : length, 1, max)})";

        var characters = value.Kind is SqlValueKind.String or SqlValueKind.Xml or SqlValueKind.Json ? value.AsString().Length : 0;
        var bytes = value.Kind == SqlValueKind.Binary ? value.AsBinary().Length : 0;
        if (type is SqlDbType.Char or SqlDbType.VarChar && characters != 0)
        {
            // Their size is in bytes, and a code page may take several for a character.
            characters = CountBytes(value.AsString(), collation);
            size = size > 0 ? Math.Max(size, characters) : size;
        }

        var time = scale == 0 ? 7 : scale;
        var name = type switch
        {
            SqlDbType.BigInt => "bigint",
            SqlDbType.Binary => Padded("binary", bytes, MaxBytes),
            SqlDbType.Bit => "bit",
            SqlDbType.Char => Padded("char", characters, MaxBytes),
            SqlDbType.Date => "date",
            SqlDbType.DateTime => "datetime",
            SqlDbType.DateTime2 => $"datetime2({time})",
            SqlDbType.DateTimeOffset => $"datetimeoffset({time})",
            SqlDbType.Decimal => DecimalName(precision, scale, value),
            SqlDbType.Float => "float",
            SqlDbType.Image => "varbinary(max)",
            SqlDbType.Int => "int",
            SqlDbType.Money => "money",
            SqlDbType.NChar => Padded("nchar", characters, MaxCharacters),
            SqlDbType.NText => "nvarchar(max)",
            SqlDbType.NVarChar => Sized("nvarchar", characters, MaxCharacters),
            SqlDbType.Real => "real",
            SqlDbType.SmallDateTime => "smalldatetime",
            SqlDbType.SmallInt => "smallint",
            SqlDbType.SmallMoney => "smallmoney",
            SqlDbType.Text => "varchar(max)",
            SqlDbType.Time => $"time({time})",
            SqlDbType.Timestamp => "varbinary(8)",
            SqlDbType.TinyInt => "tinyint",
            SqlDbType.UniqueIdentifier => "uniqueidentifier",
            SqlDbType.Udt => "varbinary(max)",
            SqlDbType.VarBinary => Sized("varbinary", bytes, MaxBytes),
            SqlDbType.VarChar => Sized("varchar", characters, MaxBytes),
            _ => null,
        };
        if (name is null)
        {
            return type switch
            {
                SqlDbType.Variant => ValueEncoder.InferType(SqlValue.Variant(value)),
                SqlDbType.Xml => new TypeInfo(DataType.Xml, TypeLength.Plp),
                Json => TypeInfo.FromSqlType("nvarchar(max)")!,
                Vector when !value.IsNull => ValueEncoder.InferType(value),
                Vector => TypeInfo.FromSqlType("nvarchar(max)")!,
                _ => throw new ArgumentException($"{type} is not the type of a value"),
            };
        }

        var info = TypeInfo.FromSqlType(name) ?? throw new ArgumentException($"{name} is not a type of SQL Server");
        return type is SqlDbType.Char or SqlDbType.VarChar or SqlDbType.Text ? info with { Collation = collation } : info;
    }

    /// <summary>Converts a value for a type, with what SqlClient lets through: "12" is an <c>int</c>, too.</summary>
    /// <returns>NULL for null and <see cref="DBNull"/>.</returns>
    /// <exception cref="InvalidCastException">The value cannot be converted.</exception>
    /// <exception cref="FormatException">The text is not a value of the type.</exception>
    /// <exception cref="OverflowException">The number is too large for the type.</exception>
    public static SqlValue ToSqlValue(object? value, SqlDbType type)
    {
        value = Unwrap(value);
        if (value is null)
        {
            return SqlValue.Null;
        }

        try
        {
            return Convert(value, type);
        }
        catch (Exception e) when (e is InvalidCastException or FormatException or OverflowException)
        {
            var message = $"Failed to convert parameter value from a {value.GetType().Name} to a {FieldType(type).Name}.";
            throw e switch
            {
                FormatException => new FormatException(message, e),
                OverflowException => new OverflowException(message, e),
                _ => new InvalidCastException(message, e),
            };
        }
    }

    /// <summary>Cuts text or bytes to the size of a parameter.</summary>
    public static SqlValue Truncate(SqlValue value, int size) => value.Kind switch
    {
        SqlValueKind.String when size > 0 && value.AsString().Length > size => value.AsString()[..size],
        SqlValueKind.Binary when size > 0 && value.AsBinary().Length > size => value.AsBinary()[..size],
        _ => value,
    };

    /// <summary>
    /// Rounds a number to the scale of its type, where the encoder would cut it, and replaces the characters that the code
    /// page of the type does not have with those that look like them, or question marks.
    /// </summary>
    /// <exception cref="ArgumentException">The number has more digits than the type.</exception>
    public static SqlValue Fit(SqlValue value, TypeInfo type)
    {
        if (value.Kind == SqlValueKind.Decimal && type.Type.IsDecimal())
        {
            var number = value.AsDecimal();
            if (number.Scale > type.Scale)
            {
                value = SqlValue.Decimal(number.Round(type.Scale));
            }

            return value.AsDecimal().Rescale(type.Scale)?.Fits(type.Precision) == true
                ? value
                : throw new ArgumentException($"Parameter value '{value.AsDecimal()}' is out of range.");
        }

        if (value.Kind == SqlValueKind.String
            && type is { Collation: { } collation, Type: DataType.BigChar or DataType.BigVarChar or DataType.Text }
            && collation.EncodeText(value.AsString()) is null
            && GetLenientEncoding(collation) is { } encoding)
        {
            return encoding.GetString(encoding.GetBytes(value.AsString()));
        }

        return value;
    }

    /// <summary>What <c>GetValue</c> gives for a value that is not NULL.</summary>
    public static object ToObject(SqlValue value) => value.Kind switch
    {
        SqlValueKind.Null => DBNull.Value,
        SqlValueKind.Bit => value.AsBit(),
        SqlValueKind.TinyInt => value.AsTinyInt(),
        SqlValueKind.SmallInt => value.AsSmallInt(),
        SqlValueKind.Int => value.AsInt(),
        SqlValueKind.BigInt => value.AsBigInt(),
        SqlValueKind.Real => value.AsReal(),
        SqlValueKind.Float => value.AsFloat(),
        SqlValueKind.Money or SqlValueKind.SmallMoney => value.AsMoney().ToDecimal(),
        SqlValueKind.Decimal => SqlConvert.To<decimal>(value),
        SqlValueKind.Guid => value.AsGuid(),
        SqlValueKind.String or SqlValueKind.Xml or SqlValueKind.Json => value.AsString(),
        SqlValueKind.Binary or SqlValueKind.Udt => value.AsBinary(),
        SqlValueKind.DateTime => ToDateTime(value.AsDateTime()),
        SqlValueKind.Date or SqlValueKind.SmallDateTime or SqlValueKind.DateTime2 => SqlConvert.To<DateTime>(value),
        SqlValueKind.Time => SqlConvert.To<TimeSpan>(value),
        SqlValueKind.DateTimeOffset => SqlConvert.To<DateTimeOffset>(value),
        SqlValueKind.Vector => value.AsVector().Values,
        _ => ToObject(value.Unwrapped),
    };

    public static SqlDbType ToSqlDbType(ColumnMetadata column)
    {
        var type = column.Type;
        var isSmall = type.Length is { Kind: LengthKind.Byte, Value: 4 };
        return type.Type switch
        {
            DataType.Int1 => SqlDbType.TinyInt,
            DataType.Int2 => SqlDbType.SmallInt,
            DataType.Int4 => SqlDbType.Int,
            DataType.Int8 => SqlDbType.BigInt,
            DataType.IntN => type.Length.Value switch
            {
                1 => SqlDbType.TinyInt,
                2 => SqlDbType.SmallInt,
                8 => SqlDbType.BigInt,
                _ => SqlDbType.Int,
            },
            DataType.Bit or DataType.BitN => SqlDbType.Bit,
            DataType.Flt4 => SqlDbType.Real,
            DataType.Flt8 => SqlDbType.Float,
            DataType.FltN => isSmall ? SqlDbType.Real : SqlDbType.Float,
            DataType.Money4 => SqlDbType.SmallMoney,
            DataType.Money => SqlDbType.Money,
            DataType.MoneyN => isSmall ? SqlDbType.SmallMoney : SqlDbType.Money,
            DataType.DateTim4 => SqlDbType.SmallDateTime,
            DataType.DateTime => SqlDbType.DateTime,
            DataType.DateTimN => isSmall ? SqlDbType.SmallDateTime : SqlDbType.DateTime,
            DataType.Guid => SqlDbType.UniqueIdentifier,
            DataType.Decimal or DataType.DecimalN or DataType.Numeric or DataType.NumericN => SqlDbType.Decimal,
            DataType.DateN => SqlDbType.Date,
            DataType.TimeN => SqlDbType.Time,
            DataType.DateTime2N => SqlDbType.DateTime2,
            DataType.DateTimeOffsetN => SqlDbType.DateTimeOffset,
            DataType.Char or DataType.BigChar => SqlDbType.Char,
            DataType.VarChar or DataType.BigVarChar => SqlDbType.VarChar,
            DataType.NChar => SqlDbType.NChar,
            DataType.NVarChar => SqlDbType.NVarChar,
            DataType.Text => SqlDbType.Text,
            DataType.NText => SqlDbType.NText,
            DataType.Image => SqlDbType.Image,
            DataType.Xml => SqlDbType.Xml,
            DataType.Json => Json,
            DataType.Vector => Vector,
            DataType.Udt => SqlDbType.Udt,
            DataType.SsVariant => SqlDbType.Variant,
            _ when IsRowVersion(column) => SqlDbType.Timestamp,
            DataType.Binary or DataType.BigBinary => SqlDbType.Binary,
            _ => SqlDbType.VarBinary,
        };
    }

    public static bool IsRowVersion(ColumnMetadata column) => column.UserType == RowVersionUserType;

    /// <summary>The name of the type of a column, without its size.</summary>
    public static string TypeName(ColumnMetadata column)
    {
        var type = ToSqlDbType(column);
        return type switch
        {
            SqlDbType.Variant => "sql_variant",
            SqlDbType.Udt when column.Type.Udt is { } udt => $"{udt.DatabaseName}.{udt.SchemaName}.{udt.TypeName}",
            Json => "json",
            Vector => "vector",
            _ => type.ToString().ToLowerInvariant(),
        };
    }

    public static Type FieldType(SqlDbType type) => type switch
    {
        SqlDbType.BigInt => typeof(long),
        SqlDbType.Int => typeof(int),
        SqlDbType.SmallInt => typeof(short),
        SqlDbType.TinyInt => typeof(byte),
        SqlDbType.Bit => typeof(bool),
        SqlDbType.Real => typeof(float),
        SqlDbType.Float => typeof(double),
        SqlDbType.Decimal or SqlDbType.Money or SqlDbType.SmallMoney => typeof(decimal),
        SqlDbType.Date or SqlDbType.DateTime or SqlDbType.DateTime2 or SqlDbType.SmallDateTime => typeof(DateTime),
        SqlDbType.DateTimeOffset => typeof(DateTimeOffset),
        SqlDbType.Time => typeof(TimeSpan),
        SqlDbType.UniqueIdentifier => typeof(Guid),
        SqlDbType.Variant => typeof(object),
        Vector => typeof(float[]),
        SqlDbType.Binary or SqlDbType.VarBinary or SqlDbType.Image or SqlDbType.Timestamp or SqlDbType.Udt => typeof(byte[]),
        _ => typeof(string),
    };

    /// <summary>The type of <see cref="System.Data.SqlTypes"/>; the .NET one of those that have none.</summary>
    public static Type SqlType(SqlDbType type) => type switch
    {
        SqlDbType.BigInt => typeof(SqlInt64),
        SqlDbType.Int => typeof(SqlInt32),
        SqlDbType.SmallInt => typeof(SqlInt16),
        SqlDbType.TinyInt => typeof(SqlByte),
        SqlDbType.Bit => typeof(SqlBoolean),
        SqlDbType.Real => typeof(SqlSingle),
        SqlDbType.Float => typeof(SqlDouble),
        SqlDbType.Decimal => typeof(SqlDecimal),
        SqlDbType.Money or SqlDbType.SmallMoney => typeof(SqlMoney),
        SqlDbType.DateTime or SqlDbType.SmallDateTime => typeof(SqlDateTime),
        SqlDbType.UniqueIdentifier => typeof(SqlGuid),
        SqlDbType.Xml => typeof(SqlXml),
        SqlDbType.Binary or SqlDbType.VarBinary or SqlDbType.Image or SqlDbType.Timestamp => typeof(SqlBinary),
        SqlDbType.Char or SqlDbType.VarChar or SqlDbType.Text or SqlDbType.NChar or SqlDbType.NVarChar or SqlDbType.NText =>
            typeof(SqlString),
        _ => FieldType(type),
    };

    /// <summary>A value as its <see cref="SqlType"/>.</summary>
    public static object ToSqlType(SqlValue value, SqlDbType type)
    {
        value = value.Unwrapped;
        var isNull = value.IsNull;
        return type switch
        {
            SqlDbType.BigInt => isNull ? SqlInt64.Null : new SqlInt64(value.AsBigInt()),
            SqlDbType.Int => isNull ? SqlInt32.Null : new SqlInt32(value.AsInt()),
            SqlDbType.SmallInt => isNull ? SqlInt16.Null : new SqlInt16(value.AsSmallInt()),
            SqlDbType.TinyInt => isNull ? SqlByte.Null : new SqlByte(value.AsTinyInt()),
            SqlDbType.Bit => isNull ? SqlBoolean.Null : new SqlBoolean(value.AsBit()),
            SqlDbType.Real => isNull ? SqlSingle.Null : new SqlSingle(value.AsReal()),
            SqlDbType.Float => isNull ? SqlDouble.Null : new SqlDouble(value.AsFloat()),
            SqlDbType.Decimal => isNull ? SqlDecimal.Null : SqlDecimal.Parse(value.AsDecimal().ToString()),
            SqlDbType.Money or SqlDbType.SmallMoney => isNull ? SqlMoney.Null : new SqlMoney(value.AsMoney().ToDecimal()),
            SqlDbType.DateTime or SqlDbType.SmallDateTime =>
                isNull ? SqlDateTime.Null : new SqlDateTime((DateTime)ToObject(value)),
            SqlDbType.UniqueIdentifier => isNull ? SqlGuid.Null : new SqlGuid(value.AsGuid()),
            SqlDbType.Xml => isNull
                ? SqlXml.Null
                : new SqlXml(new MemoryStream(
                    [.. Encoding.Unicode.Preamble, .. Encoding.Unicode.GetBytes(value.AsString())],
                    writable: false)),
            SqlDbType.Binary or SqlDbType.VarBinary or SqlDbType.Image or SqlDbType.Timestamp =>
                isNull ? SqlBinary.Null : new SqlBinary(value.AsBinary()),
            SqlDbType.Char or SqlDbType.VarChar or SqlDbType.Text or SqlDbType.NChar or SqlDbType.NVarChar
                or SqlDbType.NText => isNull ? SqlString.Null : new SqlString(value.AsString()),
            _ => ToObject(value),
        };
    }

    /// <summary>The one that replaces the characters it does not have.</summary>
    private static Encoding? GetLenientEncoding(Collation collation) => collation.IsUtf8
        ? Encoding.UTF8
        : CodePagesEncodingProvider.Instance.GetEncoding(collation.CodePage);

    private static int CountBytes(string text, Collation collation) =>
        collation.EncodeText(text)?.Length ?? GetLenientEncoding(collation)?.GetByteCount(text) ?? text.Length;

    private static string DecimalName(byte precision, byte scale, SqlValue value)
    {
        if (scale == 0 && precision == 0 && value.Kind == SqlValueKind.Decimal)
        {
            // Of the value: decimal(3,2) for 1.50.
            var number = value.AsDecimal();
            byte digits = 1;
            while (digits < TdsDecimal.MaxPrecision && !number.Fits(digits))
            {
                digits++;
            }

            return $"decimal({Math.Max(digits, number.Scale)},{number.Scale})";
        }

        if (scale == 0 && value.Kind == SqlValueKind.Decimal)
        {
            // There is no telling a scale of 0 from none, and the digits of the value matter more.
            scale = Math.Min(value.AsDecimal().Scale, precision);
        }

        return $"decimal({(precision == 0 ? Math.Max(DefaultPrecision, (int)scale) : precision)},{scale})";
    }

    /// <summary>
    /// The value behind enumerations and the types of <see cref="System.Data.SqlTypes"/>; null for NULL.
    /// </summary>
    private static object? Unwrap(object? value) => value switch
    {
        null or DBNull or INullable { IsNull: true } => null,
        Enum enumeration => System.Convert.ChangeType(
            enumeration,
            Enum.GetUnderlyingType(enumeration.GetType()),
            CultureInfo.InvariantCulture),
        SqlString text => text.Value,
        SqlChars characters => new string(characters.Value),
        SqlInt32 number => number.Value,
        SqlInt64 number => number.Value,
        SqlInt16 number => number.Value,
        SqlByte number => number.Value,
        SqlBoolean flag => flag.Value,
        SqlDecimal number => TdsDecimal.TryParse(number.ToString(), out var result) ? result : number.Value,
        SqlMoney money => money.Value,
        SqlSingle number => number.Value,
        SqlDouble number => number.Value,
        SqlGuid guid => guid.Value,
        SqlDateTime dateTime => dateTime.Value,
        SqlBinary binary => binary.Value,
        SqlBytes binary => binary.Value,
        SqlXml xml => xml.Value,
        _ => value,
    };

    /// <summary>To the millisecond, as SqlClient: .003 rather than a third of a hundredth.</summary>
    private static DateTime ToDateTime(TdsDateTime value) =>
        new DateTime(1900, 1, 1).AddDays(value.Days).AddMilliseconds(((value.Ticks * 10L) + 1) / 3);

    /// <summary>To the nearest tick of a <c>datetime</c>.</summary>
    /// <exception cref="SqlTypeException">Before 1753.</exception>
    private static DateTime Round(DateTime value) => new SqlDateTime(value).Value;

    private static SqlValue Convert(object value, SqlDbType type)
    {
        var culture = CultureInfo.CurrentCulture;
        switch (type)
        {
            case SqlDbType.Bit:
                return System.Convert.ToBoolean(value, culture);
            case SqlDbType.TinyInt:
                return System.Convert.ToByte(value, culture);
            case SqlDbType.SmallInt:
                return System.Convert.ToInt16(value, culture);
            case SqlDbType.Int:
                return System.Convert.ToInt32(value, culture);
            case SqlDbType.BigInt:
                return System.Convert.ToInt64(value, culture);
            case SqlDbType.Real:
                return System.Convert.ToSingle(value, culture);
            case SqlDbType.Float:
                return System.Convert.ToDouble(value, culture);
            case SqlDbType.Decimal:
                return value is TdsDecimal exact ? SqlValue.Decimal(exact) : System.Convert.ToDecimal(value, culture);
            case SqlDbType.Money or SqlDbType.SmallMoney:
                if (value is TdsMoney money)
                {
                    return SqlValue.Money(money);
                }

                var amount = value is string digits
                    ? decimal.Parse(digits, NumberStyles.Currency, culture)
                    : System.Convert.ToDecimal(value, culture);
                return decimal.Round(amount, 4, MidpointRounding.AwayFromZero);
            case SqlDbType.UniqueIdentifier:
                return value switch
                {
                    Guid guid => guid,
                    string text => Guid.Parse(text),
                    byte[] bytes => new Guid(bytes),
                    _ => throw new InvalidCastException(),
                };
            case SqlDbType.Date or SqlDbType.DateTime or SqlDbType.DateTime2 or SqlDbType.SmallDateTime:
                var instant = value switch
                {
                    DateOnly date => date.ToDateTime(TimeOnly.MinValue),
                    DateTimeOffset offset => offset.DateTime,
                    _ => System.Convert.ToDateTime(value, culture),
                };
                return type switch
                {
                    SqlDbType.DateTime => SqlValue.DateTime(TdsDateTime.FromDateTime2(TdsDateTime2.FromDateTime(Round(instant))) ?? throw new OverflowException()),
                    SqlDbType.SmallDateTime => SqlValue.SmallDateTime(
                        TdsSmallDateTime.FromDateTime2(TdsDateTime2.FromDateTime(Round(instant)))
                            ?? throw new OverflowException()),
                    _ => instant,
                };
            case SqlDbType.DateTimeOffset:
                return value switch
                {
                    DateTimeOffset offset => offset,
                    DateTime dateTime => new DateTimeOffset(dateTime),
                    string text => DateTimeOffset.Parse(text, culture),
                    _ => throw new InvalidCastException(),
                };
            case SqlDbType.Time:
                var ticks = value switch
                {
                    TimeSpan time => time.Ticks,
                    TimeOnly time => time.Ticks,
                    string text => TimeSpan.Parse(text, culture).Ticks,
                    _ => throw new InvalidCastException(),
                };
                return SqlValue.Time(TdsTime.FromTicks(ticks) ?? throw new OverflowException());
            case SqlDbType.Binary or SqlDbType.VarBinary or SqlDbType.Image or SqlDbType.Timestamp or SqlDbType.Udt:
                return value switch
                {
                    byte[] bytes => bytes,
                    Memory<byte> memory => memory.ToArray(),
                    ReadOnlyMemory<byte> memory => memory.ToArray(),
                    Guid guid => guid.ToByteArray(),
                    Stream stream => ReadAll(stream),
                    _ => throw new InvalidCastException(),
                };
            case SqlDbType.Variant:
                return Convert(value, FromValue(value));
            case Vector:
                return value switch
                {
                    TdsVector vector => SqlValue.Vector(vector),
                    float[] values => SqlValue.Vector(new TdsVector(VectorElementType.Float32, values)),
                    _ => throw new InvalidCastException(),
                };
            case SqlDbType.Xml:
                return SqlValue.Xml(ToText(value, culture));
            default:
                return ToText(value, culture);
        }
    }

    private static string ToText(object value, CultureInfo culture)
    {
        switch (value)
        {
            case string text:
                return text;
            case char[] characters:
                return new string(characters);
            case TextReader reader:
                return reader.ReadToEnd();
            case XmlReader reader:
                var xml = new StringBuilder();
                var settings = new XmlWriterSettings { OmitXmlDeclaration = true, ConformanceLevel = ConformanceLevel.Fragment };
                using (var writer = XmlWriter.Create(xml, settings))
                {
                    writer.WriteNode(reader, defattr: true);
                }

                return xml.ToString();
            case IConvertible or Guid or TimeSpan or DateTimeOffset or DateOnly or TimeOnly or TdsDecimal or TdsMoney:
                return System.Convert.ToString(value, culture) ?? "";
            default:
                throw new InvalidCastException();
        }
    }

    private static byte[] ReadAll(Stream stream)
    {
        using var copy = new MemoryStream();
        stream.CopyTo(copy);
        return copy.ToArray();
    }
}
