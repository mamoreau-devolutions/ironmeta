using System.Globalization;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>How the length of a type's values is written.</summary>
public enum LengthKind : byte
{
    /// <summary>A fixed size: no length.</summary>
    Fixed,

    /// <summary>BYTELEN.</summary>
    Byte,

    /// <summary>USHORTLEN.</summary>
    UShort,

    /// <summary>LONGLEN.</summary>
    Long,

    /// <summary>Partially length-prefixed: the <c>max</c> types, XML, UDT and JSON.</summary>
    Plp,

    /// <summary>A length that follows from the scale: date and time types.</summary>
    Scaled,
}

/// <summary>The length part of a TYPE_INFO: its kind, and the size or largest length it announces.</summary>
public readonly record struct TypeLength(LengthKind Kind, uint Value = 0)
{
    public static readonly TypeLength Plp = new(LengthKind.Plp);
    public static readonly TypeLength Scaled = new(LengthKind.Scaled);

    public static TypeLength Fixed(int size) => new(LengthKind.Fixed, (uint)size);

    public static TypeLength Byte(byte max) => new(LengthKind.Byte, max);

    public static TypeLength UShort(ushort max) => new(LengthKind.UShort, max);

    public static TypeLength Long(uint max) => new(LengthKind.Long, max);
}

/// <summary><c>UDT_INFO</c> ([MS-TDS] 2.2.5.5.2). Only servers send the size and the assembly.</summary>
public sealed record UdtInfo(
    string DatabaseName,
    string SchemaName,
    string TypeName,
    ushort MaxByteSize = 0,
    string AssemblyQualifiedName = "");

/// <summary><c>XML_INFO</c> ([MS-TDS] 2.2.5.5.3).</summary>
public sealed record XmlSchema(string DatabaseName, string OwningSchema, string Collection);

/// <summary>TYPE_INFO ([MS-TDS] 2.2.5.6): a data type and its parameters.</summary>
public sealed record TypeInfo(DataType Type, TypeLength Length)
{
    private const string Name = "TYPE_INFO";

    public byte Precision { get; init; }

    /// <summary>The scale of a decimal or a time; the element type of a vector.</summary>
    public byte Scale { get; init; }

    public Collation? Collation { get; init; }

    public XmlSchema? XmlSchema { get; init; }

    public UdtInfo? Udt { get; init; }

    public bool IsPlp => Length.Kind == LengthKind.Plp;

    /// <summary>Reads the TYPE_INFO of a column or of a returned value.</summary>
    public static TypeInfo Decode(ref TdsReader reader) => Decode(ref reader, isParameter: false);

    /// <summary>
    /// Reads the TYPE_INFO of the parameter of an RPC, or of a column of a table in one: that of a UDT has names only
    /// ([MS-TDS] 2.2.5.5.2).
    /// </summary>
    public static TypeInfo DecodeParameter(ref TdsReader reader) => Decode(ref reader, isParameter: true);

    private static TypeInfo Decode(ref TdsReader reader, bool isParameter)
    {
        var type = (DataType)reader.ReadByte();
        if (type.FixedSize() is { } size)
        {
            return new TypeInfo(type, TypeLength.Fixed(size));
        }

        if (type.IsByteLength())
        {
            var info = new TypeInfo(type, TypeLength.Byte(reader.ReadByte()));
            if (type.IsDecimal())
            {
                info = info with { Precision = reader.ReadByte(), Scale = reader.ReadByte() };
                CheckDecimal(info.Precision, info.Scale);
            }

            return info;
        }

        if (type.IsUShortLength())
        {
            var length = reader.ReadUInt16();
            var isMax = length == 0xFFFF
                && (type is DataType.BigVarBinary or DataType.BigVarChar or DataType.NVarChar);
            var info = new TypeInfo(type, isMax ? TypeLength.Plp : TypeLength.UShort(length));
            if (type.HasCollation())
            {
                info = info with { Collation = Pdu.Collation.Decode(ref reader) };
            }

            return type == DataType.Vector ? info with { Scale = reader.ReadByte() } : info;
        }

        switch (type)
        {
            case DataType.DateN:
                return new TypeInfo(type, TypeLength.Scaled);
            case DataType.TimeN or DataType.DateTime2N or DataType.DateTimeOffsetN:
                var scale = reader.ReadByte();
                return scale <= 7
                    ? new TypeInfo(type, TypeLength.Scaled) { Scale = scale }
                    : throw new WireFormatException($"{Name}: the scale is greater than 7");
            case DataType.Text or DataType.NText or DataType.Image or DataType.SsVariant:
                var info = new TypeInfo(type, TypeLength.Long(reader.ReadUInt32()));
                return type.HasCollation() ? info with { Collation = Pdu.Collation.Decode(ref reader) } : info;
            case DataType.Json:
                return new TypeInfo(type, TypeLength.Plp);
            case DataType.Xml:
                return new TypeInfo(type, TypeLength.Plp)
                {
                    XmlSchema = reader.ReadByte() == 0
                        ? null
                        : new XmlSchema(reader.ReadBVarChar(), reader.ReadBVarChar(), reader.ReadUsVarChar()),
                };
            case DataType.Udt:
                var maxSize = isParameter ? (ushort)0 : reader.ReadUInt16();
                return new TypeInfo(type, TypeLength.Plp)
                {
                    Udt = new UdtInfo(
                        reader.ReadBVarChar(),
                        reader.ReadBVarChar(),
                        reader.ReadBVarChar(),
                        maxSize,
                        isParameter ? "" : reader.ReadUsVarChar()),
                };
            default:
                throw new WireFormatException($"{Name}: unsupported data type 0x{(byte)type:x2}");
        }
    }

    /// <summary>Writes the TYPE_INFO of a column or of a returned value.</summary>
    public void Encode(WireWriter writer) => Encode(writer, isParameter: false);

    /// <summary>Writes the TYPE_INFO of the parameter of an RPC, or of a column of a table in one.</summary>
    public void EncodeParameter(WireWriter writer) => Encode(writer, isParameter: true);

    private void Encode(WireWriter writer, bool isParameter)
    {
        writer.WriteByte((byte)Type);
        switch (Length.Kind)
        {
            case LengthKind.Fixed:
                break;
            case LengthKind.Scaled:
                if (Type != DataType.DateN)
                {
                    writer.WriteByte(Scale);
                }

                break;
            case LengthKind.Byte:
                writer.WriteByte((byte)Length.Value);
                if (Type.IsDecimal())
                {
                    writer.WriteByte(Precision);
                    writer.WriteByte(Scale);
                }

                break;
            case LengthKind.UShort:
                writer.WriteUInt16LittleEndian((ushort)Length.Value);
                EncodeCollation(writer);
                if (Type == DataType.Vector)
                {
                    writer.WriteByte(Scale);
                }

                break;
            case LengthKind.Long:
                writer.WriteUInt32LittleEndian(Length.Value);
                EncodeCollation(writer);
                break;
            case LengthKind.Plp:
                EncodePlp(writer, isParameter);
                break;
        }
    }

    /// <summary>
    /// The type of a T-SQL declaration such as <c>int</c>, <c>nvarchar(50)</c>, <c>varchar(max)</c> or
    /// <c>decimal(10, 2)</c>: the inverse of <see cref="SqlTypeName"/>. Character types get the default collation. Null for
    /// anything else.
    /// </summary>
    public static TypeInfo? FromSqlType(string declaration)
    {
        var text = declaration.Trim().ToLowerInvariant();
        string? arguments = null;
        var open = text.IndexOf('(', StringComparison.Ordinal);
        if (open >= 0)
        {
            if (!text.EndsWith(')'))
            {
                return null;
            }

            arguments = text[(open + 1)..^1].Trim();
            text = text[..open].Trim();
        }

        TypeInfo? Plain(DataType type, byte size) =>
            arguments is null ? new TypeInfo(type, TypeLength.Byte(size)) : null;

        TypeInfo? Timed(DataType type) => ParseNumbers(arguments) switch
        {
            [] => new TypeInfo(type, TypeLength.Scaled) { Scale = 7 },
            [<= 7 and var scale] => new TypeInfo(type, TypeLength.Scaled) { Scale = (byte)scale },
            _ => null,
        };

        TypeInfo? Sized(DataType type, uint max, uint unit, bool canBeMax)
        {
            TypeLength length;
            if (arguments == "max")
            {
                if (!canBeMax)
                {
                    return null;
                }

                length = TypeLength.Plp;
            }
            else
            {
                switch (ParseNumbers(arguments))
                {
                    case []:
                        length = TypeLength.UShort((ushort)unit);
                        break;
                    case [>= 1 and var size] when size <= max:
                        length = TypeLength.UShort((ushort)(size * unit));
                        break;
                    default:
                        return null;
                }
            }

            return new TypeInfo(type, length) { Collation = type.HasCollation() ? Pdu.Collation.Default : null };
        }

        TypeInfo? Exact(DataType type)
        {
            var (precision, scale) = ParseNumbers(arguments) switch
            {
                [] => (18u, 0u),
                [var p] => (p, 0u),
                [var p, var s] => (p, s),
                _ => (0u, 0u),
            };
            return precision is >= 1 and <= TdsDecimal.MaxPrecision && scale <= precision
                ? new TypeInfo(type, TypeLength.Byte((byte)(1 + TdsDecimal.MagnitudeSize((byte)precision))))
                {
                    Precision = (byte)precision,
                    Scale = (byte)scale,
                }
                : null;
        }

        return text switch
        {
            "bit" => Plain(DataType.BitN, 1),
            "tinyint" => Plain(DataType.IntN, 1),
            "smallint" => Plain(DataType.IntN, 2),
            "int" => Plain(DataType.IntN, 4),
            "bigint" => Plain(DataType.IntN, 8),
            "real" => Plain(DataType.FltN, 4),
            "float" => Plain(DataType.FltN, 8),
            "smallmoney" => Plain(DataType.MoneyN, 4),
            "money" => Plain(DataType.MoneyN, 8),
            "uniqueidentifier" => Plain(DataType.Guid, 16),
            "smalldatetime" => Plain(DataType.DateTimN, 4),
            "datetime" => Plain(DataType.DateTimN, 8),
            "date" => arguments is null ? new TypeInfo(DataType.DateN, TypeLength.Scaled) : null,
            "time" => Timed(DataType.TimeN),
            "datetime2" => Timed(DataType.DateTime2N),
            "datetimeoffset" => Timed(DataType.DateTimeOffsetN),
            "decimal" => Exact(DataType.DecimalN),
            "numeric" => Exact(DataType.NumericN),
            "char" => Sized(DataType.BigChar, 8000, 1, canBeMax: false),
            "varchar" => Sized(DataType.BigVarChar, 8000, 1, canBeMax: true),
            "nchar" => Sized(DataType.NChar, 4000, 2, canBeMax: false),
            "nvarchar" => Sized(DataType.NVarChar, 4000, 2, canBeMax: true),
            "binary" => Sized(DataType.BigBinary, 8000, 1, canBeMax: false),
            "varbinary" => Sized(DataType.BigVarBinary, 8000, 1, canBeMax: true),
            "xml" => arguments is null ? new TypeInfo(DataType.Xml, TypeLength.Plp) : null,
            _ => null,
        };
    }

    /// <summary>The T-SQL declaration of the type, such as <c>nvarchar(50)</c> or <c>decimal(18,2)</c>.</summary>
    public string SqlTypeName()
    {
        var isSmall = Length is { Kind: LengthKind.Byte, Value: 4 };
        return Type switch
        {
            DataType.Int1 => "tinyint",
            DataType.Bit or DataType.BitN => "bit",
            DataType.Int2 => "smallint",
            DataType.Int4 => "int",
            DataType.Int8 => "bigint",
            DataType.IntN => Length.Value switch
            {
                1 => "tinyint",
                2 => "smallint",
                8 => "bigint",
                _ => "int",
            },
            DataType.DateTim4 => "smalldatetime",
            DataType.DateTime => "datetime",
            DataType.DateTimN => isSmall ? "smalldatetime" : "datetime",
            DataType.Flt4 => "real",
            DataType.Flt8 => "float",
            DataType.FltN => isSmall ? "real" : "float",
            DataType.Money => "money",
            DataType.Money4 => "smallmoney",
            DataType.MoneyN => isSmall ? "smallmoney" : "money",
            DataType.Guid => "uniqueidentifier",
            DataType.Decimal or DataType.DecimalN => $"decimal({Precision},{Scale})",
            DataType.Numeric or DataType.NumericN => $"numeric({Precision},{Scale})",
            DataType.DateN => "date",
            DataType.TimeN => $"time({Scale})",
            DataType.DateTime2N => $"datetime2({Scale})",
            DataType.DateTimeOffsetN => $"datetimeoffset({Scale})",
            DataType.Char or DataType.BigChar => Sized("char", 1),
            DataType.VarChar or DataType.BigVarChar => Sized("varchar", 1),
            DataType.Binary or DataType.BigBinary => Sized("binary", 1),
            DataType.VarBinary or DataType.BigVarBinary => Sized("varbinary", 1),
            DataType.NChar => Sized("nchar", 2),
            DataType.NVarChar => Sized("nvarchar", 2),
            DataType.Text => "text",
            DataType.NText => "ntext",
            DataType.Image => "image",
            DataType.Xml => "xml",
            DataType.Json => "json",
            DataType.Udt => Udt?.TypeName ?? "varbinary(max)",
            DataType.Vector when Length.Value < 8 => "vector",
            DataType.Vector when Scale == (byte)VectorElementType.Float16 =>
                $"vector({(Length.Value - 8) / 2}, float16)",
            DataType.Vector => $"vector({(Length.Value - 8) / 4})",
            DataType.Tvp => "table",
            _ => "sql_variant",
        };
    }

    /// <summary>Checks the precision (1 to 38) and scale (at most the precision) of a decimal ([MS-TDS] 2.2.5.5.1.5).</summary>
    internal static void CheckDecimal(byte precision, byte scale)
    {
        if (precision is < 1 or > TdsDecimal.MaxPrecision || scale > precision)
        {
            throw new WireFormatException($"{Name}: invalid decimal({precision}, {scale})");
        }
    }

    private static uint[]? ParseNumbers(string? arguments)
    {
        if (arguments is null)
        {
            return [];
        }

        var parts = arguments.Split(',');
        var numbers = new uint[parts.Length];
        for (var i = 0; i < parts.Length; i++)
        {
            if (!uint.TryParse(parts[i].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i]))
            {
                return null;
            }
        }

        return numbers;
    }

    private string Sized(string name, uint unit) =>
        IsPlp ? $"{name}(max)" : $"{name}({Math.Max(1, Length.Value / unit)})";

    private void EncodeCollation(WireWriter writer)
    {
        if (Type.HasCollation())
        {
            (Collation ?? Pdu.Collation.Default).Encode(writer);
        }
    }

    private void EncodePlp(WireWriter writer, bool isParameter)
    {
        switch (Type)
        {
            case DataType.Json:
                break;
            case DataType.Xml when XmlSchema is { } schema:
                writer.WriteByte(1);
                writer.WriteBVarChar(schema.DatabaseName, Name);
                writer.WriteBVarChar(schema.OwningSchema, Name);
                writer.WriteUsVarChar(schema.Collection, Name);
                break;
            case DataType.Xml:
                writer.WriteByte(0);
                break;
            case DataType.Udt:
                var udt = Udt ?? throw EncodeException.Field(Name, "UDT_INFO", "missing");
                if (!isParameter)
                {
                    writer.WriteUInt16LittleEndian(udt.MaxByteSize);
                }

                writer.WriteBVarChar(udt.DatabaseName, Name);
                writer.WriteBVarChar(udt.SchemaName, Name);
                writer.WriteBVarChar(udt.TypeName, Name);
                if (!isParameter)
                {
                    writer.WriteUsVarChar(udt.AssemblyQualifiedName, Name);
                }

                break;
            default:
                writer.WriteUInt16LittleEndian(0xFFFF);
                EncodeCollation(writer);
                break;
        }
    }
}
