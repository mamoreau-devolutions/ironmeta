using System.Globalization;
using System.Runtime.CompilerServices;

namespace Devolutions.IronSql.Pdu;

/// <summary>The type of a <see cref="SqlValue"/>.</summary>
public enum SqlValueKind : byte
{
    Null,
    Bit,
    TinyInt,
    SmallInt,
    Int,
    BigInt,
    Real,
    Float,
    Money,
    SmallMoney,
    Decimal,
    Guid,
    String,
    Binary,
    Date,
    Time,
    DateTime2,
    DateTimeOffset,
    DateTime,
    SmallDateTime,

    /// <summary>An <c>xml</c> value, as text.</summary>
    Xml,
    Json,

    /// <summary>An instance of a CLR user-defined type, serialized.</summary>
    Udt,

    /// <summary>A <c>sql_variant</c>, which holds a value of another kind.</summary>
    Variant,
    Vector,
}

/// <summary>
/// A column, parameter or variant value. Only strings, binaries, vectors and variants are on the heap. Reading a value as
/// another kind than its own throws <see cref="InvalidCastException"/>.
/// </summary>
public readonly struct SqlValue : IEquatable<SqlValue>
{
    private readonly object? _object;
    private readonly ulong _low;
    private readonly ulong _high;
    private readonly short _offset;
    private readonly byte _precision;
    private readonly byte _scale;

    private SqlValue(
        SqlValueKind kind,
        ulong low = 0,
        ulong high = 0,
        object? obj = null,
        byte precision = 0,
        byte scale = 0,
        short offset = 0)
    {
        Kind = kind;
        _low = low;
        _high = high;
        _object = obj;
        _precision = precision;
        _scale = scale;
        _offset = offset;
    }

    public static SqlValue Null => default;

    public SqlValueKind Kind { get; }

    public bool IsNull => Kind == SqlValueKind.Null;

    /// <summary>The value a <c>sql_variant</c> holds, or this one.</summary>
    public SqlValue Unwrapped => Kind == SqlValueKind.Variant ? (SqlValue)_object! : this;

    public static SqlValue Bit(bool value) => new(SqlValueKind.Bit, value ? 1ul : 0);

    public static SqlValue TinyInt(byte value) => new(SqlValueKind.TinyInt, value);

    public static SqlValue SmallInt(short value) => new(SqlValueKind.SmallInt, (ulong)value);

    public static SqlValue Int(int value) => new(SqlValueKind.Int, (ulong)value);

    public static SqlValue BigInt(long value) => new(SqlValueKind.BigInt, (ulong)value);

    public static SqlValue Real(float value) => new(SqlValueKind.Real, BitConverter.SingleToUInt32Bits(value));

    public static SqlValue Float(double value) => new(SqlValueKind.Float, BitConverter.DoubleToUInt64Bits(value));

    public static SqlValue Money(TdsMoney value) => new(SqlValueKind.Money, (ulong)value.Value);

    public static SqlValue SmallMoney(TdsMoney value) => new(SqlValueKind.SmallMoney, (ulong)value.Value);

    public static SqlValue Decimal(TdsDecimal value) => new(
        SqlValueKind.Decimal,
        (ulong)(UInt128)value.Value,
        (ulong)((UInt128)value.Value >> 64),
        precision: value.Precision,
        scale: value.Scale);

    public static SqlValue Guid(Guid value)
    {
        var halves = Unsafe.BitCast<Guid, (ulong Low, ulong High)>(value);
        return new SqlValue(SqlValueKind.Guid, halves.Low, halves.High);
    }

    public static SqlValue String(string value) => new(SqlValueKind.String, obj: value);

    public static SqlValue Binary(byte[] value) => new(SqlValueKind.Binary, obj: value);

    public static SqlValue Date(TdsDate value) => new(SqlValueKind.Date, high: (ulong)value.Days);

    public static SqlValue Time(TdsTime value) => new(SqlValueKind.Time, (ulong)value.Increments, scale: value.Scale);

    public static SqlValue DateTime2(TdsDateTime2 value) => new(
        SqlValueKind.DateTime2,
        (ulong)value.Time.Increments,
        (ulong)value.Date.Days,
        scale: value.Time.Scale);

    public static SqlValue DateTimeOffset(TdsDateTimeOffset value) => new(
        SqlValueKind.DateTimeOffset,
        (ulong)value.Utc.Time.Increments,
        (ulong)value.Utc.Date.Days,
        scale: value.Utc.Time.Scale,
        offset: value.OffsetMinutes);

    public static SqlValue DateTime(TdsDateTime value) =>
        new(SqlValueKind.DateTime, value.Ticks, (ulong)(long)value.Days);

    public static SqlValue SmallDateTime(TdsSmallDateTime value) =>
        new(SqlValueKind.SmallDateTime, value.Minutes, value.Days);

    public static SqlValue Xml(string value) => new(SqlValueKind.Xml, obj: value);

    public static SqlValue Json(string value) => new(SqlValueKind.Json, obj: value);

    public static SqlValue Udt(byte[] value) => new(SqlValueKind.Udt, obj: value);

    /// <summary>A <c>sql_variant</c>; one that holds NULL is NULL.</summary>
    public static SqlValue Variant(SqlValue value) =>
        value.IsNull || value.Kind == SqlValueKind.Variant ? value : new SqlValue(SqlValueKind.Variant, obj: value);

    public static SqlValue Vector(TdsVector value) => new(SqlValueKind.Vector, obj: value);

    public static implicit operator SqlValue(bool value) => Bit(value);

    public static implicit operator SqlValue(byte value) => TinyInt(value);

    public static implicit operator SqlValue(short value) => SmallInt(value);

    public static implicit operator SqlValue(int value) => Int(value);

    public static implicit operator SqlValue(long value) => BigInt(value);

    public static implicit operator SqlValue(float value) => Real(value);

    public static implicit operator SqlValue(double value) => Float(value);

    public static implicit operator SqlValue(decimal value) => Decimal(TdsDecimal.FromDecimal(value));

    public static implicit operator SqlValue(Guid value) => Guid(value);

    public static implicit operator SqlValue(string? value) => value is null ? Null : String(value);

    public static implicit operator SqlValue(byte[]? value) => value is null ? Null : Binary(value);

    public static implicit operator SqlValue(DateTime value) => DateTime2(TdsDateTime2.FromDateTime(value));

    public static implicit operator SqlValue(DateTimeOffset value) =>
        DateTimeOffset(TdsDateTimeOffset.FromDateTimeOffset(value));

    public static implicit operator SqlValue(DateOnly value) => Date(TdsDate.FromDateOnly(value));

    public bool AsBit() => Expect(SqlValueKind.Bit)._low != 0;

    public byte AsTinyInt() => (byte)Expect(SqlValueKind.TinyInt)._low;

    public short AsSmallInt() => (short)Expect(SqlValueKind.SmallInt)._low;

    public int AsInt() => (int)Expect(SqlValueKind.Int)._low;

    public long AsBigInt() => (long)Expect(SqlValueKind.BigInt)._low;

    public float AsReal() => BitConverter.UInt32BitsToSingle((uint)Expect(SqlValueKind.Real)._low);

    public double AsFloat() => BitConverter.UInt64BitsToDouble(Expect(SqlValueKind.Float)._low);

    /// <summary>A <c>money</c> or <c>smallmoney</c>.</summary>
    public TdsMoney AsMoney() => Kind is SqlValueKind.Money or SqlValueKind.SmallMoney
        ? new TdsMoney((long)_low)
        : throw Mismatch(SqlValueKind.Money);

    public TdsDecimal AsDecimal()
    {
        Expect(SqlValueKind.Decimal);
        return new TdsDecimal((Int128)new UInt128(_high, _low), _precision, _scale);
    }

    public Guid AsGuid()
    {
        Expect(SqlValueKind.Guid);
        return Unsafe.BitCast<(ulong, ulong), Guid>((_low, _high));
    }

    /// <summary>The text of a string, <c>xml</c> or <c>json</c> value.</summary>
    public string AsString() =>
        Kind is SqlValueKind.String or SqlValueKind.Xml or SqlValueKind.Json
            ? (string)_object!
            : throw Mismatch(SqlValueKind.String);

    /// <summary>The bytes of a binary or user-defined value. Not a copy.</summary>
    public byte[] AsBinary() =>
        Kind is SqlValueKind.Binary or SqlValueKind.Udt ? (byte[])_object! : throw Mismatch(SqlValueKind.Binary);

    public TdsDate AsDate() => TdsDate.FromDays((long)Expect(SqlValueKind.Date)._high)!.Value;

    public TdsTime AsTime() => Expect(SqlValueKind.Time).TimePart;

    public TdsDateTime2 AsDateTime2() => Expect(SqlValueKind.DateTime2).DateTimePart;

    public TdsDateTimeOffset AsDateTimeOffset() =>
        new(Expect(SqlValueKind.DateTimeOffset).DateTimePart, _offset);

    public TdsDateTime AsDateTime() => new((int)Expect(SqlValueKind.DateTime)._high, (uint)_low);

    public TdsSmallDateTime AsSmallDateTime() => new((ushort)Expect(SqlValueKind.SmallDateTime)._high, (ushort)_low);

    public TdsVector AsVector() => (TdsVector)Expect(SqlValueKind.Vector)._object!;

    public bool Equals(SqlValue other)
    {
        if (Kind != other.Kind
            || _low != other._low
            || _high != other._high
            || _precision != other._precision
            || _scale != other._scale
            || _offset != other._offset)
        {
            return false;
        }

        return _object is byte[] bytes
            ? bytes.AsSpan().SequenceEqual((byte[])other._object!)
            : Equals(_object, other._object);
    }

    public override bool Equals(object? obj) => obj is SqlValue other && Equals(other);

    public override int GetHashCode() => HashCode.Combine(
        Kind,
        _low,
        _high,
        _object is byte[] bytes ? bytes.Length : _object?.GetHashCode() ?? 0);

    public static bool operator ==(SqlValue left, SqlValue right) => left.Equals(right);

    public static bool operator !=(SqlValue left, SqlValue right) => !left.Equals(right);

    /// <summary>The value as text, in the invariant culture; <c>NULL</c> for NULL.</summary>
    public override string ToString() => Kind switch
    {
        SqlValueKind.Null => "NULL",
        SqlValueKind.Bit or SqlValueKind.TinyInt or SqlValueKind.SmallInt or SqlValueKind.Int or SqlValueKind.BigInt =>
            ((long)_low).ToString(CultureInfo.InvariantCulture),
        SqlValueKind.Real => AsReal().ToString(CultureInfo.InvariantCulture),
        SqlValueKind.Float => AsFloat().ToString(CultureInfo.InvariantCulture),
        SqlValueKind.Money or SqlValueKind.SmallMoney => AsMoney().ToString(),
        SqlValueKind.Decimal => AsDecimal().ToString(),
        SqlValueKind.Guid => AsGuid().ToString("D").ToUpperInvariant(),
        SqlValueKind.String or SqlValueKind.Xml or SqlValueKind.Json => (string)_object!,
        SqlValueKind.Binary or SqlValueKind.Udt => "0x" + Convert.ToHexString((byte[])_object!),
        SqlValueKind.Date => AsDate().ToString(),
        SqlValueKind.Time => AsTime().ToString(),
        SqlValueKind.DateTime2 => AsDateTime2().ToString(),
        SqlValueKind.DateTimeOffset => AsDateTimeOffset().ToString(),
        SqlValueKind.DateTime => AsDateTime().ToString(),
        SqlValueKind.SmallDateTime => AsSmallDateTime().ToString(),
        _ => _object!.ToString()!,
    };

    private TdsTime TimePart => TdsTime.Create(_low, _scale)!.Value;

    private TdsDateTime2 DateTimePart => new(TdsDate.FromDays((long)_high)!.Value, TimePart);

    private SqlValue Expect(SqlValueKind kind) => Kind == kind ? this : throw Mismatch(kind);

    private InvalidCastException Mismatch(SqlValueKind kind) => new($"a {Kind} value was read as {kind}");
}
