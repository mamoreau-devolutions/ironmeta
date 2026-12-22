namespace Devolutions.IronSql.Pdu;

/// <summary>Conversions of SQL values to .NET types.</summary>
public static class SqlConvert
{
    /// <summary>
    /// Reads a value as <typeparamref name="T"/>: the .NET type of its SQL type, a wider number, an integer type the value
    /// fits in, one of this assembly's exact types, or <see cref="SqlValue"/>. NULL is the null of nullable types.
    /// </summary>
    /// <exception cref="InvalidCastException">The value is NULL and the type is not nullable, or of another type.</exception>
    /// <exception cref="OverflowException">The number does not fit.</exception>
    public static T To<T>(SqlValue value)
    {
        if (typeof(T) == typeof(SqlValue))
        {
            return (T)(object)value;
        }

        value = value.Unwrapped;
        if (value.IsNull)
        {
            return default(T) is null
                ? default!
                : throw new InvalidCastException($"cannot read NULL as {typeof(T).Name}");
        }

        return (T)Convert(value, Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T));
    }

    private static object Convert(SqlValue value, Type type)
    {
        if (type == typeof(string))
        {
            return value.AsString();
        }

        if (type == typeof(byte[]))
        {
            return value.AsBinary();
        }

        if (type == typeof(bool))
        {
            return value.Kind == SqlValueKind.Bit ? value.AsBit() : ToInteger(value, type) != 0;
        }

        checked
        {
            if (type == typeof(int))
            {
                return (int)ToInteger(value, type);
            }

            if (type == typeof(long))
            {
                return (long)ToInteger(value, type);
            }

            if (type == typeof(short))
            {
                return (short)ToInteger(value, type);
            }

            if (type == typeof(byte))
            {
                return (byte)ToInteger(value, type);
            }

            if (type == typeof(ushort))
            {
                return (ushort)ToInteger(value, type);
            }

            if (type == typeof(uint))
            {
                return (uint)ToInteger(value, type);
            }

            if (type == typeof(ulong))
            {
                return (ulong)ToInteger(value, type);
            }

            if (type == typeof(Int128))
            {
                return ToInteger(value, type);
            }
        }

        if (type == typeof(decimal))
        {
            return ToTdsDecimal(value, type).ToDecimal()
                ?? throw new OverflowException("the value has too many digits for a System.Decimal");
        }

        if (type == typeof(TdsDecimal))
        {
            return ToTdsDecimal(value, type);
        }

        if (type == typeof(double))
        {
            return value.Kind switch
            {
                SqlValueKind.Real => value.AsReal(),
                SqlValueKind.Float => value.AsFloat(),
                _ => ToTdsDecimal(value, type).ToDouble(),
            };
        }

        if (type == typeof(float))
        {
            return value.AsReal();
        }

        if (type == typeof(Guid))
        {
            return value.AsGuid();
        }

        if (type == typeof(DateTime))
        {
            return value.Kind == SqlValueKind.Date
                ? value.AsDate().ToDateOnly().ToDateTime(TimeOnly.MinValue)
                : ToDateTime2(value, type).ToDateTime();
        }

        if (type == typeof(DateTimeOffset))
        {
            var offset = value.AsDateTimeOffset();
            return new DateTimeOffset(offset.Utc.ToDateTime(), TimeSpan.Zero)
                .ToOffset(TimeSpan.FromMinutes(offset.OffsetMinutes));
        }

        if (type == typeof(DateOnly))
        {
            return value.AsDate().ToDateOnly();
        }

        if (type == typeof(TimeSpan))
        {
            return new TimeSpan(value.AsTime().Ticks);
        }

        if (type == typeof(TimeOnly))
        {
            return new TimeOnly(value.AsTime().Ticks);
        }

        if (type == typeof(TdsMoney))
        {
            return value.AsMoney();
        }

        if (type == typeof(TdsDate))
        {
            return value.AsDate();
        }

        if (type == typeof(TdsTime))
        {
            return value.AsTime();
        }

        if (type == typeof(TdsDateTime2))
        {
            return ToDateTime2(value, type);
        }

        if (type == typeof(TdsDateTimeOffset))
        {
            return value.AsDateTimeOffset();
        }

        if (type == typeof(TdsDateTime))
        {
            return value.AsDateTime();
        }

        if (type == typeof(TdsSmallDateTime))
        {
            return value.AsSmallDateTime();
        }

        if (type == typeof(TdsVector))
        {
            return value.AsVector();
        }

        return type == typeof(float[]) ? value.AsVector().Values : throw Mismatch(value, type);
    }

    private static Int128 ToInteger(SqlValue value, Type type) => value.Kind switch
    {
        SqlValueKind.TinyInt => value.AsTinyInt(),
        SqlValueKind.SmallInt => value.AsSmallInt(),
        SqlValueKind.Int => value.AsInt(),
        SqlValueKind.BigInt => value.AsBigInt(),
        SqlValueKind.Decimal when value.AsDecimal() is { Scale: 0, Value: var number } => number,
        _ => throw Mismatch(value, type),
    };

    private static TdsDecimal ToTdsDecimal(SqlValue value, Type type) => value.Kind switch
    {
        SqlValueKind.Decimal => value.AsDecimal(),
        SqlValueKind.Money or SqlValueKind.SmallMoney => value.AsMoney().ToTdsDecimal(),
        _ => TdsDecimal.Create(ToInteger(value, type), 0),
    };

    private static TdsDateTime2 ToDateTime2(SqlValue value, Type type) => value.Kind switch
    {
        SqlValueKind.DateTime2 => value.AsDateTime2(),
        SqlValueKind.DateTime => value.AsDateTime().ToDateTime2(),
        SqlValueKind.SmallDateTime => value.AsSmallDateTime().ToDateTime2(),
        _ => throw Mismatch(value, type),
    };

    private static InvalidCastException Mismatch(SqlValue value, Type type) =>
        new($"cannot read a {value.Kind} value as {type.Name}");
}
