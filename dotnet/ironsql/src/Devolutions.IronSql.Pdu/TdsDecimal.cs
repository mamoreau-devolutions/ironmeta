using System.Globalization;

namespace Devolutions.IronSql.Pdu;

/// <summary>An exact numeric, <c>decimal(p, s)</c>: <paramref name="Value"/> divided by 10^<paramref name="Scale"/>.</summary>
public readonly record struct TdsDecimal(Int128 Value, byte Precision, byte Scale)
{
    public const byte MaxPrecision = 38;

    private static readonly UInt128[] Powers = CreatePowers();

    /// <summary>With the smallest precision that holds <paramref name="value"/>.</summary>
    public static TdsDecimal Create(Int128 value, byte scale)
    {
        var magnitude = Magnitude(value);
        byte digits = 1;
        while (digits < MaxPrecision && magnitude >= Powers[digits])
        {
            digits++;
        }

        return new TdsDecimal(value, Math.Clamp(Math.Max(digits, scale), (byte)1, MaxPrecision), scale);
    }

    /// <summary>The size of the magnitude on the wire for a precision.</summary>
    public static int MagnitudeSize(byte precision) => precision switch
    {
        <= 9 => 4,
        <= 19 => 8,
        <= 28 => 12,
        _ => 16,
    };

    public static TdsDecimal FromDecimal(decimal value)
    {
        Span<int> bits = stackalloc int[4];
        decimal.GetBits(value, bits);
        var magnitude = new UInt128((uint)bits[2], ((ulong)(uint)bits[1] << 32) | (uint)bits[0]);
        var scale = (byte)(bits[3] >> 16);
        return Create(bits[3] < 0 ? -(Int128)magnitude : (Int128)magnitude, scale);
    }

    /// <summary>Null when the value does not fit in 96 bits, or its scale is above 28.</summary>
    public decimal? ToDecimal()
    {
        var magnitude = Magnitude(Value);
        var scale = Scale;

        // Trailing zeros may make the difference: decimal(38, 30) holds small values too.
        while (scale > 0 && (scale > 28 || magnitude >> 96 != UInt128.Zero) && magnitude % 10 == UInt128.Zero)
        {
            magnitude /= 10;
            scale--;
        }

        return scale <= 28 && magnitude >> 96 == UInt128.Zero
            ? new decimal(
                (int)(uint)magnitude,
                (int)(uint)(magnitude >> 32),
                (int)(uint)(magnitude >> 64),
                Value < Int128.Zero,
                scale)
            : null;
    }

    public double ToDouble() => (double)Value / Math.Pow(10, Scale);

    /// <summary>Whether the value, at its scale, has at most <paramref name="precision"/> digits.</summary>
    public bool Fits(byte precision) => Magnitude(Value) < Powers[Math.Min(precision, MaxPrecision)];

    /// <summary>Changes the scale, truncating the digits it cannot hold. Null when the value becomes too large.</summary>
    public TdsDecimal? Rescale(byte scale)
    {
        Int128 value;
        if (scale < Scale)
        {
            // Beyond 38 digits, nothing is left of any value.
            value = Scale - scale <= MaxPrecision ? Value / (Int128)Powers[Scale - scale] : Int128.Zero;
        }
        else if (Value == Int128.Zero || scale == Scale)
        {
            value = Value;
        }
        else if (scale - Scale > MaxPrecision
            || Magnitude(Value) > (UInt128)Int128.MaxValue / Powers[scale - Scale])
        {
            return null;
        }
        else
        {
            value = Value * (Int128)Powers[scale - Scale];
        }

        return new TdsDecimal(value, Math.Max(Precision, scale), scale);
    }

    /// <summary>Changes the scale to a smaller one, rounding halves away from zero.</summary>
    public TdsDecimal Round(byte scale)
    {
        if (scale >= Scale)
        {
            return this;
        }

        var value = Int128.Zero;
        if (Scale - scale <= MaxPrecision)
        {
            var unit = Powers[Scale - scale];
            var (whole, rest) = UInt128.DivRem(Magnitude(Value), unit);
            var rounded = (Int128)(rest >= unit - rest ? whole + 1 : whole);
            value = Value < 0 ? -rounded : rounded;
        }

        return new TdsDecimal(value, Math.Max(Precision, scale), scale);
    }

    /// <summary>Reads digits with an optional sign and decimal point; no exponent.</summary>
    public static bool TryParse(ReadOnlySpan<char> text, out TdsDecimal result)
    {
        result = default;
        text = text.Trim();
        var negative = text.StartsWith("-");
        if (negative || text.StartsWith("+"))
        {
            text = text[1..];
        }

        var point = text.IndexOf('.');
        var scale = point < 0 ? 0 : text.Length - point - 1;
        if (text.Length - (point < 0 ? 0 : 1) == 0 || scale > MaxPrecision)
        {
            return false;
        }

        var magnitude = UInt128.Zero;
        for (var i = 0; i < text.Length; i++)
        {
            if (i == point)
            {
                continue;
            }

            if (!char.IsAsciiDigit(text[i]))
            {
                return false;
            }

            magnitude = (magnitude * 10) + (uint)(text[i] - '0');
            if (magnitude >= Powers[MaxPrecision])
            {
                return false;
            }
        }

        result = Create(negative ? -(Int128)magnitude : (Int128)magnitude, (byte)scale);
        return true;
    }

    public override string ToString()
    {
        var digits = Magnitude(Value).ToString(CultureInfo.InvariantCulture);
        if (Scale > 0)
        {
            digits = digits.PadLeft(Scale + 1, '0');
            digits = $"{digits[..^Scale]}.{digits[^Scale..]}";
        }

        return Value < Int128.Zero ? "-" + digits : digits;
    }

    internal static UInt128 Magnitude(Int128 value) => value < Int128.Zero ? (UInt128)(-value) : (UInt128)value;

    private static UInt128[] CreatePowers()
    {
        var powers = new UInt128[MaxPrecision + 1];
        powers[0] = UInt128.One;
        for (var i = 1; i < powers.Length; i++)
        {
            powers[i] = powers[i - 1] * 10;
        }

        return powers;
    }
}

/// <summary>A <c>money</c> or <c>smallmoney</c> value, in ten-thousandths.</summary>
public readonly record struct TdsMoney(long Value)
{
    public TdsDecimal ToTdsDecimal() => new(Value, 19, 4);

    /// <summary>With the four decimals of the type.</summary>
    public decimal ToDecimal()
    {
        var magnitude = Value < 0 ? 0UL - (ulong)Value : (ulong)Value;
        return new decimal((int)magnitude, (int)(magnitude >> 32), 0, Value < 0, 4);
    }

    public override string ToString() => ToTdsDecimal().ToString();
}

/// <summary>The type of the elements of a <c>vector</c> ([MS-TDS] 2.2.5.5.7.4).</summary>
public enum VectorElementType : byte
{
    Float32 = 0,
    Float16 = 1,
}

/// <summary>A <c>vector</c> value.</summary>
public sealed class TdsVector(VectorElementType elementType, float[] values) : IEquatable<TdsVector>
{
    public VectorElementType ElementType { get; } = elementType;

    public float[] Values { get; } = values;

    /// <summary>The size of an element on the wire.</summary>
    public int ElementSize => ElementType == VectorElementType.Float16 ? 2 : 4;

    public bool Equals(TdsVector? other) =>
        other is not null && ElementType == other.ElementType && Values.AsSpan().SequenceEqual(other.Values);

    public override bool Equals(object? obj) => Equals(obj as TdsVector);

    public override int GetHashCode() => HashCode.Combine(ElementType, Values.Length);

    public override string ToString() =>
        $"[{string.Join(',', Values.Select(value => value.ToString(CultureInfo.InvariantCulture)))}]";
}
