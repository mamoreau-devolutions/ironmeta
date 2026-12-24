using System.Collections;
using System.Globalization;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

/// <summary>.NET values as those of WMI, with the type that the class declares.</summary>
internal static class WmiArgument
{
    private const string DateFormat = "yyyyMMddHHmmss.ffffff";

    /// <summary>
    /// The value of a property or parameter; null for none. See <see cref="WmiClient.InvokeRowAsync"/> for what converts.
    /// </summary>
    /// <param name="name">The property or parameter.</param>
    /// <param name="value">The value.</param>
    /// <param name="type">Its declared type.</param>
    /// <param name="isEmbedded">Whether it is an embedded instance, or an array of them, which some definitions have as a string.</param>
    /// <exception cref="ArgumentException">It is of another type.</exception>
    public static CimValue? Convert(string name, object? value, CimType type, bool isEmbedded = false)
    {
        if (value is null or CimValue.Null)
        {
            return null;
        }

        return From(value, type) is { } cim && (cim.TryConform(type, out var conformed) || (isEmbedded && IsObject(cim)))
            ? conformed
            : throw new ArgumentException($"{name}: a {value.GetType().Name} is not a value of the type {type}", name);
    }

    /// <summary>Whether it is an embedded object, or an array of them.</summary>
    private static bool IsObject(CimValue value) =>
        value is CimValue.Object || (value is CimValue.Array { Items: var items } && items.All(i => i is CimValue.Object));

    /// <summary>The value, of the type or of one that converts to it.</summary>
    private static CimValue? From(object? value, CimType type)
    {
        switch (value)
        {
            case null:
                return CimValue.Null.Instance;
            case CimValue cim:
                return cim;
            case string text:
                return new CimValue.String(text);
            case WmiRow { Path: { } path } when type.Base == CimBaseType.Reference:
                return new CimValue.Reference(path);
            case IEnumerable items when type.IsArray:
                var values = new List<CimValue>();
                foreach (var item in items)
                {
                    if (From(item, CimType.Scalar(type.Base)) is not { } converted)
                    {
                        return null;
                    }

                    values.Add(converted);
                }

                return new CimValue.Array(values) { ElementType = type.Base };
            case bool flag:
                return new CimValue.Boolean(flag);
            case char c when type.Base == CimBaseType.Char16:
                return new CimValue.Char16(c);
            case DateTimeOffset date:
                return new CimValue.DateTime(Date(date));
            case DateTime date:
                return new CimValue.DateTime(Date(date));
            case TimeSpan interval when interval >= TimeSpan.Zero:
                return new CimValue.DateTime(string.Create(
                    CultureInfo.InvariantCulture, $"{interval:ddddddddhhmmss\\.ffffff}:000"));
            case Enum e:
                return From(System.Convert.ChangeType(e, e.GetTypeCode(), CultureInfo.InvariantCulture), type);
            case sbyte or byte or short or ushort or int or uint or long or ulong or float or double or decimal:
                return Number((IConvertible)value, type.Base);
            default:
                return null;
        }
    }

    private static CimValue? Number(IConvertible number, CimBaseType type)
    {
        var culture = CultureInfo.InvariantCulture;
        switch (type)
        {
            case CimBaseType.Real32:
                return new CimValue.Real32(number.ToSingle(culture));
            case CimBaseType.Real64:
                return new CimValue.Real64(number.ToDouble(culture));
            default:
                return number switch
                {
                    ulong n => new CimValue.Uint64(n),
                    float or double or decimal => null,
                    _ => new CimValue.Sint64(number.ToInt64(culture)),
                };
        }
    }

    /// <summary>The offset is in minutes; WMI has no part of one.</summary>
    private static string Date(DateTimeOffset date)
    {
        var minutes = (int)date.Offset.TotalMinutes;
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{date.ToString(DateFormat, CultureInfo.InvariantCulture)}{(minutes < 0 ? '-' : '+')}{Math.Abs(minutes):000}");
    }
}
