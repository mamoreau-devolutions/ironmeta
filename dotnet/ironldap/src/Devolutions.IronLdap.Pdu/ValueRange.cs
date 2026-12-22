using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// A range of attribute values, both ends included; <see cref="High"/> is null for <c>*</c>, the end of the values.
/// Active Directory returns at most <c>MaxValRange</c> values of an attribute per entry (1500 by default), as
/// <c>member;range=0-1499</c>, and the client asks for the next ones with <c>member;range=1500-*</c> (MS-ADTS
/// 3.1.1.3.1.3.3).
/// </summary>
public readonly record struct ValueRange(uint Low, uint? High)
{
    /// <summary>From <paramref name="low"/> to the end.</summary>
    public static ValueRange From(uint low) => new(low, null);

    /// <summary><paramref name="count"/> values (at least 1) from <paramref name="low"/>.</summary>
    public static ValueRange Sized(uint low, uint count) =>
        new(low, (uint)Math.Min((ulong)low + (count == 0 ? 0 : count - 1), uint.MaxValue));

    /// <summary>Whether the range goes to the last value.</summary>
    public bool IsLast => High is null;

    /// <summary>
    /// The attribute description that asks for this range of <paramref name="attribute"/>: <c>member;range=0-1499</c>.
    /// </summary>
    public string Describe(string attribute) => $"{attribute};range={this}";

    /// <summary>
    /// Splits an attribute description into its name (with its other options) and its range option, if it has one:
    /// <c>member;range=0-1499</c> gives <c>member</c> and <c>0-1499</c>.
    /// </summary>
    public static bool TryParseDescription(
        string description,
        [NotNullWhen(true)] out string? name,
        out ValueRange range)
    {
        const string Option = "range=";
        name = null;
        range = default;
        ValueRange? found = null;
        var others = new List<string>();
        foreach (var part in description.Split(';'))
        {
            if (others.Count > 0 && found is null && part.StartsWith(Option, StringComparison.OrdinalIgnoreCase))
            {
                if (Parse(part.AsSpan(Option.Length)) is not { } parsed)
                {
                    return false;
                }

                found = parsed;
            }
            else
            {
                others.Add(part);
            }
        }

        if (found is not { } value)
        {
            return false;
        }

        name = string.Join(';', others);
        range = value;
        return true;
    }

    public override string ToString() =>
        High is { } high
            ? string.Create(CultureInfo.InvariantCulture, $"{Low}-{high}")
            : string.Create(CultureInfo.InvariantCulture, $"{Low}-*");

    private static ValueRange? Parse(ReadOnlySpan<char> text)
    {
        var dash = text.IndexOf('-');
        if (dash < 0 || !Digits.TryParse(text[..dash], uint.MaxValue, out var low))
        {
            return null;
        }

        if (text[(dash + 1)..] is "*")
        {
            return From(low);
        }

        return Digits.TryParse(text[(dash + 1)..], uint.MaxValue, out var high)
            ? new ValueRange(low, high)
            : null;
    }
}
