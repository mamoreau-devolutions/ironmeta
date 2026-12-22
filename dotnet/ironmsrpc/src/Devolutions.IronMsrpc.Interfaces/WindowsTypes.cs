using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces;

/// <summary>Types that several interfaces share.</summary>
internal static class WindowsTypes
{
    /// <summary>
    /// A <c>FILETIME</c> or <c>LARGE_INTEGER</c> as a 64-bit integer: a UTC time, or null for 0 and what is no date ("never").
    /// </summary>
    public static readonly NdrType<DateTime?> FileTime = Map(I64, FromTime, ToFileTime);

    /// <summary><c>ULONG_PTR</c> and <c>SIZE_T</c>: 32 bits in NDR, 64 in NDR64.</summary>
    public static readonly NdrType<ulong> UIntPtr = new PointerSizedType();

    public static DateTime? ToFileTime(long value) =>
        value > 0 && value <= DateTime.MaxValue.ToFileTimeUtc() ? DateTime.FromFileTimeUtc(value) : null;

    /// <summary>The text of a fixed buffer, up to its first NUL.</summary>
    public static string Text(ReadOnlySpan<ushort> units)
    {
        var end = units.IndexOf((ushort)0);
        return new string(System.Runtime.InteropServices.MemoryMarshal.Cast<ushort, char>(end < 0 ? units : units[..end]));
    }

    /// <summary>A fixed buffer of <paramref name="length"/> units that holds a text and its NUL.</summary>
    public static ushort[] Units(string text, int length)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(text.Length, length);
        var units = new ushort[length];
        System.Runtime.InteropServices.MemoryMarshal.Cast<char, ushort>(text).CopyTo(units);
        return units;
    }

    private static long FromTime(DateTime? value) => value?.ToFileTimeUtc() ?? 0;

    private sealed class PointerSizedType : NdrType<ulong>
    {
        public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

        public override void EncodeInline(NdrEncoder encoder, ulong value)
        {
            if (encoder.IsNdr64)
            {
                encoder.WriteUInt64(value);
            }
            else
            {
                encoder.WriteUInt32(checked((uint)value));
            }
        }

        public override ulong DecodeInline(NdrDecoder decoder) =>
            decoder.IsNdr64 ? decoder.ReadUInt64() : decoder.ReadUInt32();
    }
}
