using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary>What the messages of the terminal services share.</summary>
internal static class TerminalServicesTypes
{
    /// <summary>
    /// Whether an HRESULT is a failure. Other values than 0 are successes too: <c>RpcLogoff</c> answers 0x10000000,
    /// and <c>RpcConnect</c> 1.
    /// </summary>
    public static bool IsFailure(uint status) => (int)status < 0;

    /// <summary>Throws for an HRESULT that is a failure.</summary>
    public static void ThrowIfFailed(string operation, uint status)
    {
        if (IsFailure(status))
        {
            throw new RpcException(RpcError.Status, $"{operation} failed with status 0x{status:X8}", status);
        }
    }

    /// <summary>
    /// Characters followed by their count, which includes the NUL (<c>[size_is(n)] PWCHAR, [range] DWORD n</c>).
    /// </summary>
    public static NdrType<string> CountedText(uint maximum) =>
        Map(Counted(Conformant(U16), a => a.Length, maximum), WithNul, units => WindowsTypes.Text(units));

    /// <summary>As <see cref="CountedText"/>, behind a unique pointer. No text has the count 0.</summary>
    public static NdrType<string?> OptionalCountedText(uint maximum) =>
        Map<string?, ushort[]?>(
            Counted(Unique(Conformant(U16)), a => a?.Length, maximum),
            text => text is null ? null : WithNul(text),
            units => units is null ? null : WindowsTypes.Text(units));

    /// <summary>Bytes behind a unique pointer, followed by their count.</summary>
    public static NdrType<byte[]?> CountedBytes(uint maximum = uint.MaxValue) =>
        Counted(Unique(ConformantBytes), a => a?.Length, maximum);

    /// <summary>
    /// The structures of <c>[out, size_is(,*n)] T** items, [out] ULONG* n</c>, followed by their count.
    /// </summary>
    public static NdrType<T[]?> CountedArray<T>(NdrType<T> element, uint maximum = uint.MaxValue) =>
        Counted(Unique(Conformant(element)), a => a?.Length, maximum);

    /// <summary>
    /// An array parameter and the parameter next to it that holds its count, as one value. A count other than that of
    /// the array is an error, so that nobody has to choose which one to believe. A null pointer goes with any count.
    /// </summary>
    public static NdrType<T> Counted<T>(
        NdrType<T> array, Func<T, long?> length, uint maximum, bool countFirst = false) =>
        new CountedType<T>(array, length, maximum, countFirst);

    /// <summary>
    /// <c>[string, max_is(n)]</c>: the maximum count is a constant, <paramref name="maximumCount"/> (n + 1), and not
    /// that of the characters.
    /// </summary>
    public static NdrType<string> BoundedText(int maximumCount) =>
        Map(
            ConformantVarying(U16),
            text => new ConformantVaryingArray<ushort>(WithNul(text), maximumCount),
            (ConformantVaryingArray<ushort> units) => WindowsTypes.Text(units.Items));

    /// <summary>
    /// A fixed buffer of <paramref name="length"/> characters. A text that fills it has no NUL: it is read, and not
    /// written.
    /// </summary>
    public static NdrType<string> FixedText(int length) => new FixedTextType(length);

    public static ushort[] WithNul(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return WindowsTypes.Units(text, text.Length + 1);
    }

    /// <summary>
    /// Refuses to send a password on a connection that does not encrypt it, or one that a NUL would cut short.
    /// </summary>
    public static void CheckPassword(RpcClient rpc, string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (password.Contains('\0'))
        {
            throw new ArgumentException("the password has a NUL");
        }

        if (password.Length > 0 && rpc.AuthLevel != Pdu.AuthLevel.PacketPrivacy)
        {
            throw new InvalidOperationException(
                $"a password is only sent with {Pdu.AuthLevel.PacketPrivacy}, not {rpc.AuthLevel}");
        }
    }

    /// <summary>The milliseconds of a timeout, rounded up; <see cref="uint.MaxValue"/> for an infinite one.</summary>
    public static uint ToMilliseconds(TimeSpan timeout)
    {
        if (timeout == Timeout.InfiniteTimeSpan)
        {
            return uint.MaxValue;
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(timeout, TimeSpan.Zero);
        return checked((uint)Math.Ceiling(timeout.TotalMilliseconds));
    }

    /// <summary>Not a map, which encodes what it read once more, while a text without a NUL is not one to write.</summary>
    private sealed class FixedTextType(int length) : NdrType<string>
    {
        private readonly NdrType<ushort[]> _units = Fixed(U16, length);

        public override int Alignment(NdrSyntax syntax) => _units.Alignment(syntax);

        public override void EncodeInline(NdrEncoder encoder, string value) =>
            _units.EncodeInline(encoder, WindowsTypes.Units(value, length));

        public override string DecodeInline(NdrDecoder decoder) => WindowsTypes.Text(_units.DecodeInline(decoder));
    }

    private sealed class CountedType<T>(NdrType<T> array, Func<T, long?> length, uint maximum, bool countFirst)
        : NdrType<T>
    {
        public override int Alignment(NdrSyntax syntax) => 4;

        public override void EncodeInline(NdrEncoder encoder, T value)
        {
            var count = length(value) ?? 0;
            if (count > maximum)
            {
                throw new ArgumentException($"{count} elements, more than the {maximum} of the interface");
            }

            if (countFirst)
            {
                encoder.WriteUInt32((uint)count);
            }

            encoder.WriteValue(array, value);
            if (!countFirst)
            {
                encoder.WriteUInt32((uint)count);
            }
        }

        public override T DecodeInline(NdrDecoder decoder)
        {
            var count = countFirst ? decoder.ReadUInt32() : 0;
            var value = decoder.ReadValue(array);
            count = countFirst ? count : decoder.ReadUInt32();
            if (count > maximum)
            {
                throw new WireFormatException($"a count of {count}, more than the {maximum} of the interface");
            }

            var actual = length(value);
            return actual is null || actual == count
                ? value
                : throw new WireFormatException($"a count of {count} for {actual} elements");
        }
    }
}

/// <summary>
/// <c>struct { DWORD Level; [switch_is(Level)] union { ... } Data; }</c>, where all the levels are the same class
/// with more or fewer members. A union of the NDR layer has a class for each arm, and no default arm.
/// </summary>
internal sealed class LeveledType<T>(
    Func<T, uint> get, Action<T, uint> set, params (uint Level, NdrType<T> Members)[] arms)
    : NdrType<T>
    where T : class, new()
{
    /// <summary>Whether <c>[default]</c> is an empty arm, rather than an error.</summary>
    public bool HasDefault { get; init; }

    public override int Alignment(NdrSyntax syntax) => Math.Max(4, ArmsAlignment(syntax));

    public override void EncodeInline(NdrEncoder encoder, T value)
    {
        var level = get(value);
        var arm = Find(level);
        if (arm is null && !HasDefault)
        {
            throw new ArgumentException($"{typeof(T).Name} has no level {level} here", nameof(value));
        }

        var alignment = Alignment(encoder.Syntax);
        encoder.Align(alignment);
        encoder.WriteUInt32(level);
        encoder.AlignNdr64(alignment);
        encoder.WriteUInt32(level);
        encoder.AlignNdr64(ArmsAlignment(encoder.Syntax));
        arm?.EncodeInline(encoder, value);
        encoder.AlignNdr64(alignment);
    }

    public override void EncodeDeferred(NdrEncoder encoder, T value) =>
        Find(get(value))?.EncodeDeferred(encoder, value);

    public override T DecodeInline(NdrDecoder decoder)
    {
        var alignment = Alignment(decoder.Syntax);
        decoder.Align(alignment);
        var level = decoder.ReadUInt32();
        decoder.AlignNdr64(alignment);
        var discriminant = decoder.ReadUInt32();
        if (discriminant != level)
        {
            throw new WireFormatException($"{typeof(T).Name}: the arm {discriminant} for the level {level}");
        }

        decoder.AlignNdr64(ArmsAlignment(decoder.Syntax));
        var arm = Find(level);
        if (arm is null && !HasDefault)
        {
            throw new WireFormatException($"{typeof(T).Name}: unknown level {level}");
        }

        var value = arm is null ? new T() : arm.DecodeInline(decoder);
        decoder.AlignNdr64(alignment);
        set(value, level);
        return value;
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref T value) =>
        Find(get(value))?.DecodeDeferred(decoder, ref value);

    private NdrType<T>? Find(uint level)
    {
        foreach (var arm in arms)
        {
            if (arm.Level == level)
            {
                return arm.Members;
            }
        }

        return null;
    }

    private int ArmsAlignment(NdrSyntax syntax)
    {
        var largest = 1;
        foreach (var arm in arms)
        {
            largest = Math.Max(largest, arm.Members.Alignment(syntax));
        }

        return largest;
    }
}

/// <summary>
/// The members of a C structure of <c>winsta.h</c> at their offsets, those of a compiler with natural alignment. The
/// structure itself is not NDR: it travels as bytes.
/// </summary>
internal static class Structure
{
    /// <summary>
    /// The first <paramref name="size"/> bytes; more may follow, from a server that knows a later version.
    /// </summary>
    public static ReadOnlySpan<byte> Take(ReadOnlySpan<byte> buffer, int size, string name) =>
        Take(buffer, 0, size, name);

    public static ReadOnlySpan<byte> Take(ReadOnlySpan<byte> buffer, int offset, int size, string name) =>
        offset <= buffer.Length && size <= buffer.Length - offset
            ? buffer.Slice(offset, size)
            : throw new WireFormatException($"{name} is cut short: {buffer.Length} bytes, {offset + size} needed");

    public static ushort U16(this ReadOnlySpan<byte> buffer, int offset) =>
        BinaryPrimitives.ReadUInt16LittleEndian(buffer[offset..]);

    public static uint U32(this ReadOnlySpan<byte> buffer, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(buffer[offset..]);

    public static int I32(this ReadOnlySpan<byte> buffer, int offset) => (int)buffer.U32(offset);

    public static ulong U64(this ReadOnlySpan<byte> buffer, int offset) =>
        BinaryPrimitives.ReadUInt64LittleEndian(buffer[offset..]);

    public static DateTime? Time(this ReadOnlySpan<byte> buffer, int offset) =>
        WindowsTypes.ToFileTime((long)buffer.U64(offset));

    /// <summary>A text of up to <paramref name="length"/> characters.</summary>
    public static string Text(this ReadOnlySpan<byte> buffer, int offset, int length) =>
        WindowsTypes.Text(MemoryMarshal.Cast<byte, ushort>(buffer.Slice(offset, length * 2)));

    public static void Put(this Span<byte> buffer, int offset, ushort value) =>
        BinaryPrimitives.WriteUInt16LittleEndian(buffer[offset..], value);

    public static void Put(this Span<byte> buffer, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(buffer[offset..], value);

    public static void Put(this Span<byte> buffer, int offset, ulong value) =>
        BinaryPrimitives.WriteUInt64LittleEndian(buffer[offset..], value);

    public static void Put(this Span<byte> buffer, int offset, DateTime? value) =>
        buffer.Put(offset, (ulong)(value?.ToFileTimeUtc() ?? 0));

    /// <summary>A text in a buffer of <paramref name="length"/> characters, with its NUL.</summary>
    public static void Put(this Span<byte> buffer, int offset, string text, int length)
    {
        // The text is not in the message: it may be a password.
        if (text.Length >= length)
        {
            throw new ArgumentException($"a text of {text.Length} characters for a buffer of {length} with its NUL");
        }

        MemoryMarshal.AsBytes(text.AsSpan()).CopyTo(buffer[offset..]);
    }
}
