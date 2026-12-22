using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Ndr;

/// <summary><c>[string]</c> (C706 14.3.4, MS-RPCE 2.2.5.3.3), of UTF-16 or UTF-8 characters.</summary>
internal sealed class StringType(bool isWide) : NdrType<string>
{
    private readonly Encoding _encoding = isWide ? Encoding.Unicode : Encoding.UTF8;
    private readonly int _characterSize = isWide ? 2 : 1;

    public override bool IsConformant => true;

    public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

    public override void EncodeConformance(NdrEncoder encoder, string value) => encoder.WriteCount(Count(value));

    public override void EncodeInline(NdrEncoder encoder, string value)
    {
        encoder.WriteCount(0);
        encoder.WriteCount(Count(value));
        encoder.WriteBytes(_encoding.GetBytes(value));
        encoder.WriteBytes(new byte[_characterSize]);
    }

    public override void DecodeConformance(NdrDecoder decoder) => decoder.PushConformance(decoder.ReadCount());

    public override string DecodeInline(NdrDecoder decoder)
    {
        var (_, count) = Elements.DecodeVariance(decoder, decoder.PopConformance());
        var bytes = decoder.ReadBytes((long)decoder.CheckCount(count) * _characterSize);
        var end = 0;
        while (end < bytes.Length && bytes.Slice(end, _characterSize).ContainsAnyExcept((byte)0))
        {
            end += _characterSize;
        }

        return _encoding.GetString(bytes[..end]);
    }

    internal override Int128? RangeValue(string value) => Count(value);

    /// <summary>The characters transmitted, with the terminator.</summary>
    private long Count(string value) => (_encoding.GetByteCount(value) / _characterSize) + 1L;
}

/// <summary>
/// <code>
/// typedef struct _RPC_UNICODE_STRING {
///     unsigned short Length;
///     unsigned short MaximumLength;
///     [size_is(MaximumLength/2), length_is(Length/2)] WCHAR* Buffer;
/// } RPC_UNICODE_STRING;
/// </code>
/// </summary>
internal sealed class UnicodeStringType : NdrType<string?>
{
    public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

    public override void EncodeInline(NdrEncoder encoder, string? value)
    {
        var length = (value?.Length ?? 0) * 2;
        if (length > ushort.MaxValue)
        {
            throw new ArgumentException($"a string of {length} bytes does not fit an RPC_UNICODE_STRING", nameof(value));
        }

        encoder.Align(Alignment(encoder.Syntax));
        encoder.WriteUInt16((ushort)length);
        encoder.WriteUInt16((ushort)length);
        encoder.WritePointer(value is not null);
    }

    public override void EncodeDeferred(NdrEncoder encoder, string? value)
    {
        if (value is null)
        {
            return;
        }

        encoder.WriteCount(value.Length);
        encoder.WriteCount(0);
        encoder.WriteCount(value.Length);
        encoder.WriteBytes(Encoding.Unicode.GetBytes(value));
    }

    public override string? DecodeInline(NdrDecoder decoder)
    {
        decoder.Align(Alignment(decoder.Syntax));
        var length = decoder.ReadUInt16();
        var maximum = decoder.ReadUInt16();
        if (length > maximum)
        {
            throw new WireFormatException($"RPC_UNICODE_STRING: Length {length} is above MaximumLength {maximum}");
        }

        // The deferred phase holds the buffer's counts to the lengths.
        var isPresent = decoder.ReadPointer() != 0;
        decoder.Defer(isPresent ? 1ul << 32 | (uint)(maximum / 2) << 16 | (uint)(length / 2) : 0);
        return null;
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref string? value)
    {
        var state = decoder.TakeDeferred();
        if (state == 0)
        {
            return;
        }

        var maximum = decoder.ReadCount();
        var (_, count) = Elements.DecodeVariance(decoder, maximum);
        if (maximum != (ushort)(state >> 16) || count != (ushort)state)
        {
            throw new WireFormatException(
                $"RPC_UNICODE_STRING: {count} of {maximum} characters, for lengths of {(ushort)state} of {(ushort)(state >> 16)}");
        }

        value = Encoding.Unicode.GetString(decoder.ReadBytes(count * 2));
    }
}
